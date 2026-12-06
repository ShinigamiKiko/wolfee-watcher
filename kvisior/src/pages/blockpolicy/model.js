import catalog from '../../../internal/blockpolicy/catalog.json';
import legacyMessages from '../../../internal/blockpolicy/legacy-messages.json';
import { dump, loadAll, JSON_SCHEMA } from 'js-yaml';
import { apiFetch } from '../../data/cluster';

export const { groups, rules } = catalog;
const hitMessages = new Map(
  Object.entries(legacyMessages).map(([key, text]) => [
    text,
    key === 'onlyimage' ? 'Image name is outside the allowlist.' : rules[key].name,
  ]),
);
export function hitMessage(message = '') {
  const [, prefix = '', text] = /^(CIS [\d.]+ · )?([\s\S]*)$/.exec(message);
  return prefix + (hitMessages.get(text) ?? text);
}
export const cisKeys = Object.keys(rules)
  .filter(k => rules[k].cis)
  .sort((a, b) => Number(rules[a].cis.split('.').pop()) - Number(rules[b].cis.split('.').pop()));
export const root = '/api/block-policies';
export async function request(url, options = {}) {
  const res = await apiFetch(url, options);
  if (res.status === 204) return null;
  const text = await res.text();
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    if (res.ok) throw Error('Invalid response from Kvisior');
  }
  if (!res.ok) throw Error(data?.error || text || `HTTP ${res.status}`);
  return data;
}
export function send(url, method, value) {
  return request(url, { method, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value) });
}
export function yaml(documents) {
  const companion = documents.find(d => d.kind === 'ValidatingAdmissionPolicy');
  return documents
    .map(doc => {
      if (!doc.kind || !doc.metadata) return dump(doc, { noRefs: true, lineWidth: 110 });
      const manifest = { ...doc, metadata: { ...doc.metadata } };
      delete manifest.status;
      for (const field of ['uid', 'resourceVersion', 'generation', 'creationTimestamp', 'managedFields', 'selfLink']) {
        delete manifest.metadata[field];
      }
      if (companion && doc.kind === 'ValidatingAdmissionPolicyBinding' && manifest.metadata.ownerReferences) {
        manifest.metadata.ownerReferences = manifest.metadata.ownerReferences.filter(
          ref => ref.kind !== companion.kind || ref.uid !== companion.metadata.uid,
        );
        if (!manifest.metadata.ownerReferences.length) delete manifest.metadata.ownerReferences;
      }
      return dump(manifest, { noRefs: true, lineWidth: 110 });
    })
    .join('---\n');
}
export function download(name, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'text/yaml;charset=utf-8' }));
  const a = document.createElement('a');
  a.href = url;
  a.download = name.replace(/[^-a-zA-Z0-9_.]/g, '-') + '.yaml';
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}
function matchScope(m) {
  if (!m) return 'all(cluster)';
  const selector = m.namespaceSelector || {},
    labels = selector.matchLabels || {},
    name = labels['kubernetes.io/metadata.name'];
  if (
    Object.keys(m.objectSelector || {}).length ||
    m.resourceRules?.length ||
    m.excludeResourceRules?.length ||
    selector.matchExpressions?.length
  )
    return 'Binding selectors';
  if (!Object.keys(labels).length) return 'all(cluster)';
  return name && Object.keys(labels).length === 1 ? 'ns/' + name : 'Namespace labels';
}
export function kyRow(doc, imported = false) {
  if (!imported && doc?.spec && doc.spec.rules == null) doc = { ...doc, spec: { ...doc.spec, rules: [] } };
  if (
    doc?.apiVersion !== 'kyverno.io/v1' ||
    !['Policy', 'ClusterPolicy'].includes(doc.kind) ||
    typeof doc.metadata?.name !== 'string' ||
    !doc.metadata.name ||
    !Array.isArray(doc.spec?.rules) ||
    (imported && !doc.spec.rules.length) ||
    doc.spec.rules.some(r => !r || typeof r.name !== 'string')
  )
    throw Error('Provide a kyverno.io/v1 Policy or ClusterPolicy with named rules.');
  for (const rule of doc.spec.rules) {
    const v = rule.validate;
    if (v == null) continue;
    const conditions = v.deny?.conditions;
    const groups = Array.isArray(conditions) ? [conditions] : Object.values(conditions || {});
    if (
      typeof v !== 'object' ||
      Array.isArray(v) ||
      (v.message != null && typeof v.message !== 'string') ||
      (v.anyPattern != null && !Array.isArray(v.anyPattern)) ||
      groups.some(
        group =>
          !Array.isArray(group) ||
          group.some(c => !c || typeof c !== 'object' || (c.operator != null && typeof c.operator !== 'string')),
      )
    ) {
      throw Error('Invalid Kyverno validation in rule ' + rule.name + '.');
    }
  }
  if (doc.metadata.namespace != null && typeof doc.metadata.namespace !== 'string')
    throw Error('Invalid namespace name.');
  const ns = doc.kind === 'Policy' ? doc.metadata.namespace || 'default' : '*';
  const modes = new Set();
  for (const rule of doc.spec.rules) {
    const checks = rule.validate ? [rule.validate] : rule.verifyImages;
    if (!Array.isArray(checks) || !checks.length) {
      modes.add(checks ? 'Unknown' : 'Observe');
      continue;
    }
    for (const check of checks) {
      if (check?.failureActionOverrides?.length || doc.spec.validationFailureActionOverrides?.length) {
        modes.add('Mixed');
      } else {
        const action = check?.failureAction || doc.spec.validationFailureAction || 'Audit';
        const normalized = typeof action === 'string' ? action.toLowerCase() : '';
        modes.add(normalized === 'enforce' ? 'Deny' : normalized === 'audit' ? 'Audit' : 'Unknown');
      }
    }
  }
  return {
    id: [imported ? 'ky-file' : 'ky', doc.kind, ns, doc.metadata.name].join(':'),
    name: doc.metadata.name,
    source: 'ky',
    scope: ns === '*' ? 'all(cluster)' : 'ns/' + ns,
    mode: !modes.size ? 'Observe' : modes.size === 1 ? [...modes][0] : 'Mixed',
    blocking: modes.has('Deny'),
    docs: [doc],
    imported,
  };
}
export function readImports(text) {
  if (new Blob([text]).size > 262144) throw Error('The maximum file size is 256 KiB.');
  const docs = loadAll(text, undefined, { schema: JSON_SCHEMA }).filter(Boolean);
  if (!docs.length || docs.length > 30) throw Error('Provide between 1 and 30 policies.');
  let nodes = 0;
  function inspect(v, depth) {
    if (++nodes > 16000 || depth > 64) throw Error('The YAML has too many elements or nesting levels.');
    if (v && typeof v === 'object') Object.values(v).forEach(item => inspect(item, depth + 1));
  }
  const ids = new Set();
  return docs.map(doc => {
    inspect(doc, 0);
    const row = kyRow(doc, true);
    if (ids.has(row.id)) throw Error('Two policies in this file have the same name and scope.');
    ids.add(row.id);
    return row;
  });
}
export function registry(raw) {
  const bindings = raw.bindings || [];
  return [
    ...(raw.policies || []).map(doc => {
      const name = doc.metadata.name,
        linked = bindings.filter(b => b.spec.policyName === name);
      const modes = new Set(
        linked.map(b =>
          b.spec.validationActions.includes('Deny')
            ? 'Deny'
            : b.spec.validationActions.includes('Warn')
              ? 'Warn'
              : 'Audit',
        ),
      );
      const { namespaceSelector, objectSelector } = doc.spec.matchConstraints || {};
      const policyScope = matchScope({ namespaceSelector, objectSelector });
      const scopes = new Set(
        linked.map(b => {
          const scope = matchScope(b.spec.matchResources);
          if (scope === policyScope || policyScope === 'all(cluster)') return scope;
          if (scope === 'all(cluster)') return policyScope;
          return [policyScope, scope].join(' ∩ ');
        }),
      );
      const selection = Object.hasOwn(raw.managed || {}, name) ? raw.managed[name] : null;
      return {
        id: 'vap:' + name,
        name,
        source: 'vap',
        blocking: modes.has('Deny'),
        mode: !linked.length ? 'Unbound' : modes.size === 1 ? [...modes][0] : 'Mixed',
        scope: [...scopes].join(', ') || '—',
        selection,
        docs: [
          { ...doc, apiVersion: 'admissionregistration.k8s.io/v1', kind: 'ValidatingAdmissionPolicy' },
          ...linked.map(b => ({
            ...b,
            apiVersion: 'admissionregistration.k8s.io/v1',
            kind: 'ValidatingAdmissionPolicyBinding',
          })),
        ],
      };
    }),
    ...(raw.kyverno || []).map(d => ({ ...kyRow(d), summaryOnly: raw.kyvernoSummary === true })),
  ];
}
