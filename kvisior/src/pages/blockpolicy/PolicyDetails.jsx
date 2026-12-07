import { useEffect, useState } from 'react';
import { Icon } from '../../components/Icon';
import { DataWindow } from '../../components/DataWindow';
import { CisPackage } from './CisPackage';
import { DeletePolicyAction } from './DeletePolicyAction';
import { rules, download, yaml, root, request } from './model';
export function Badge({ mode }) {
  return (
    <span className={'bp-badge ' + (mode === 'Deny' ? 'bp-deny' : ['Warn', 'Audit'].includes(mode) ? 'bp-warn' : '')}>
      {mode}
    </span>
  );
}
function Pairs({ rows, title = 'Value' }) {
  return (
    <table className="bp-pairs">
      <thead>
        <tr>
          <th>Field</th>
          <th>{title}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(([key, value, note], i) => (
          <tr key={i}>
            <th>
              <code>{key}</code>
              {note && <small>{note}</small>}
            </th>
            <td>
              <code>{value}</code>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
function patternPairs(v, path = '') {
  if (Array.isArray(v) && v.length === 1 && typeof v[0] === 'object') return patternPairs(v[0], path + '[]');
  if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length)
    return Object.entries(v).flatMap(([k, val]) =>
      patternPairs(
        val,
        /^[\w-]+$/.test(k) ? [path, k].filter(Boolean).join('.') : path + '[' + JSON.stringify(k) + ']',
      ),
    );
  return [[path || 'pattern', typeof v === 'string' ? v : JSON.stringify(v)]];
}
function KyRules({ doc, summaryOnly }) {
  return doc.spec.rules.map(r => {
    const v = r.validate;
    const conditions = v?.deny?.conditions;
    return (
      <section key={r.name}>
        <h4>{v?.message || r.name}</h4>
        {v?.pattern ? (
          <Pairs rows={patternPairs(v.pattern)} title="Required pattern" />
        ) : v?.anyPattern ? (
          <>
            <small>At least one pattern must match.</small>
            {v.anyPattern.map((p, i) => (
              <Pairs key={i} rows={patternPairs(p)} title={'Pattern ' + (i + 1)} />
            ))}
          </>
        ) : conditions ? (
          <>
            {(Array.isArray(conditions) ? [['all', conditions]] : Object.entries(conditions))
              .filter(([, xs]) => Array.isArray(xs))
              .map(([g, xs]) => (
                <Pairs
                  key={g}
                  title={g === 'any' ? 'Any condition' : 'All conditions'}
                  rows={xs.map(c => [
                    typeof c.key === 'string' ? c.key : JSON.stringify(c.key),
                    typeof c.value === 'string' ? c.value : JSON.stringify(c.value),
                    c.operator,
                  ])}
                />
              ))}
          </>
        ) : (
          <p>
            {v
              ? 'Validate a condition'
              : r.mutate
                ? 'Mutate a resource'
                : r.generate
                  ? 'Generate a resource'
                  : r.verifyImages
                    ? 'Verify container images'
                    : 'Kyverno rule'}
          </p>
        )}
        {!summaryOnly && (
          <details>
            <summary>Original rule and scope</summary>
            <pre>{yaml([r])}</pre>
          </details>
        )}
      </section>
    );
  });
}
export function PolicyDetails({ row, isAdmin, onToggle, onActivity, busy, cluster, onChange, onNotice }) {
  const [tab, setTab] = useState('overview');
  const [access, setAccess] = useState(null);
  const policy = row?.selection && row.docs[0].metadata;
  const { name, uid, resourceVersion } = policy || {};
  useEffect(() => {
    if (!isAdmin || !name) return;
    const abort = new AbortController();
    request(root + '/managed/' + encodeURIComponent(name), { signal: abort.signal })
      .then(result => {
        if (!abort.signal.aborted) setAccess({ ...result, uid, version: resourceVersion });
      })
      .catch(() => {
        if (!abort.signal.aborted) setAccess(null);
      });
    return () => abort.abort();
  }, [isAdmin, name, uid, resourceVersion, policy]);
  const permitted =
    isAdmin && policy && access?.uid === policy.uid && access?.version === policy.resourceVersion ? access : null;
  if (!row) return <aside className="bp-panel bp-empty">Select a policy to view its details.</aside>;
  const { selection: s, docs, source, mode } = row;
  const chosen = (s?.rules || []).filter(k => rules[k] && k !== 'onlyimage' && !(s.cis && rules[k].cis));
  const warnings = docs[0].status?.typeChecking?.expressionWarnings || [];
  return (
    <aside className="bp-panel">
      <div className="bp-detail-head">
        <small>{source === 'ky' ? `Kyverno · ${docs[0].kind}` : 'ValidatingAdmissionPolicy'}</small>
        <h2>{row.name}</h2>
        <p>
          {row.imported
            ? 'Imported manifest · read-only'
            : source === 'ky'
              ? 'Read-only Kyverno policy.'
              : mode === 'Deny'
                ? 'Rejects a request that violates any selected restriction.'
                : mode === 'Warn'
                  ? 'Allows the request and warns about violations.'
                  : mode}
        </p>
      </div>
      <div className="bp-tabs">
        {[['overview', 'Overview'], ...(row.summaryOnly ? [] : [['yaml', 'Manifest']])].map(([id, label]) => (
          <button key={id} aria-pressed={tab === id} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>
      <DataWindow
        key={tab}
        label={tab === 'yaml' ? 'Policy manifest' : 'Policy overview'}
        className="bp-window bp-detail"
        footer={
          !row.imported &&
          source === 'vap' && (
            <footer>
              {s && permitted?.canDelete && (
                <DeletePolicyAction
                  policy={docs[0]}
                  cluster={cluster}
                  onChange={onChange}
                  onNotice={onNotice}
                  busy={busy}
                />
              )}
              <button onClick={() => onActivity(row.name)}>View policy activity</button>
            </footer>
          )
        }
      >
        {tab === 'yaml' && !row.summaryOnly ? (
          <>
            <button onClick={() => download(row.name, yaml(docs))}>Download YAML</button>
            <pre>{yaml(docs)}</pre>
          </>
        ) : (
          <>
            <dl>
              <dt>Mode</dt>
              <dd>
                <Badge mode={mode} />
              </dd>
              <dt>Scope</dt>
              <dd>
                <code>{row.scope}</code>
              </dd>
              {s && (
                <>
                  <dt>Resource</dt>
                  <dd>Pod · CREATE / UPDATE</dd>
                </>
              )}
            </dl>
            {warnings.map(w => (
              <p className="bp-error" key={w.fieldRef}>
                {w.warning}
              </p>
            ))}
            {source === 'ky' ? (
              <KyRules doc={docs[0]} summaryOnly={row.summaryOnly} />
            ) : s ? (
              <>
                {s.images && (
                  <>
                    <h3>Allowed images</h3>
                    <Pairs
                      title={s.images.mode === 'mask' ? 'Allowed wildcard' : 'Regex (RE2)'}
                      rows={[['image', s.images.patterns.join('\n'), rules.onlyimage.meaning]]}
                    />
                  </>
                )}
                {(chosen.length > 0 || s.cis) && (
                  <h3>{mode === 'Warn' ? 'When a warning appears' : 'Blocked settings'}</h3>
                )}
                {chosen.length > 0 && (
                  <Pairs
                    title={mode === 'Warn' ? 'Value that triggers a warning' : 'Blocked value'}
                    rows={chosen.map(k => [rules[k].field, rules[k].blocked, rules[k].meaning])}
                  />
                )}
                {s.cis && <CisPackage />}
                <label className="bp-notice">
                  <Icon name="alertlog" size={16} />
                  Alert on policy hit
                  <input
                    type="checkbox"
                    className="bp-switch"
                    role="switch"
                    disabled={!permitted?.canPatch || busy}
                    title={
                      permitted?.canPatch ? undefined : 'Changing alerts requires permission for this policy name.'
                    }
                    checked={s.alerts}
                    onChange={() => onToggle(!s.alerts)}
                  />
                </label>
              </>
            ) : (
              <Pairs
                title="Admission condition (CEL)"
                rows={(docs[0].spec.validations || []).map(v => [v.message || 'Validation', v.expression])}
              />
            )}
          </>
        )}
      </DataWindow>
    </aside>
  );
}
