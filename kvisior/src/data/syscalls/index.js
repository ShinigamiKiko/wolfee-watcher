import { apiFetch } from '../../data/cluster';
export * from './list';

export function saveRuntimeRules(rules, revision) {
  return apiFetch('/api/policies', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json', 'If-Match': revision },
    body: JSON.stringify({ policies: rules }),
    credentials: 'same-origin',
  })
    .then(r => {
      if (r.status === 412) throw new Error('Policies changed in another session. Reopen the editor before saving.');
      if (!r.ok) throw new Error(`backend responded ${r.status}`);
      window.dispatchEvent(new CustomEvent('sw-rules-changed'));
      return r.headers.get('etag');
    })
    .catch(err => {
      window.dispatchEvent(new CustomEvent('sw-rules-save-failed', { detail: { error: String(err) } }));
      return false;
    });
}

export async function fetchRulesFromAPI(withRevision = false) {
  try {
    const r = await apiFetch('/api/policies', { credentials: 'same-origin' });
    if (!r.ok) return null;
    const data = await r.json();
    if (!Array.isArray(data.policies)) return null;
    const managed = rule => rule.origin || rule.id?.startsWith('sys-');
    const rules = data.policies.filter(rule => !managed(rule));
    return withRevision
      ? { rules, managedRules: data.policies.filter(managed), revision: r.headers.get('etag') }
      : rules;
  } catch {
    return null;
  }
}

export async function reconcileRules() {
  const rules = await fetchRulesFromAPI();
  if (rules !== null) {
    window.dispatchEvent(new CustomEvent('sw-rules-changed'));
  }
  return rules ?? [];
}
