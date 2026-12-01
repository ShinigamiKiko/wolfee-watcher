import { apiFetch } from '../../data/cluster';
export * from './list';

export function saveRuntimeRules(rules) {
  return apiFetch('/api/policies', {
    method: 'PUT',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ policies: rules }),
    credentials: 'same-origin',
  })
    .then(r => {
      if (!r.ok) throw new Error(`backend responded ${r.status}`);
      window.dispatchEvent(new CustomEvent('sw-rules-changed'));
      return true;
    })
    .catch(err => {
      window.dispatchEvent(new CustomEvent('sw-rules-save-failed', { detail: { error: String(err) } }));
      return false;
    });
}

export async function fetchRulesFromAPI() {
  try {
    const r = await apiFetch('/api/policies', { credentials: 'same-origin' });
    if (!r.ok) return null;
    const data = await r.json();
    if (!Array.isArray(data.policies)) return null;
    return data.policies
      .filter(rule => !rule.origin && !rule.id?.startsWith('sys-'))
      .map(rule => ({ ...rule, category: '*' }));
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
