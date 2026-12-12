// Legacy numeric IDs are allocated by each bridge independently.
export const historyKey = e =>
  e.forensicGroup || e.event_id || (typeof e.id === 'string' && e.id) || (e._rid != null ? 'row:' + e._rid : null);

// PostgreSQL advances the row ID when a group repeats, so it is a cursor,
// not the identity of the execution group. Never regress on overlapping pages.
export function mergeHistory(previous, page) {
  if (!page.length) return previous;
  const rows = new Map(previous.map(e => [historyKey(e), e]));
  let changed = false;
  for (const e of page) {
    const key = historyKey(e);
    if (!key) throw new Error('Missing forensic row identity');
    const old = rows.get(key);
    if (old) {
      const delta = (e.repeatCount || 1) - (old.repeatCount || 1);
      if (delta < 0 || (delta === 0 && BigInt(e._rid ?? 0) <= BigInt(old._rid ?? 0))) continue;
    }
    rows.set(key, e);
    changed = true;
  }
  return changed ? [...rows.values()] : previous;
}

export async function fetchHistoryPage(request, url, signal, timeout = 15_000) {
  const res = await request(url, {
    signal: AbortSignal.any([signal, AbortSignal.timeout(timeout)]),
    credentials: 'same-origin',
    cache: 'no-store',
  });
  if (!res.ok) throw new Error('Forensic history unavailable (' + res.status + ')');
  const data = await res.json();
  if (!Array.isArray(data.events)) throw new Error('Invalid forensic history');
  return data;
}

// Silence, restore, delete, and updated occurrences can all leave the newest ID
// unchanged. Replace the snapshot only after a complete, successful pass.
export async function loadAnomalyHistory(request, query, signal) {
  const params = new URLSearchParams(query);
  const rows = new Map();
  let before;
  for (;;) {
    if (before) params.set('before', before);
    const { events } = await fetchHistoryPage(request, '/v1/forensic-anomalies?' + params, signal);
    signal.throwIfAborted();
    for (const e of events) rows.set(e.id, e);
    if (events.length < 200) return [...rows.values()];
    const next = events[events.length - 1].id;
    if (!next || (before && BigInt(next) >= BigInt(before))) throw new Error('Invalid forensic cursor');
    before = next;
  }
}
