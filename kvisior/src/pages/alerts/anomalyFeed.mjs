import { clearedBy } from '../forensics/podEventIdentity.js';

// PostgreSQL bigints arrive as strings. Never round a cursor through JS Number.
export const storedAnomaly = e => !e._isDigest && !e._isHoneypot && /^[1-9]\d*$/.test(String(e.id));
const compare = (a = '0', b = '0') => a.length - b.length || (a < b ? -1 : a > b ? 1 : 0);

export function mergeAnomalies(previous, incoming) {
  if (!incoming.length) return previous;
  const byID = new Map(previous.map(e => [String(e.id ?? e.ts), e]));
  let changed = false;
  for (const e of incoming) {
    const id = String(e.id ?? e.ts);
    const old = byID.get(id);
    // A delayed page or SSE replay must not roll a group back to an older count.
    if (
      old &&
      (compare(e.revision, old.revision) < 0 ||
        (compare(e.revision, old.revision) === 0 && (old.occurrences || 1) >= (e.occurrences || 1)))
    )
      continue;
    byID.delete(id);
    byID.set(id, e);
    changed = true;
  }
  return changed ? [...byID.values()] : previous;
}

export const initialFeed = { events: [], before: '', ready: false, silent: [], silentBefore: '', hidden: new Map() };

export function updateFeed(state, action) {
  const { type } = action;
  if (type === 'clearPod') {
    const keep = e => !clearedBy(e, action.cutoff);
    const cutoffs = [...(state.cutoffs || []).filter(c => c.at > action.cutoff.at - 86_400_000), action.cutoff];
    return { ...state, cutoffs, events: state.events.filter(keep), silent: state.silent.filter(keep) };
  }
  const page = state.cutoffs?.length
    ? { ...action.page, events: action.page.events.filter(e => !state.cutoffs.some(c => clearedBy(e, c))) }
    : action.page;
  if (type === 'older' && action.before !== state.before) return state;
  if (type === 'silent' && action.before && action.before !== state.silentBefore) return state;
  const hidden = new Map(state.hidden);
  let events = state.events;
  // A new dismissal can race the first Silent page. Retain changes newer
  // than the snapshot, dropping older cached pages on each fresh open.
  let silent =
    type === 'silent' && !action.before
      ? state.silent.filter(e => compare(e.revision, page.revision) > 0)
      : state.silent;
  const hiding =
    type === 'silent' ? page.events : (page.silencedIDs || []).map(id => ({ id, revision: page.revision }));
  if (hiding.length) {
    const active = new Map(events.map(e => [e.id, e]));
    const moved = [];
    for (const row of hiding) {
      const current = active.get(row.id);
      if (current && compare(row.revision, current.revision) < 0) continue;
      if (compare(row.revision, hidden.get(row.id)) >= 0) hidden.set(row.id, row.revision);
      if (type === 'silent' || current) moved.push({ ...current, ...row });
    }
    events = events.filter(e => !hidden.has(e.id));
    silent = mergeAnomalies(silent, moved);
    if (moved.length) silent = [...silent].sort((a, b) => compare(b.id, a.id));
  }
  if (type !== 'silent' && page.events.length) {
    const incoming = page.events.filter(e => {
      if (!hidden.has(e.id)) return true;
      if (compare(e.revision, hidden.get(e.id)) <= 0 && !(e.restored && !e.revision)) return false;
      hidden.delete(e.id);
      return true;
    });
    events = mergeAnomalies(events, incoming);
    if (silent.length) silent = silent.filter(e => hidden.has(e.id));
  }
  const next = { ...state, events, silent, hidden };
  if (type === 'older' || (type === 'latest' && !state.ready)) {
    next.before = page.hasOlder ? page.oldestID : '';
    next.ready = true;
  }
  if (type === 'silent') next.silentBefore = page.hasOlder ? page.oldestID : '';
  // Only bound the background cache. While browsing, all requested pages remain available.
  if (!action.browsing && events.length > 20_000) {
    next.events = events.slice(-20_000);
    next.ready = false;
    next.before = '';
  }
  return next;
}

export function anomalyPageURL({ silent = false, before, since, afterRevision } = {}) {
  const base = '/anomaly/api/anomalies';
  if (silent) return base + '/silent?' + (before ? 'before=' + before + '&' : '') + 'limit=200';
  if (before) return base + '?before=' + before + '&limit=200';
  if (afterRevision) return base + '?afterRevision=' + afterRevision + '&limit=500';
  if (since) return base + '?since=' + since + '&limit=500';
  return base + '?latest=200';
}

export async function pollAnomalies(cursor, read, apply) {
  if (cursor?.revision) {
    let revision = cursor.revision;
    for (;;) {
      const page = await read({ afterRevision: revision });
      if (!page.revision || compare(page.revision, revision) < 0 || (page.hasMore && page.revision === revision))
        throw new Error('Invalid anomaly revision');
      apply('changes', page);
      revision = page.revision;
      if (!page.hasMore) return { revision };
    }
  }
  // Old hubs only advance lastID for inserts. Refresh latest as well to pick
  // up in-place group updates, keeping since to cover bursts over 200.
  let since = cursor?.since;
  if (since) {
    for (;;) {
      const page = await read({ since });
      apply('since', page);
      if (!page.lastID || compare(page.lastID, since) <= 0) break;
      since = page.lastID;
      if (page.events.length < 500) break;
    }
  }
  const page = await read({});
  apply('latest', page);
  return page.revision ? { revision: page.revision } : { since: since || page.lastID || '0' };
}
