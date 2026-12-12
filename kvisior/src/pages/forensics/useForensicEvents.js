import { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../../data/cluster';
import { eventTimeMs } from './events';
import { fetchHistoryPage, mergeHistory } from './forensicHistory.mjs';

const initial = { has: false, loading: false, initial: true };

export function useForensicEvents(query, ready) {
  const [events, setEvents] = useState([]);
  const [coverage, setCoverage] = useState(initial);
  const more = useRef(null);

  useEffect(() => {
    setEvents([]);
    setCoverage(ready ? initial : { ...initial, initial: false, unidentified: true });
    if (!ready) return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer;
    let since = 0;
    let before;
    let loadingOlder = false;
    let rows = [];
    async function read(older) {
      const key = older ? 'before_id=' + before : 'since_id=' + since;
      const data = await fetchHistoryPage(apiFetch, '/v1/forensic-events?' + query + '&' + key, signal);
      signal.throwIfAborted();
      const page = data.events;
      const history = older || !since || since === '0';
      if (history && data.has_older && (!data.older_cursor || (older && BigInt(data.older_cursor) >= BigInt(before))))
        throw new Error('Invalid history cursor');
      if (!older && data.has_more && !(BigInt(data.next_since_id) > BigInt(since)))
        throw new Error('Invalid catch-up cursor');
      rows = mergeHistory(rows, page);
      setEvents(rows);
      if (history) {
        before = data.has_older ? data.older_cursor : null;
        setCoverage(c => ({ ...c, has: Boolean(data.has_older) }));
      }
      if (!older) since = data.next_since_id || since;
      return data.has_more;
    }
    more.current = async () => {
      if (!before || signal.aborted || loadingOlder) return;
      loadingOlder = true;
      setCoverage(c => ({ ...c, loading: true, olderError: false }));
      try {
        await read(true);
      } catch {
        if (!signal.aborted) setCoverage(c => ({ ...c, olderError: true }));
      } finally {
        loadingOlder = false;
        if (!signal.aborted) setCoverage(c => ({ ...c, loading: false }));
      }
    };
    const load = async () => {
      let delay = 10_000;
      try {
        // Keep the 24h working set bounded by event time, never by dropping
        // one end of the range while its pagination cursor still points past it.
        const cutoff = Date.now() - 86_400_000;
        const recent = rows.filter(e => eventTimeMs(e.ts) >= cutoff);
        if (recent.length !== rows.length) {
          rows = recent;
          setEvents(rows);
        }
        for (let i = 0; i < 5; i++) {
          const more = await read(false);
          delay = more ? 250 : 10_000;
          if (!more) break;
        }
        if (!signal.aborted) setCoverage(c => ({ ...c, initial: false, error: false }));
      } catch {
        delay = 5_000;
        if (!signal.aborted) setCoverage(c => ({ ...c, initial: false, error: true }));
      } finally {
        if (!signal.aborted) timer = setTimeout(load, delay);
      }
    };
    void load();
    return () => {
      more.current = null;
      controller.abort();
      clearTimeout(timer);
    };
  }, [query, ready]);
  return { events, coverage, loadMore: () => more.current?.() };
}
