import { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../../data/cluster';
import { eventTimeMs } from './events';

const MAX_PULLED_EVENTS = 50_000;
const MAX_CATCHUP_PAGES = 5;

const oldestTs = events =>
  events.reduce((m, e) => {
    const t = eventTimeMs(e.ts);
    return t > 0 && (m === 0 || t < m) ? t : m;
  }, 0);

export function useForensicEvents({ ns, pod, podUID, containerID, gone, ready }) {
  const [events, setEvents] = useState([]);
  const [coverage, setCoverage] = useState({ has: false, oldest: 0, loading: false });
  const run = useRef(null);
  const olderBusy = useRef(null);
  const cursorRef = useRef(0);
  const seenRef = useRef(new Set());
  const olderRef = useRef({ has: false, cursor: 0, oldest: 0 });

  const query = () => {
    const uid = podUID ? `&pod_uid=${encodeURIComponent(podUID)}` : '';
    const container = containerID ? `&container_id=${encodeURIComponent(containerID)}` : '';
    return `?ns=${encodeURIComponent(ns)}&pod=${encodeURIComponent(pod)}${uid}${container}`;
  };

  const merge = (fresh, prepend) => {
    setEvents(prev => {
      const merged = prepend ? [...fresh, ...prev] : [...prev, ...fresh];
      if (merged.length <= MAX_PULLED_EVENTS) return merged;
      const trimmed = prepend ? merged.slice(0, MAX_PULLED_EVENTS) : merged.slice(-MAX_PULLED_EVENTS);
      seenRef.current = new Set(trimmed.map(e => e._rid).filter(id => id != null));
      return trimmed;
    });
  };

  const keepUnseen = list => {
    const seen = seenRef.current;
    const updates = new Map(list.filter(e => e.forensicGroup && seen.has(e._rid)).map(e => [e._rid, e]));
    if (updates.size)
      setEvents(prev =>
        prev.map(e => {
          const next = updates.get(e._rid);
          return next && next.repeatCount > e.repeatCount ? next : e;
        }),
      );
    return list.filter(e => {
      if (e._rid == null) return true;
      if (seen.has(e._rid)) return false;
      seen.add(e._rid);
      return true;
    });
  };

  const loadOlder = async alive => {
    if (!alive() || olderBusy.current === alive) return;
    olderBusy.current = alive;
    setCoverage(c => ({ ...c, loading: true }));
    try {
      const o = olderRef.current;
      if (!o.has || !o.cursor) return;
      const res = await apiFetch(`/v1/forensic-events${query()}&before_id=${o.cursor}`, {
        credentials: 'same-origin',
        signal: alive.signal,
      });
      if (!res.ok) return;
      const data = await res.json();
      if (!alive()) return;
      const batch = data.events || [];
      const pageOldest = oldestTs(batch);
      olderRef.current = {
        has: Boolean(data.has_older),
        cursor: data.older_cursor || 0,
        oldest: pageOldest && (!o.oldest || pageOldest < o.oldest) ? pageOldest : o.oldest,
      };
      const fresh = keepUnseen(batch);
      if (fresh.length) merge(fresh, true);
    } catch {
      /* Leave the cursor available for retry. */
    } finally {
      if (olderBusy.current === alive) olderBusy.current = null;
      if (alive()) setCoverage({ has: olderRef.current.has, oldest: olderRef.current.oldest, loading: false });
    }
  };

  useEffect(() => {
    if (!ready) return;
    let alive = true;
    const controller = new AbortController();
    const isCurrent = () => alive;
    isCurrent.signal = controller.signal;
    run.current = isCurrent;
    cursorRef.current = 0;
    seenRef.current = new Set();
    olderRef.current = { has: false, cursor: 0, oldest: 0 };
    setCoverage({ has: false, oldest: 0, loading: false });
    setEvents([]);

    const fetchPage = async () => {
      const res = await apiFetch(`/v1/forensic-events${query()}&since_id=${cursorRef.current}`, {
        credentials: 'same-origin',
        signal: controller.signal,
      });
      if (!res.ok) return false;
      const data = await res.json();
      if (!alive) return false;
      if (cursorRef.current === 0) {
        olderRef.current = {
          has: Boolean(data.has_older),
          cursor: data.older_cursor || 0,
          oldest: oldestTs(data.events || []),
        };
        setCoverage({ ...olderRef.current, loading: false });
      }
      const fresh = keepUnseen(data.events || []);
      if (fresh.length) merge(fresh, false);
      if (data.next_since_id > 0) cursorRef.current = data.next_since_id;
      return Boolean(data.has_more);
    };

    let fetching = false;
    const load = async () => {
      if (fetching || !alive) return;
      fetching = true;
      try {
        for (let page = 0; page < MAX_CATCHUP_PAGES; page++) {
          if (!(await fetchPage()) || !alive) break;
        }
      } catch {
      } finally {
        fetching = false;
      }
    };
    load();
    if (gone)
      return () => {
        alive = false;
        controller.abort();
      };
    const t = setInterval(load, 10_000);
    return () => {
      alive = false;
      controller.abort();
      clearInterval(t);
    };
  }, [ns, pod, podUID, containerID, gone, ready]);

  const clear = () => {
    setEvents([]);
    cursorRef.current = 0;
    seenRef.current = new Set();
  };

  return { events, coverage, clear, loadMore: () => run.current && loadOlder(run.current) };
}
