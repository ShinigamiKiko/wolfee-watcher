import { useCallback, useEffect, useMemo, useReducer, useRef, useState } from 'react';
import { useLocation } from 'react-router-dom';
import { apiFetch } from '../data/cluster';
import { anomalyPageURL, initialFeed, pollAnomalies, updateFeed } from '../pages/alerts/anomalyFeed.mjs';

async function readPage(params, signal) {
  const res = await apiFetch(anomalyPageURL(params), {
    signal: AbortSignal.any([signal, AbortSignal.timeout(15_000)]),
    cache: 'no-store',
  });
  if (!res.ok) throw new Error('Anomaly history unavailable (' + res.status + ')');
  const page = await res.json();
  if (!Array.isArray(page.events)) throw new Error('Invalid anomaly history');
  return page;
}

export function useAnomalyFeed() {
  const [feed, dispatch] = useReducer(updateFeed, initialFeed);
  const [status, setStatus] = useState('connecting');
  const [busy, setBusy] = useState({});
  const browsing = useLocation().pathname === '/alerts';
  const pageOpen = useRef(browsing);
  const requests = useRef(new Map());
  const cursor = useRef(null);
  const refresh = useRef();
  const buffer = useRef([]);
  const flush = useRef();
  const publish = useCallback((event, hide = false) => {
    if (!hide && !event.restored) {
      buffer.current.push(event);
      if (!flush.current)
        flush.current = setTimeout(() => {
          flush.current = null;
          const events = buffer.current;
          buffer.current = [];
          dispatch({ type: 'live', browsing: pageOpen.current, page: { events } });
        }, 200);
      return;
    }
    dispatch({
      type: 'live',
      browsing: pageOpen.current,
      page: hide ? { events: [], silencedIDs: [event.id], revision: event.revision } : { events: [event] },
    });
  }, []);

  useEffect(
    () => () => {
      clearTimeout(flush.current);
      flush.current = null;
      buffer.current = [];
    },
    [],
  );

  useEffect(() => {
    pageOpen.current = browsing;
    const pending = requests.current;
    const controller = new AbortController();
    const { signal } = controller;
    let refreshHead = browsing && !!cursor.current;
    setBusy({});
    let timer;
    let polling = false;
    const run = async () => {
      if (polling || signal.aborted) return;
      clearTimeout(timer);
      polling = true;
      try {
        const next = await pollAnomalies(
          cursor.current,
          params => readPage(params, signal),
          (type, page) => {
            if (!signal.aborted) dispatch({ type, page, browsing });
          },
        );
        if (refreshHead && !signal.aborted) {
          const page = await readPage({}, signal);
          if (!signal.aborted) dispatch({ type: 'latest', page, browsing });
          refreshHead = false;
        }
        if (!signal.aborted) {
          cursor.current = next;
          setStatus('polling');
        }
      } catch {
        if (!signal.aborted) setStatus('error');
      } finally {
        polling = false;
        if (!signal.aborted) timer = setTimeout(run, 30_000);
      }
    };
    refresh.current = run;
    void run();
    return () => {
      controller.abort();
      clearTimeout(timer);
      for (const request of pending.values()) request.abort();
      pending.clear();
    };
  }, [browsing]);

  const loadPage = useCallback(async (silent = false, before = '') => {
    const key = silent ? 'silent' : 'older';
    const pending = requests.current;
    if (pending.has(key)) return;
    const controller = new AbortController();
    pending.set(key, controller);
    setBusy(prev => ({ ...prev, [key]: true }));
    try {
      const page = await readPage({ silent, before }, controller.signal);
      if (!controller.signal.aborted) dispatch({ type: key, page, browsing: true, before });
    } catch (error) {
      if (!controller.signal.aborted) throw error;
    } finally {
      if (pending.get(key) === controller) {
        pending.delete(key);
        setBusy(prev => ({ ...prev, [key]: false }));
      }
    }
  }, []);
  const reload = useCallback(() => refresh.current?.(), []);
  const clearPod = useCallback(cutoff => dispatch({ type: 'clearPod', cutoff }), []);
  return useMemo(
    () => ({ ...feed, publish, loadPage, busy, status, reload, clearPod }),
    [feed, publish, loadPage, busy, status, reload, clearPod],
  );
}
