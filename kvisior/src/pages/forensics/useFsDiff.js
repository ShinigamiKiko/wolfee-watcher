import { useCallback, useEffect, useRef, useState } from 'react';

const emptyPage = { entries: [], nextAfter: '' };

export function useFsDiff({ active, watching, ns, pod, cluster, request }) {
  const [page, setPage] = useState(emptyPage);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const pending = useRef(null);
  const expanded = useRef(false);

  const refresh = useCallback(
    async (after = '', background = false) => {
      if (!active || !ns || !pod || pending.current || (background && expanded.current)) return;
      const controller = new AbortController();
      pending.current = controller;
      const timeout = setTimeout(() => controller.abort(), 10_000);
      if (!background) setLoading(true);
      try {
        const q = new URLSearchParams({ limit: '500' });
        if (after) q.set('after', after);
        const url = `/sensor/api/forensic/diff/${encodeURIComponent(ns)}/${encodeURIComponent(pod)}?${q}`;
        const response = await request(url, { credentials: 'same-origin', signal: controller.signal });
        if (!response.ok) throw new Error(String(response.status));
        const data = await response.json();
        if (!Array.isArray(data.entries)) throw new Error('Invalid FS Diff response');
        if (pending.current !== controller || controller.signal.aborted) return;
        expanded.current = Boolean(after);
        setPage(prev => ({
          entries: after ? prev.entries.concat(data.entries) : data.entries,
          nextAfter: data.nextAfter || '',
        }));
        setError('');
      } catch (e) {
        if (pending.current === controller)
          setError(controller.signal.aborted || e.message === '504' ? 'timeout' : 'failed');
      } finally {
        clearTimeout(timeout);
        if (pending.current === controller) {
          pending.current = null;
          setLoading(false);
        }
      }
    },
    [active, ns, pod, request],
  );

  useEffect(() => {
    setPage(emptyPage);
    setError('');
    setLoading(false);
    expanded.current = false;
    if (active) void refresh();
    return () => {
      const controller = pending.current;
      pending.current = null;
      controller?.abort();
    };
  }, [active, cluster, refresh]);

  useEffect(() => {
    if (!active || !watching) return;
    const timer = setInterval(() => {
      void refresh('', true);
    }, 30_000);
    return () => clearInterval(timer);
  }, [active, watching, refresh]);

  return { diff: page.entries, nextDiff: page.nextAfter, diffLoading: loading, diffError: error, fetchDiff: refresh };
}
