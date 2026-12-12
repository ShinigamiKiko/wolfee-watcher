import { useState, useEffect } from 'react';
import { apiFetch } from '../../data/cluster';

export function usePodStats(query, identified, windowH) {
  const [rows, setRows] = useState(null);
  useEffect(() => {
    if (!identified) return;
    const controller = new AbortController();
    let timer;
    setRows(null);
    async function load() {
      const q = new URLSearchParams(query);
      q.set('from', new Date(Date.now() - windowH * 3600000).toISOString());
      try {
        const res = await apiFetch(`/v1/forensics/pod-stats?${q}`, {
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]),
        });
        if (!res.ok) throw new Error('Stats unavailable');
        const data = await res.json();
        if (!controller.signal.aborted) setRows(data);
      } catch {
        if (!controller.signal.aborted) setRows(null);
      }
      if (!controller.signal.aborted) timer = setTimeout(load, 30000);
    }
    void load();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [query, identified, windowH]);
  return rows;
}

export function filterPodStats(rows, container, severities, binaries, getSev) {
  return rows.filter(r => {
    if (container && r.container && r.container.split(':')[0] !== container) return false;
    if (severities.size && !severities.has(getSev(r.syscall, r.execpath, r.process))) return false;
    const bin = (r.execpath || r.process || '').toLowerCase();
    return !binaries.size || [...binaries].some(b => bin.includes(b.toLowerCase()));
  });
}
