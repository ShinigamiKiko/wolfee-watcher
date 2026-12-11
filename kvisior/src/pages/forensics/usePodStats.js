import { useState, useEffect } from 'react';
import { apiFetch } from '../../data/cluster';

export function usePodStats(ns, pod, uid, containerID, windowH) {
  const [rows, setRows] = useState(null);
  useEffect(() => {
    const controller = new AbortController();
    let timer;
    setRows(null);
    async function load() {
      const q = new URLSearchParams({ ns, pod, from: new Date(Date.now() - windowH * 3600000).toISOString() });
      if (uid != null) q.set('podUID', uid);
      if (containerID) q.set('containerID', containerID);
      try {
        const res = await apiFetch(`/v1/forensics/pod-stats?${q}`, { signal: controller.signal });
        if (res.ok) {
          const data = await res.json();
          if (!controller.signal.aborted) setRows(data);
        }
      } catch {
        /* The event list remains available. */
      }
      if (!controller.signal.aborted) timer = setTimeout(load, 30000);
    }
    void load();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [ns, pod, uid, containerID, windowH]);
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
