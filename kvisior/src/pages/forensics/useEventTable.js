import { useCallback, useEffect, useMemo, useState } from 'react';
import { eventTimeMs } from './events';
import { usePageSize } from '../../hooks/usePaged';

const SEV_RANK = { anomaly: 5, critical: 4, high: 3, medium: 2, low: 1, none: 0, syscall: 0 };

export const baseContainer = c => (c && c.includes(':') ? c.split(':')[0] : c);

export function useEventTable({ events, activeContainer, podIP, windowH }) {
  const [filterSev, setFilterSev] = useState(new Set());
  const [filterBins, setFilterBins] = useState(new Set());
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = usePageSize('forensics.events');
  const [sortCol, setSortCol] = useState('ts');
  const [sortDir, setSortDir] = useState('desc');

  const toggleSort = col => {
    if (col === sortCol) setSortDir(d => (d === 'asc' ? 'desc' : 'asc'));
    else {
      setSortCol(col);
      setSortDir(col === 'ts' ? 'desc' : 'asc');
    }
  };

  const sortVal = useCallback(
    e => {
      switch (sortCol) {
        case 'sev':
          return SEV_RANK[e._sev] ?? 0;
        case 'syscall':
          return e.syscall || '';
        case 'cmdline':
          return e.cmdline || '';
        case 'process':
          return e.process || '';
        case 'container':
          return e.containerId || '';
        case 'pid':
          return e.pid ?? 0;
        case 'podIP':
          return e.podIP || podIP || '';
        default:
          return eventTimeMs(e.ts) || 0;
      }
    },
    [sortCol, podIP],
  );

  const visible = useMemo(() => {
    return events
      .filter(e => {
        if (activeContainer && e.container && baseContainer(e.container) !== activeContainer) return false;
        if (filterSev.size > 0 && !filterSev.has(e._sev)) return false;
        if (filterBins.size > 0) {
          const bin = (e.execpath || e.process || '').toLowerCase();
          if (![...filterBins].some(b => bin.includes(b.toLowerCase()))) return false;
        }
        return true;
      })
      .sort((a, b) => {
        const va = sortVal(a),
          vb = sortVal(b);
        const cmp = typeof va === 'number' && typeof vb === 'number' ? va - vb : String(va).localeCompare(String(vb));
        return sortDir === 'asc' ? cmp : -cmp;
      });
  }, [events, activeContainer, filterSev, filterBins, sortVal, sortDir]);

  useEffect(() => {
    setPage(1);
  }, [windowH, filterSev, filterBins, activeContainer, sortCol, sortDir]);

  const paged = useMemo(() => {
    const tp = Math.max(1, Math.ceil(visible.length / pageSize));
    const cp = Math.min(page, tp);
    return visible.slice((cp - 1) * pageSize, cp * pageSize);
  }, [visible, page, pageSize]);

  return {
    visible,
    paged,
    filterSev,
    setFilterSev,
    filterBins,
    setFilterBins,
    page,
    setPage,
    pageSize,
    setPageSize,
    sortCol,
    sortDir,
    toggleSort,
  };
}
