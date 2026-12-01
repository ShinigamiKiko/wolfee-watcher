import { useState, useMemo } from 'react';
import { podName, podNS, podContainers } from '../../utils/format';

export function PodList({ ns, pods, summaries, onSelect }) {
  const [search, setSearch] = useState('');
  const summaryByKey = useMemo(() => new Map(
    summaries.map(e => [`${e.namespace}/${e.pod}/${e.podUID || ''}`, e.count]),
  ), [summaries]);

  const rows = useMemo(() => {
    return pods
      .filter(p => podNS(p) === ns && (search === '' || podName(p).includes(search)))
      .map(p => {
        const pn   = podName(p);
        const count = summaryByKey.get(`${ns}/${pn}/${p.metadata?.uid || ''}`) || 0;
        return { pod: p, name: pn, count, containers: podContainers(p) };
      })
      .sort((a, b) => b.count - a.count);
  }, [ns, pods, summaryByKey, search]);

  return (
    <div className="fns-podlist">
      <div className="fns-podlist-hdr">
        <div className="fns-podlist-title">{ns}</div>
        <div className="fns-podlist-count">{rows.length} pods</div>
        <div className="fns-search">
          <span className="fns-search-icon">⌕</span>
          <input placeholder="Search pods…" value={search} onChange={e => setSearch(e.target.value)} />
        </div>
      </div>
      <table className="fns-ptable">
        <thead>
          <tr><th>Pod name</th><th>Containers</th><th>Binaries / 24h</th></tr>
        </thead>
        <tbody>
          {rows.map(r => (
            <tr key={`${r.name}/${r.pod.metadata?.uid || 'legacy'}`} className="fns-prow" onClick={() => onSelect(r.pod)}>
              <td>
                <div className="fns-pname-wrap">
                  {!r.pod._historical && <div className="fns-sdot fns-sdot--running" />}
                  <span className="fns-pname">{r.name}{r.pod._historical ? (r.pod.metadata?.uid ? ' (история)' : ' (UID неизвестен)') : ''}</span>
                </div>
              </td>
              <td>
                <div className="fns-cpills">
                  {r.containers.length > 0
                    ? r.containers.map(c => <span key={c} className="fns-cpill">{c}</span>)
                    : <span className="fns-cpill">{r.name.split('-')[0]}</span>
                  }
                </div>
              </td>
              <td>
                <span className={`fns-sc ${r.count > 100 ? 'fns-sc--high' : r.count > 30 ? 'fns-sc--med' : 'fns-sc--low'}`}>
                  {r.count}
                </span>
              </td>
            </tr>
          ))}
          {rows.length === 0 && <tr><td colSpan={3} className="fns-empty">No pods found</td></tr>}
        </tbody>
      </table>
    </div>
  );
}
