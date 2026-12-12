import { useState, useMemo } from 'react';
import { podNS, podContainers, relTime } from '../../utils/format';
import { Icon } from '../../components/Icon';
import { Pager } from '../../components/Pager';
import { usePaged } from '../../hooks/usePaged';
import { historyRows } from './podEventIdentity';

export function PodList({
  ns,
  pods,
  eventSummary = [],
  countsReady,
  anomalyEvents = [],
  activeWatches = [],
  getSev,
  onSelect,
}) {
  const [search, setSearch] = useState('');

  const rows = useMemo(() => {
    return historyRows(
      pods.filter(p => podNS(p) === ns),
      eventSummary.filter(e => e.namespace === ns),
      anomalyEvents.filter(e => e.namespace === ns),
    )
      .map(({ pod, name: pn, uid: podUID, ids, ip: rowIP, events: evts, anomalies }) => {
        const gone = !pod;
        const p = {
          ...(pod || { name: pn, namespace: ns, uid: podUID, _gone: true }),
          status: { ...pod?.status, podIP: rowIP },
          _containerIDs: ids,
        };
        const critical = evts
          .filter(e => getSev(e.syscall, e.binary, '') === 'critical')
          .reduce((sum, e) => sum + e.count, 0);
        const eventCount = evts.reduce((sum, e) => sum + e.count, 0) + anomalies.reduce((sum, e) => sum + e.count, 0);
        const lastSeen = [...evts, ...anomalies].reduce((m, e) => Math.max(m, Date.parse(e.last_ts) || 0), 0);
        return {
          pod: p,
          name: pn,
          podUID,
          containerID: ids[0],
          eventCount,
          critical,
          gone,
          lastSeen,
          containers: podContainers(p),
          podIP: rowIP,
          anomalyWatching: activeWatches.some(w => w.namespace === ns && w.pod === pn && w.source === 'anomaly'),
        };
      })
      .filter(r => search === '' || r.name.includes(search))
      .sort((a, b) => a.gone - b.gone || b.critical - a.critical || b.eventCount - a.eventCount);
  }, [ns, pods, eventSummary, anomalyEvents, activeWatches, search, getSev]);

  const { pageItems: pageRows, pager } = usePaged(rows, 'forensics.pods', [ns, search]);
  return (
    <div className="fns-podlist">
      <div className="fns-podlist-hdr">
        <div className="fns-podlist-title">{ns}</div>
        <div className="fns-podlist-count">{rows.length} pods</div>
        <div className="fns-search">
          <span className="fns-search-icon">
            <Icon name="search" />
          </span>
          <input placeholder="Search pods…" value={search} onChange={e => setSearch(e.target.value)} />
        </div>
      </div>
      <table className="fns-ptable">
        <thead>
          <tr>
            <th>Pod name</th>
            <th>Pod IP</th>
            <th>Containers</th>
            <th>Events / 24h</th>
            <th>Critical</th>
          </tr>
        </thead>
        <tbody>
          {pageRows.map(r => (
            <tr
              key={`${ns}/${r.name}/${r.podUID || r.containerID || r.podIP || 'unknown'}`}
              className={`fns-prow${r.gone ? ' fns-prow--gone' : ''}`}
              onClick={() => onSelect(r.pod)}
            >
              <td>
                <div className="fns-pname-wrap">
                  <div className={`fns-sdot fns-sdot--${r.gone ? 'gone' : 'running'}`} />
                  <span className="fns-pname">{r.name}</span>
                  {r.anomalyWatching && (
                    <span className="fns-anomaly-dot" title="Anomaly watch active" aria-label="Anomaly watch active" />
                  )}
                  {r.gone && (
                    <span
                      className="fns-gone-badge"
                      title={r.lastSeen ? `Last event: ${new Date(r.lastSeen).toLocaleString()}` : undefined}
                    >
                      terminated{r.lastSeen ? ` · ${relTime(r.lastSeen)}` : ''}
                    </span>
                  )}
                </div>
              </td>
              <td>
                <span className="fns-pod-ip">{r.podIP || '—'}</span>
              </td>
              <td>
                <div className="fns-cpills">
                  {r.containers.length > 0 ? (
                    r.containers.map(c => (
                      <span key={c} className="fns-cpill">
                        {c}
                      </span>
                    ))
                  ) : (
                    <span className="fns-cpill">{r.name.split('-')[0]}</span>
                  )}
                </div>
              </td>
              <td>
                <span
                  className={`fns-sc ${r.eventCount > 100 ? 'fns-sc--high' : r.eventCount > 30 ? 'fns-sc--med' : 'fns-sc--low'}`}
                >
                  {countsReady ? r.eventCount : '…'}
                </span>
              </td>
              <td>
                {r.critical > 0 ? (
                  <span className="fns-crit-badge">
                    <Icon name="alert" /> {r.critical}
                  </span>
                ) : (
                  <span className="fns-dim">—</span>
                )}
              </td>
            </tr>
          ))}
          {rows.length === 0 && (
            <tr>
              <td colSpan={5} className="fns-empty">
                No pods found
              </td>
            </tr>
          )}
        </tbody>
      </table>
      {rows.length > 0 && (
        <div className="dw-foot dw-foot--sticky">
          <Pager {...pager} noun="pods" />
        </div>
      )}
    </div>
  );
}
