import { podNS } from '../../utils/format';
import { Icon } from '../../components/Icon';

export function NsList({
  namespaces,
  pods,
  eventSummary = [],
  countsReady,
  anomalyEvents = [],
  activeWatches,
  getSev,
  onSelect,
  onSeverityOpen,
}) {
  const SYSTEM_NS = new Set([
    'kube-system',
    'kube-public',
    'kube-node-lease',
    'calico-system',
    'cilium',
    'cert-manager',
    'monitoring',
    'ingress-nginx',
  ]);

  const available = new Set(namespaces.map(ns => ns?.metadata?.name || ns?.name || ns));
  const historical = new Set([...eventSummary, ...anomalyEvents].map(row => row.namespace).filter(Boolean));
  for (const ns of historical) available.add(ns);

  return (
    <div className="fns-nslist">
      <div className="fns-nslist-hdr">
        <div>
          <div className="fns-page-sub">Select namespace to explore pod runtime-event history</div>
        </div>
        <div className="row">
          <button className="fns-btn" onClick={onSeverityOpen}>
            <Icon name="gear" /> Severity
          </button>
        </div>
      </div>
      <div className="fns-ns-grid">
        {[...available]
          .filter(ns => !SYSTEM_NS.has(ns) || historical.has(ns))
          .map(ns => {
            const nsName = ns?.metadata?.name || ns?.name || ns;
            const podCount = pods.filter(p => podNS(p) === nsName).length;
            const evts = eventSummary.filter(e => e.namespace === nsName);
            const anomalyCount = anomalyEvents.filter(e => e.namespace === nsName).reduce((n, e) => n + e.count, 0);
            const eventCount = evts.reduce((sum, e) => sum + e.count, 0) + anomalyCount;
            const critical = evts
              .filter(e => getSev(e.syscall, e.binary, '') === 'critical')
              .reduce((sum, e) => sum + e.count, 0);
            const anomalyWatching = activeWatches.some(w => w.namespace === nsName && w.source === 'anomaly');
            return (
              <div key={nsName} className="fns-ns-card" onClick={() => onSelect(nsName)}>
                <div className="fns-ns-icon">
                  <Icon name="hexagon" />
                </div>
                <div className="fns-ns-info">
                  <div className="fns-ns-name">
                    <span>{nsName}</span>
                    {anomalyWatching && (
                      <span
                        className="fns-anomaly-dot"
                        title="Anomaly watch active"
                        aria-label="Anomaly watch active"
                      />
                    )}
                  </div>
                  <div className="fns-ns-sub">{podCount} pods</div>
                </div>
                <div className="fns-ns-stats">
                  <div className="fns-ns-stat">
                    <div className="fns-ns-stat-val">{countsReady ? eventCount : '…'}</div>
                    <div className="fns-ns-stat-lbl">events/24h</div>
                  </div>
                  {critical > 0 && (
                    <div className="fns-ns-stat">
                      <div className="fns-ns-stat-val fns-ns-stat-val--red">{critical}</div>
                      <div className="fns-ns-stat-lbl">critical</div>
                    </div>
                  )}
                </div>
                <div className="fns-ns-arrow">›</div>
              </div>
            );
          })}
        {available.size === 0 && <div className="fns-empty">No namespaces - waiting for sensor snapshot…</div>}
      </div>
    </div>
  );
}
