import { useMemo } from 'react';

export function NsList({ namespaces, summaries, anomalySummaries = [], onSelect, onSeverityOpen }) {
  const SYSTEM_NS = new Set(['kube-system','kube-public','kube-node-lease','calico-system','cilium','cert-manager','monitoring','ingress-nginx']);
  const binaryByNS = useMemo(() => {
    const result = new Map();
    summaries.forEach(e => result.set(e.namespace, (result.get(e.namespace) || 0) + e.count));
    return result;
  }, [summaries]);
  const anomalyByNS = useMemo(() => {
    const result = new Map();
    anomalySummaries.forEach(e => result.set(e.namespace, (result.get(e.namespace) || 0) + e.count));
    return result;
  }, [anomalySummaries]);

  return (
    <div className="fns-nslist">
      <div className="fns-nslist-hdr">
        <div>
          <div className="fns-page-title">Forensics</div>
          <div className="fns-page-sub">Select namespace to explore pod binary-call history</div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          <button className="fns-btn" onClick={onSeverityOpen}>⚙ Severity</button>
        </div>
      </div>
      <div className="fns-ns-grid">
        {namespaces.filter(ns => !SYSTEM_NS.has(ns?.metadata?.name || ns?.name || ns)).map(ns => {
          const nsName = ns?.metadata?.name || ns?.name || ns;
          const count = binaryByNS.get(nsName) || 0;
          const anomalyCount = anomalyByNS.get(nsName) || 0;
          return (
            <div key={nsName} className="fns-ns-card" onClick={() => onSelect(nsName)}>
              <div className="fns-ns-icon">⬡</div>
              <div className="fns-ns-info">
                <div className="fns-ns-name">{nsName}</div>
                <div className="fns-ns-sub">{count} events · {anomalyCount} anomalies</div>
              </div>
              <div className="fns-ns-stats">
                <div className="fns-ns-stat">
                  <div className="fns-ns-stat-val">{count}</div>
                  <div className="fns-ns-stat-lbl">binaries/24h</div>
                </div>
              </div>
              <div className="fns-ns-arrow">›</div>
            </div>
          );
        })}
        {namespaces.length === 0 && (
          <div className="fns-empty">No namespaces — waiting for sensor snapshot…</div>
        )}
      </div>
    </div>
  );
}
