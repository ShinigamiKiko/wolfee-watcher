import { useState, useMemo, useEffect } from 'react';
import '../../styles/forensics/forensics.scss';
import { useSensor }  from '../../context/SensorContext';
import { podName } from '../../utils/format';
import { useSeverityConfig } from './forensicsHelpers';
import { SeverityModal } from './SeverityModal';
import { PodDetail }     from './PodDetail';
import { PodList }       from './PodList';
import { NsList }        from './NsList';
import { createRequestGate } from './requestGate.mjs';
import { readSummaryCache, writeSummaryCache } from './summaryCache.mjs';

export function Forensics() {
  const { namespaces, pods }   = useSensor();
  const { config, save, getSev } = useSeverityConfig();

  const [summaries, setSummaries] = useState(() => readSummaryCache('forensics')?.items || []);
  const [historyError, setHistoryError] = useState('');
  const [anomalySummaries, setAnomalySummaries] = useState(() => readSummaryCache('forensics-anomalies')?.items || []);

  useEffect(() => {
    const summaryGate = createRequestGate();
    const anomalyGate = createRequestGate();
    const loadSummary = async () => {
      const request = summaryGate.next();
      try {
        const r = await fetch('/v1/forensics/summary', { credentials: 'same-origin', signal: request.signal });
        if (!r.ok) throw new Error('history unavailable');
        const data = await r.json();
        if (!summaryGate.isCurrent(request)) return;
        const items = data.pods || [];
        setSummaries(items);
        writeSummaryCache(items, 'forensics');
        setHistoryError('');
      } catch (err) {
        if (err.name !== 'AbortError' && summaryGate.isCurrent(request)) setHistoryError('Не удалось загрузить историю Forensics');
      }
    };
    const loadAnomalySummary = async () => {
      const request = anomalyGate.next();
      try {
        const r = await fetch('/v1/forensics/anomaly-summary', { credentials: 'same-origin', signal: request.signal });
        if (!r.ok) return;
        const data = await r.json();
        const items = data.pods || [];
        if (anomalyGate.isCurrent(request)) {
          setAnomalySummaries(items);
          writeSummaryCache(items, 'forensics-anomalies');
        }
      } catch (err) {
        if (err.name !== 'AbortError') console.debug('anomaly summary unavailable', err);
      }
    };
    const load = () => { Promise.allSettled([loadSummary(), loadAnomalySummary()]); };
    load();
    const timer = setInterval(load, 30000);
    return () => {
      clearInterval(timer);
      summaryGate.cancel();
      anomalyGate.cancel();
    };
  }, []);

  const allNamespaces = useMemo(() => {
    const names = new Set(namespaces.map(n => n?.metadata?.name || n?.name || n));
    summaries.forEach(s => names.add(s.namespace));
    anomalySummaries.forEach(s => names.add(s.namespace));
    return [...names];
  }, [namespaces, summaries, anomalySummaries]);
  const allPods = useMemo(() => {
    const list = [...pods];
    const keys = new Set(pods.map(p => `${p?.metadata?.namespace || p?.namespace}/${podName(p)}/${p?.metadata?.uid || ''}`));
    for (const source of [summaries, anomalySummaries]) {
      source.forEach(s => {
        const key = `${s.namespace}/${s.pod}/${s.podUID || ''}`;
        if (!keys.has(key)) {
          keys.add(key);
          list.push({metadata:{name:s.pod,namespace:s.namespace,uid:s.podUID || ''}, _historical:true});
        }
      });
    }
    return list;
  }, [pods, summaries, anomalySummaries]);

  const [view,         setView]         = useState('ns');
  const [activeNS,     setActiveNS]     = useState(null);
  const [activePod,    setActivePod]    = useState(null);
  const [sevModalOpen, setSevModalOpen] = useState(false);

  function openNS(ns)   { setActiveNS(ns); setView('pods'); }
  function openPod(pod) { setActivePod(pod); setView('detail'); }
  function goBack(to) {
    setView(to);
    if (to === 'ns')   { setActiveNS(null); setActivePod(null); }
    if (to === 'pods') { setActivePod(null); }
  }

  return (
    <div className="fns-page">
      <div className="fns-breadcrumb">
        <span className={`fns-bc${view === 'ns' ? ' fns-bc--active' : ''}`} onClick={() => goBack('ns')}>Forensics</span>
        {view !== 'ns' && (
          <>
            <span className="fns-bc-sep">›</span>
            <span className={`fns-bc${view === 'pods' ? ' fns-bc--active' : ''}`} onClick={() => goBack('pods')}>{activeNS}</span>
          </>
        )}
        {view === 'detail' && activePod && (
          <>
            <span className="fns-bc-sep">›</span>
            <span className="fns-bc fns-bc--active">
              {podName(activePod).length > 36 ? podName(activePod).slice(0, 36) + '…' : podName(activePod)}
            </span>
          </>
        )}
      </div>

      {historyError && <div role="alert">{historyError}</div>}
      {view === 'ns'     && <NsList namespaces={allNamespaces} summaries={summaries} anomalySummaries={anomalySummaries} onSelect={openNS} onSeverityOpen={() => setSevModalOpen(true)} />}
      {view === 'pods'   && <PodList ns={activeNS} pods={allPods} summaries={summaries} onSelect={openPod} />}
      {view === 'detail' && activePod && <PodDetail pod={activePod} ns={activeNS} getSev={getSev} onBack={() => goBack('pods')} />}

      {sevModalOpen && <SeverityModal config={config} onSave={save} onClose={() => setSevModalOpen(false)} />}
    </div>
  );
}
