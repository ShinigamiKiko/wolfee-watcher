import { apiFetch } from '../../data/cluster';
import { useState, useEffect, useMemo } from 'react';
import '../../styles/forensics/forensics.scss';
import { useSensor } from '../../context/SensorContext';
import { podName, podNS } from '../../utils/format';
import { historyParams, podIdentity, containerIDs } from './podEventIdentity';
import { loadAnomalyHistory } from './forensicHistory.mjs';
import { useSeverityConfig } from './events';
import { SeverityModal } from './SeverityModal';
import { PodDetail } from './PodDetail';
import { PodList } from './PodList';
import { NsList } from './NsList';
import { useForensicOverview } from './OverviewProvider';
import { NETWORK_KINDS } from '../alerts/alertsConstants';

function anomalyToForensic(a) {
  const isNet = NETWORK_KINDS.has(a.kind);
  const dst = a.dst_ip ? `${a.dst_ip}${a.dst_port ? ':' + a.dst_port : ''}` : a.dst_service || '';
  return {
    id: `fanomaly-${a.id}`,
    ts: a.last_seen || a.ts,
    repeatCount: a.occurrences || 1,
    containerId: a.src_container_id || a.container_id || a.containerId,
    namespace: a.src_namespace,
    pod: a.src_pod,
    process: a.src_process,
    node: a.src_node,
    container: a.src_container,
    podIP: a.src_ip,
    podUID: a.src_pod_uid || a.pod_uid || a.podUID,
    syscall: isNet ? 'network' : a.syscall || a.kind,
    cmdline: isNet ? `${a.kind} → ${dst || '?'}${a.protocol ? ' ' + a.protocol : ''}` : a.detail || a.kind,
    _anomaly: true,
  };
}

export function Forensics() {
  const { namespaces, pods, snapshot } = useSensor();
  const { config, save, getSev } = useSeverityConfig();

  const [anomalies, setAnomalies] = useState([]);
  const overview = useForensicOverview();
  const eventSummary = overview.data?.events || [];
  const anomalyCounts = overview.data?.anomalies || [];
  const [activeWatches, setActiveWatches] = useState([]);
  const anomalyEvents = useMemo(() => anomalies.map(anomalyToForensic), [anomalies]);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const res = await apiFetch('/v1/forensic-watches', {
          credentials: 'same-origin',
          signal: AbortSignal.timeout(9000),
        });
        if (!res.ok) return;
        const data = await res.json();
        if (alive) setActiveWatches(data.watches || []);
      } catch {}
    };
    load();
    const t = setInterval(load, 10000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  const [view, setView] = useState('ns');
  const [activeNS, setActiveNS] = useState(null);
  const [selectedPod, setActivePod] = useState(null);
  const [anomalyError, setAnomalyError] = useState(false);
  const [loadingAnomalies, setLoadingAnomalies] = useState(false);
  const activePod = useMemo(() => {
    const uid = podIdentity(selectedPod).uid;
    if (!selectedPod || !uid || !snapshot) return selectedPod;
    const current = pods.find(p => podNS(p) === activeNS && (p.metadata?.uid || p.uid) === uid);
    if (!current) return { ...selectedPod, _gone: true };
    return { ...current, _containerIDs: containerIDs(selectedPod) };
  }, [selectedPod, activeNS, pods, snapshot]);
  const identity = podIdentity(activePod);
  const query =
    activePod && (identity.uid || identity.ids.length || identity.ip)
      ? historyParams(activeNS, podName(activePod), identity).toString()
      : '';
  const [historyRevision, setHistoryRevision] = useState(0);
  const [sevModalOpen, setSevModalOpen] = useState(false);

  useEffect(() => {
    setAnomalies([]);
    setAnomalyError(false);
    setLoadingAnomalies(Boolean(query && view === 'detail'));
    if (!query || view !== 'detail') return;
    const controller = new AbortController();
    const { signal } = controller;
    let timer;
    async function refresh() {
      try {
        const next = await loadAnomalyHistory(apiFetch, query, signal);
        if (!signal.aborted) {
          setAnomalies(next);
          setAnomalyError(false);
        }
      } catch {
        if (!signal.aborted) setAnomalyError(true);
      } finally {
        if (!signal.aborted) {
          setLoadingAnomalies(false);
          timer = setTimeout(refresh, 15_000);
        }
      }
    }
    void refresh();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [query, view, historyRevision]);

  function openNS(ns) {
    setActiveNS(ns);
    setView('pods');
  }
  function openPod(pod) {
    setActivePod(pod);
    setView('detail');
  }
  function goBack(to) {
    setView(to);
    if (to === 'ns') {
      setActiveNS(null);
      setActivePod(null);
    }
    if (to === 'pods') {
      setActivePod(null);
    }
  }

  return (
    <div className="fns-page">
      <div className="fns-breadcrumb">
        <span className={`fns-bc${view === 'ns' ? ' fns-bc--active' : ''}`} onClick={() => goBack('ns')}>
          Forensics
        </span>
        {view !== 'ns' && (
          <>
            <span className="fns-bc-sep">›</span>
            <span className={`fns-bc${view === 'pods' ? ' fns-bc--active' : ''}`} onClick={() => goBack('pods')}>
              {activeNS}
            </span>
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

      {!overview.data && (
        <div role="status">{overview.error ? 'Forensic history unavailable. Retrying…' : 'Loading event counts…'}</div>
      )}
      {overview.data && overview.error && <div role="status">Showing the last available event counts.</div>}
      {view === 'ns' && (
        <NsList
          namespaces={namespaces}
          pods={pods}
          eventSummary={eventSummary}
          countsReady={Boolean(overview.data)}
          anomalyEvents={anomalyCounts}
          activeWatches={activeWatches}
          getSev={getSev}
          onSelect={openNS}
          onSeverityOpen={() => setSevModalOpen(true)}
        />
      )}
      {view === 'pods' && (
        <PodList
          ns={activeNS}
          pods={pods}
          eventSummary={eventSummary}
          countsReady={Boolean(overview.data)}
          anomalyEvents={anomalyCounts}
          activeWatches={activeWatches}
          getSev={getSev}
          onSelect={openPod}
        />
      )}
      {view === 'detail' && activePod && (
        <PodDetail
          key={historyRevision}
          pod={activePod}
          allEvents={anomalyEvents}
          anomalyError={anomalyError}
          loadingAnomalies={loadingAnomalies}
          activeWatches={activeWatches}
          getSev={getSev}
          onEventsCleared={() => {
            setAnomalies([]);
            setHistoryRevision(value => value + 1);
            overview.reload();
          }}
          onBack={() => goBack('pods')}
        />
      )}

      {sevModalOpen && <SeverityModal config={config} onSave={save} onClose={() => setSevModalOpen(false)} />}
    </div>
  );
}
