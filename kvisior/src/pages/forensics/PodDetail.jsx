import { useFsDiff } from './useFsDiff';
import { usePodStats } from './usePodStats';
import { sseUrl as clusterUrl } from '../../data/cluster';
import { podIdentity, belongsToPod, historyParams } from './podEventIdentity';
import { fetchHistoryPage } from './forensicHistory.mjs';
import { mergeWatchGroups } from './watchGroups.mjs';
import { apiFetch, getCluster } from '../../data/cluster';
import { useBridge } from '../../context/BridgeContext';
import { useState, useMemo, useEffect } from 'react';
import { podName, podNS, podContainers } from '../../utils/format';
import { usePerms } from '../../context/PermissionsContext';
import { WatchPicker } from './WatchPicker';
import { FsDiffPanel } from './FsDiffPanel';
import { PodTerminal } from './terminal/PodTerminal';
import { LogsExport } from './LogsExport';
import { RuntimeEventsTab } from './RuntimeEventsTab';
import { useForensicEvents } from './useForensicEvents';
import { useEventTable, baseContainer } from './useEventTable';
import { dedupRuntimeEvents, isWithinWindow } from './events';
import { SYSCALL_GROUPS } from './watchableSyscalls';
import { LSM_HOOKS, LSM_GROUPS, LSM_NAMES } from '../lsm/lsmCatalog';
import { TRACEPOINTS, TRACEPOINT_GROUPS, TRACEPOINT_NAMES } from '../tracepoints/tracepointsCatalog';
import { Icon } from '../../components/Icon';

const groupCatalog = (items, groupNames) =>
  groupNames.map(g => ({
    label: g,
    items: items.filter(it => it.group === g).map(it => ({ name: it.name, desc: it.desc })),
  }));
const LSM_GROUPS_UI = groupCatalog(LSM_HOOKS, LSM_GROUPS);
const TP_GROUPS_UI = groupCatalog(TRACEPOINTS, TRACEPOINT_GROUPS);
const SYSCALL_NAME_SET = new Set(SYSCALL_GROUPS.flatMap(g => g.items.map(i => i.name)));
const LSM_NAME_SET = new Set(LSM_NAMES);
const TP_NAME_SET = new Set(TRACEPOINT_NAMES);

const LIVE_ONLY_HINT = 'Unavailable: the pod was removed from the cluster';

const WATCH_TABS = [
  { id: 'watch-syscall', title: 'Syscall Watch', max: 3, groups: SYSCALL_GROUPS, names: SYSCALL_NAME_SET },
  { id: 'watch-lsm', title: 'LSM Watch', max: 5, groups: LSM_GROUPS_UI, names: LSM_NAME_SET },
  { id: 'watch-tracepoint', title: 'Tracepoint Watch', max: 5, groups: TP_GROUPS_UI, names: TP_NAME_SET },
];

export function PodDetail({
  pod,
  allEvents = [],
  activeWatches = [],
  getSev,
  onEventsCleared,
  anomalyError,
  loadingAnomalies,
}) {
  const { events: liveEvents, clearPodHistory } = useBridge();
  const [windowH, setWindowH] = useState(24);
  const [activeContainer, setActiveContainer] = useState(null);
  const [watching, setWatching] = useState(false);
  const [watchSource, setWatchSource] = useState(null);
  const [contentTab, setContentTab] = useState('syscalls');
  const [watchedSyscalls, setWatchedSyscalls] = useState([]);
  const [watchEvents, setWatchEvents] = useState([]);
  const [watchStatus, setWatchStatus] = useState('');
  const [watchNoStore, setWatchNoStore] = useState(false);
  const [watchSaving, setWatchSaving] = useState(false);
  const [watchError, setWatchError] = useState(null);
  const [watchLoaded, setWatchLoaded] = useState(false);
  const [clearLoading, setClearLoading] = useState(false);
  const [clearError, setClearError] = useState(null);
  const { isAdmin } = usePerms() || {};

  const pName = podName(pod);
  const pNS = podNS(pod);
  const recordingDiff = watching && watchSource === 'manual';
  const { diff, nextDiff, diffLoading, diffError, fetchDiff } = useFsDiff({
    active: contentTab === 'fsdiff',
    watching: recordingDiff,
    ns: pNS,
    pod: pName,
    cluster: getCluster(),
    request: apiFetch,
  });

  const identity = useMemo(() => podIdentity(pod), [pod]);
  const { uid: pUID, ids: containerIDs, ip: podIP } = identity;
  const pContainerID = containerIDs[0] || '';
  const query = historyParams(pNS, pName, identity).toString();
  const gone = pod?._gone === true;
  const watchKey = watchedSyscalls.join(',');
  const identified = Boolean(pUID || pContainerID || podIP);
  const pulled = useForensicEvents(query, Boolean(pNS && pName && identified));

  useEffect(() => {
    const active = activeWatches.find(w => w.namespace === pNS && w.pod === pName);
    setWatching(Boolean(active));
    setWatchSource(active?.source || null);
  }, [activeWatches, pNS, pName]);

  useEffect(() => {
    setWatchEvents([]);
    setWatchStatus('');
    if (!watchKey || (!pUID && !pContainerID)) return;
    const controller = new AbortController();
    let timer;
    const fetchWatchEvents = async () => {
      let delay = 30000;
      try {
        const data = await fetchHistoryPage(apiFetch, '/v1/pod-syscall-events?' + query, controller.signal);
        if (controller.signal.aborted) return;
        setWatchEvents((data.events || []).map(e => (typeof e === 'string' ? JSON.parse(e) : e)));
        if (data.replaying) delay = 3000;
        setWatchStatus(
          data.replaying
            ? 'Restoring watched events from Kafka…'
            : data.partial
              ? 'Watch history is incomplete. Some older calls are unavailable.'
              : '',
        );
      } catch {
        if (!controller.signal.aborted) setWatchStatus('Could not refresh watched events. Retrying…');
      }
      if (!controller.signal.aborted) timer = setTimeout(fetchWatchEvents, delay);
    };
    void fetchWatchEvents();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [watchKey, query, pUID, pContainerID]);

  useEffect(() => {
    setWatchLoaded(false);
    setWatchNoStore(false);
    setWatchError(null);
    setWatchedSyscalls([]);
    let cancelled = false;
    apiFetch(`/v1/pod-watch?ns=${encodeURIComponent(pNS)}&pod=${encodeURIComponent(pName)}`, {
      credentials: 'same-origin',
      signal: AbortSignal.timeout(15000),
    })
      .then(r => {
        if (r.status === 503) {
          if (!cancelled) setWatchNoStore(true);
          return null;
        }
        if (!r.ok) throw new Error('Cannot load watch settings');
        return r.json();
      })
      .then(d => {
        if (!cancelled && d) {
          setWatchedSyscalls([...(d.syscalls || []), ...(d.lsm_hooks || []), ...(d.tracepoints || [])]);
        }
      })
      .finally(() => {
        if (!cancelled) setWatchLoaded(true);
      })
      .catch(() => {
        if (!cancelled) {
          setWatchNoStore(true);
          setWatchError('Cannot load watch settings');
        }
      });
    return () => {
      cancelled = true;
    };
  }, [pNS, pName]);

  const saveWatch = async next => {
    if (!watchLoaded || watchNoStore || watchSaving) return;
    setWatchSaving(true);
    setWatchError(null);
    const url = `/v1/pod-watch?ns=${encodeURIComponent(pNS)}&pod=${encodeURIComponent(pName)}`;
    try {
      let response;
      if (next.length === 0) {
        response = await apiFetch(url, { method: 'DELETE', credentials: 'same-origin' });
      } else {
        response = await apiFetch(url, {
          method: 'PUT',
          credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            syscalls: next.filter(n => SYSCALL_NAME_SET.has(n)),
            lsm_hooks: next.filter(n => LSM_NAME_SET.has(n)),
            tracepoints: next.filter(n => TP_NAME_SET.has(n)),
          }),
        });
      }
      if (!response.ok) throw new Error();
      setWatchedSyscalls(next);
    } catch {
      setWatchError('Could not save watch settings');
    } finally {
      setWatchSaving(false);
    }
  };

  const toggleWatch = (name, famSet, max) => {
    const isOn = watchedSyscalls.includes(name);
    if (!isOn && watchedSyscalls.filter(n => famSet.has(n)).length >= max) return;
    saveWatch(isOn ? watchedSyscalls.filter(n => n !== name) : [...watchedSyscalls, name]);
  };

  const doWatch = async () => {
    setWatchError(null);
    try {
      const res = await apiFetch(`/sensor/api/forensic/watch/${pNS}/${pName}`, {
        method: 'POST',
        credentials: 'same-origin',
      });
      if (!res.ok) throw new Error();
      setWatching(true);
      setWatchSource('manual');
      setContentTab('fsdiff');
    } catch {
      setWatchError('Could not start Watch. Retry to enable FS Diff.');
    }
  };

  const doUnwatch = async () => {
    setWatchError(null);
    try {
      const res = await apiFetch(`/sensor/api/forensic/watch/${pNS}/${pName}`, {
        method: 'DELETE',
        credentials: 'same-origin',
      });
      if (!res.ok) throw new Error();
      setWatching(false);
      setWatchSource(null);
      if (contentTab === 'fsdiff') void fetchDiff();
    } catch {
      setWatchError('Could not stop Watch. Please retry.');
    }
  };

  const clearEvents = async () => {
    const target = pUID ? `pod UID ${pUID}` : `container ${pContainerID}`;
    const scope = pUID
      ? 'runtime events and anomalies linked to this pod UID and its containers'
      : 'runtime events and anomalies linked to this container';
    if (!window.confirm(`Clear ${scope} for ${pNS}/${pName} (${target})?`)) return;
    setClearLoading(true);
    setClearError(null);
    try {
      const params = new URLSearchParams(query);
      params.delete('pod_ip');
      const res = await apiFetch(`/v1/forensic-events/clear?${params}`, { method: 'POST', credentials: 'same-origin' });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      clearPodHistory(pNS, pName, pUID, containerIDs, data.cleared_at);
      onEventsCleared?.();
    } catch (err) {
      setClearError(err.message || 'Failed to clear events');
    } finally {
      setClearLoading(false);
    }
  };

  const [now, setNow] = useState(Date.now);
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 15_000);
    return () => clearInterval(timer);
  }, []);
  const podEvents = useMemo(() => {
    const windowMs = windowH * 60 * 60 * 1000;
    if (!identified) return [];
    const asOf = Math.max(now, Date.now());
    const inScope = e =>
      e.pod === pName && e.namespace === pNS && belongsToPod(e, identity) && isWithinWindow(e.ts, asOf, windowMs);
    const binary = dedupRuntimeEvents(
      [...allEvents, ...pulled.events, ...liveEvents.filter(e => e.forensicGroup || e.event_id)].filter(inScope),
    );
    const watch = watchEvents.filter(inScope);
    return dedupRuntimeEvents(mergeWatchGroups(binary, watch)).map(e => ({
      ...e,
      _sev: e._anomaly ? 'anomaly' : getSev(e.syscall, e.execpath, e.process),
    }));
  }, [allEvents, pulled.events, liveEvents, pName, pNS, identity, identified, now, windowH, watchEvents, getSev]);

  const containers = useMemo(() => {
    const fromSpec = podContainers(pod);
    const fromEvents = [
      ...new Set(
        podEvents
          .map(e => e.container)
          .filter(Boolean)
          .map(baseContainer),
      ),
    ];
    return [...new Set([...fromSpec, ...fromEvents])];
  }, [pod, podEvents]);

  useEffect(() => {
    if (activeContainer && !containers.includes(activeContainer)) setActiveContainer(null);
  }, [containers, activeContainer]);

  const containerHasAlert = c =>
    podEvents.some(e => {
      if (baseContainer(e.container) !== c) return false;
      const sev = e._sev;
      return sev === 'critical' || sev === 'high';
    });

  const stats = usePodStats(query, identified, windowH);
  const table = useEventTable({
    events: podEvents,
    activeContainer,
    getSev,
    podIP: pod?.status?.podIP,
    windowH,
  });

  return (
    <div className="fns-detail">
      <div className="fns-pod-hdr">
        <div className="fns-pod-hdr-left">
          <div className="fns-pod-ns">{pNS} /</div>
          <div className="fns-pod-name-row">
            <span className="fns-pod-name">{pName}</span>
            <span className={`fns-pod-badge${gone ? ' fns-pod-badge--gone' : ''}`}>
              {gone ? 'TERMINATED' : 'RUNNING'}
            </span>
            {!gone &&
              (!watching ? (
                <button className="fns-watch-btn" onClick={doWatch}>
                  Watch
                </button>
              ) : (
                <button className="fns-watch-btn fns-watch-btn--active" onClick={doUnwatch}>
                  {watchSource === 'anomaly' ? (
                    <>
                      <Icon name="alert" /> Anomaly Watch
                    </>
                  ) : (
                    'Watching'
                  )}{' '}
                  <span className="fns-watch-x">
                    <Icon name="x" />
                  </span>
                </button>
              ))}
          </div>
          {containers.length > 1 && (
            <div className="fns-cs">
              <span className="fns-cs-label">Container:</span>
              <div className="fns-cs-pills">
                <button
                  type="button"
                  className={`fns-cs-pill ${!activeContainer ? 'fns-cs-pill--active' : ''}`}
                  onClick={() => setActiveContainer(null)}
                >
                  All
                </button>
                {containers.map(c => (
                  <div
                    key={c}
                    className={`fns-cs-pill ${containerHasAlert(c) ? 'fns-cs-pill--alert' : ''} ${c === activeContainer ? 'fns-cs-pill--active' : ''}`}
                    onClick={() => setActiveContainer(c)}
                  >
                    {containerHasAlert(c) && <span className="fns-cs-dot" />}
                    {c}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
        <div className="fns-pod-hdr-right">
          {isAdmin && (pUID || pContainerID) && (
            <button className="fns-btn fns-btn--danger" disabled={clearLoading} onClick={clearEvents}>
              {clearLoading ? (
                <>
                  <Icon name="loader" /> Clearing…
                </>
              ) : (
                'Clear events'
              )}
            </button>
          )}
          {isAdmin && !gone && pUID && (
            <PodTerminal namespace={pNS} pod={pName} uid={pUID} preferred={activeContainer} />
          )}
          <LogsExport ns={pNS} pod={pName} container={activeContainer} gone={gone} />
          {watchStatus && <span role="status">{watchStatus}</span>}
          {watchError && (
            <div role="alert" className="fns-snap-error">
              {watchError}
            </div>
          )}
          {clearError && <div className="fns-snap-error">{clearError}</div>}
          {!gone && (
            <a
              className="fns-btn fns-btn--upper"
              href={clusterUrl(`/sensor/api/forensic/tar/${encodeURIComponent(pNS)}/${encodeURIComponent(pName)}`)}
              download
            >
              Upper Dir
            </a>
          )}
        </div>
      </div>

      <div className="fns-content">
        <div className="fns-content-tabs">
          <button
            className={`fns-ctab${contentTab === 'syscalls' ? ' active' : ''}`}
            onClick={() => setContentTab('syscalls')}
          >
            Runtime Events
          </button>
          <button
            className={`fns-ctab${contentTab === 'fsdiff' ? ' active' : ''}`}
            onClick={() => setContentTab('fsdiff')}
          >
            FS Diff {recordingDiff && <span className="fns-ctab-dot" />}
            {diff.length > 0 && <span className="fns-ctab-cnt">{diff.length}</span>}
          </button>
          {WATCH_TABS.map(t => (
            <button
              key={t.id}
              className={`fns-ctab${contentTab === t.id ? ' active' : ''}`}
              disabled={gone}
              title={gone ? LIVE_ONLY_HINT : undefined}
              onClick={() => setContentTab(t.id)}
            >
              {t.title}
            </button>
          ))}
        </div>

        {contentTab === 'fsdiff' && (
          <>
            <FsDiffPanel
              diff={diff}
              loading={diffLoading}
              error={diffError}
              watching={recordingDiff}
              anomalyWatch={watching && watchSource === 'anomaly'}
              gone={gone}
              onRefresh={() => fetchDiff()}
            />
            {nextDiff && (
              <button className="fns-btn" disabled={diffLoading} onClick={() => fetchDiff(nextDiff)}>
                Load older changes
              </button>
            )}
          </>
        )}

        {WATCH_TABS.filter(t => t.id === contentTab).map(t => (
          <WatchPicker
            key={t.id}
            title={t.title}
            captureHint="Captured events appear in the Runtime Events tab"
            max={t.max}
            groups={t.groups}
            selected={watchedSyscalls.filter(n => t.names.has(n))}
            noStore={watchNoStore}
            onToggle={n => toggleWatch(n, t.names, t.max)}
          />
        ))}

        {contentTab === 'syscalls' && (
          <RuntimeEventsTab
            stats={stats}
            table={table}
            windowH={windowH}
            setWindowH={setWindowH}
            coverage={pulled.coverage}
            anomalyError={anomalyError}
            loadingAnomalies={loadingAnomalies}
            onLoadOlder={pulled.loadMore}
            activeContainer={activeContainer}
            podIP={pod?.status?.podIP}
            getSev={getSev}
          />
        )}
      </div>
    </div>
  );
}
