import { usePodStats } from './usePodStats';
import { sseUrl as clusterUrl } from '../../data/cluster';
import { mergeWatchGroups } from './watchGroups.mjs';
import { apiFetch } from '../../data/cluster';
import { useBridge } from '../../context/BridgeContext';
import { useState, useMemo, useEffect, useRef } from 'react';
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

export function PodDetail({ pod, allEvents = [], activeWatches = [], getSev, onEventsCleared }) {
  const { events: liveEvents } = useBridge();
  const [windowH, setWindowH] = useState(24);
  const [activeContainer, setActiveContainer] = useState(null);
  const [watching, setWatching] = useState(false);
  const [watchSource, setWatchSource] = useState(null);
  const [diff, setDiff] = useState([]);
  const [diffLoading, setDiffLoading] = useState(false);
  const [contentTab, setContentTab] = useState('syscalls');
  const [watchedSyscalls, setWatchedSyscalls] = useState([]);
  const [watchEvents, setWatchEvents] = useState([]);
  const [watchNoStore, setWatchNoStore] = useState(false);
  const [watchSaving, setWatchSaving] = useState(false);
  const [watchError, setWatchError] = useState(null);
  const [watchLoaded, setWatchLoaded] = useState(false);
  const [clearLoading, setClearLoading] = useState(false);
  const [clearError, setClearError] = useState(null);
  const { isAdmin } = usePerms() || {};

  const diffRequest = useRef(null);
  const [nextDiff, setNextDiff] = useState('');
  const expandedDiff = useRef(false);
  const pName = podName(pod);
  const pNS = podNS(pod);
  const pUID = pod?.metadata?.uid || pod?.uid || '';
  const pContainerID =
    pod?._containerID || pod?.status?.containerStatuses?.[0]?.containerID?.replace(/^\w+:\/\//, '') || '';
  const gone = pod?._gone === true;
  const watchKey = watchedSyscalls.join(',');

  const pulled = useForensicEvents({
    ns: pNS,
    pod: pName,
    podUID: pUID,
    containerID: pContainerID,
    gone,
    ready: Boolean(pName && pNS),
  });

  useEffect(() => {
    expandedDiff.current = false;
    setDiff([]);
    setNextDiff('');
    setDiffLoading(false);
    return () => diffRequest.current?.abort();
  }, [pNS, pName]);
  useEffect(() => {
    const active = activeWatches.find(w => w.namespace === pNS && w.pod === pName);
    setWatching(Boolean(active));
    setWatchSource(active?.source || null);
  }, [activeWatches, pNS, pName]);

  useEffect(() => {
    if (!watching) return;
    void fetchDiff();
    const t = setInterval(() => {
      if (!expandedDiff.current) void fetchDiff();
    }, 30_000);
    return () => clearInterval(t);
  }, [watching, pNS, pName]);

  const fetchWatchEvents = async () => {
    try {
      const uid = pUID ? `&pod_uid=${encodeURIComponent(pUID)}` : '';
      const container = pContainerID ? `&container_id=${encodeURIComponent(pContainerID)}` : '';
      const res = await apiFetch(
        `/v1/pod-syscall-events?ns=${encodeURIComponent(pNS)}&pod=${encodeURIComponent(pName)}${uid}${container}`,
        { credentials: 'same-origin' },
      );
      if (res.ok) {
        const data = await res.json();
        setWatchEvents((data.events || []).map(e => (typeof e === 'string' ? JSON.parse(e) : e)));
      }
    } catch {}
  };

  useEffect(() => {
    if (watchedSyscalls.length === 0) {
      setWatchEvents([]);
      return;
    }
    fetchWatchEvents();
    const t = setInterval(fetchWatchEvents, 30_000);
    return () => clearInterval(t);
  }, [watchKey, pNS, pName, pUID, pContainerID]);

  useEffect(() => {
    setWatchLoaded(false);
    setWatchNoStore(false);
    setWatchError(null);
    setWatchedSyscalls([]);
    let cancelled = false;
    apiFetch(`/v1/pod-watch?ns=${encodeURIComponent(pNS)}&pod=${encodeURIComponent(pName)}`, {
      credentials: 'same-origin',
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

  const fetchDiff = async (after = '') => {
    diffRequest.current?.abort();
    const request = new AbortController();
    diffRequest.current = request;
    expandedDiff.current = !!after;
    setDiffLoading(true);
    try {
      const q = new URLSearchParams({ limit: '500' });
      if (after) q.set('after', after);
      const url = `/sensor/api/forensic/diff/${encodeURIComponent(pNS)}/${encodeURIComponent(pName)}?${q}`;
      const response = await apiFetch(url, { credentials: 'same-origin', signal: request.signal });
      if (!response.ok) return;
      const page = await response.json();
      if (!request.signal.aborted) {
        setDiff(prev => (after ? prev.concat(page.entries || []) : page.entries || []));
        setNextDiff(page.nextAfter || '');
      }
    } catch {
      /* Preserve the previous page when navigation is interrupted. */
    } finally {
      if (!request.signal.aborted) setDiffLoading(false);
    }
  };

  const doWatch = async () => {
    try {
      const res = await apiFetch(`/sensor/api/forensic/watch/${pNS}/${pName}`, {
        method: 'POST',
        credentials: 'same-origin',
      });
      if (res.ok) {
        setWatching(true);
        setWatchSource('manual');
        setContentTab('fsdiff');
        fetchDiff();
      }
    } catch {}
  };

  const doUnwatch = async () => {
    try {
      await apiFetch(`/sensor/api/forensic/watch/${pNS}/${pName}`, { method: 'DELETE', credentials: 'same-origin' });
      setWatching(false);
      setWatchSource(null);
    } catch {}
  };

  const clearEvents = async () => {
    if (
      !window.confirm(`Clear all runtime and anomaly events for pod "${pNS}/${pName}"?\n\nFS Diff will not be deleted.`)
    )
      return;
    setClearLoading(true);
    setClearError(null);
    try {
      const res = await apiFetch(
        `/v1/forensic-events/clear?ns=${encodeURIComponent(pNS)}&pod=${encodeURIComponent(pName)}`,
        { method: 'POST', credentials: 'same-origin' },
      );
      const data = await res.json().catch(() => ({}));
      if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
      pulled.clear();
      setWatchEvents([]);
      onEventsCleared?.(pName, pNS);
    } catch (err) {
      setClearError(err.message || 'Failed to clear events');
    } finally {
      setClearLoading(false);
    }
  };

  const podEvents = useMemo(() => {
    const windowMs = windowH * 60 * 60 * 1000;
    const now = Date.now();
    const binary = [...allEvents, ...pulled.events, ...liveEvents.filter(e => e.forensicGroup)].filter(e => {
      if (e.pod !== pName || e.namespace !== pNS) return false;
      if (e.podUID && pUID && e.podUID !== pUID) return false;
      if (!e.podUID && e.containerId && pContainerID && e.containerId !== pContainerID) return false;
      return isWithinWindow(e.ts, now, windowMs);
    });
    const watch = watchEvents.filter(e => {
      if (e.podUID && pUID && e.podUID !== pUID) return false;
      if (!e.podUID && e.containerId && pContainerID && e.containerId !== pContainerID) return false;
      return isWithinWindow(e.ts, now, windowMs);
    });
    return dedupRuntimeEvents(mergeWatchGroups(binary, watch)).map(e => ({
      ...e,
      _sev: getSev(e.syscall, e.execpath, e.process),
    }));
  }, [allEvents, pulled.events, liveEvents, pName, pNS, pUID, pContainerID, windowH, watchEvents, getSev]);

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
    if (containers.length > 0 && !activeContainer) setActiveContainer(containers[0]);
  }, [containers, activeContainer]);

  const containerHasAlert = c =>
    podEvents.some(e => {
      if (baseContainer(e.container) !== c) return false;
      const sev = e._sev;
      return sev === 'critical' || sev === 'high';
    });

  const stats = usePodStats(pNS, pName, pUID || null, pContainerID, windowH);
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
          {isAdmin && (
            <button className="fns-btn fns-btn--danger" disabled={clearLoading} onClick={clearEvents}>
              {clearLoading ? (
                <>
                  <Icon name="loader" /> Clearing…
                </>
              ) : (
                'Clear all'
              )}
            </button>
          )}
          {isAdmin && !gone && pUID && (
            <PodTerminal namespace={pNS} pod={pName} uid={pUID} preferred={activeContainer} />
          )}
          <LogsExport ns={pNS} pod={pName} container={activeContainer} gone={gone} />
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
            onClick={() => {
              setContentTab('fsdiff');
              fetchDiff();
            }}
          >
            FS Diff {watching && <span className="fns-ctab-dot" />}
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
              watching={watching}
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
