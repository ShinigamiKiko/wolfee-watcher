import { apiFetch } from '../../data/cluster';
import { useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { useApp } from '../../context/AppContext';
import { useScanner } from '../../context/ScannerContext';
import { useBridge } from '../../context/BridgeContext';
import '../../styles/alerts.scss';
import { NETWORK_KINDS, EVIL_KINDS, KIND_META } from './alertsConstants';

import { evtPattern, evtSummary } from './eventFormat';
import { apiGetSilents, apiPostSilent, apiDeleteSilent, apiSilenceAnomaly, apiUnsilenceAnomaly } from './alertsApi';
import { apiList as apiHoneypotList } from '../honeypot/honeypotApi';
import { BucketsPanel, KindReference } from './AlertsUi';
import { AlertDetail } from './AlertDetail';
import { anomalyKey, anomalySelection, anomalyView } from './groupAnomalies.mjs';
import { AlertsList } from './AlertsList';

function honeypotTs(ts) {
  if (!ts) return new Date().toISOString();
  return /([zZ]|[+-]\d{2}:?\d{2})$/.test(ts) ? ts : ts + 'Z';
}

export function Alerts() {
  const { results } = useScanner();
  const { toast } = useApp();
  const { honeypotEvents, anomalyEvents, anomalyFeed, connected } = useBridge();
  const { silent: silentEvents, publish, loadPage, before, silentBefore, busy, status } = anomalyFeed;
  const pagingError = useCallback(e => toast('error', 'Could not load anomalies', e.message), [toast]);
  const [selectedKey, setSelectedKey] = useState(null);
  const order = useRef(new Map());
  const select = ev => setSelectedKey(ev ? anomalyKey(ev) : null);
  const [kindFilter, setKindFilter] = useState('all');
  const [groupFilter, setGroupFilter] = useState('all');
  const [stats, setStats] = useState(null);
  const [buckets, setBuckets] = useState({ ack: {}, fp: {} });
  const [bucketsOpen, setBucketsOpen] = useState(false);
  const [bucketsTab, setBucketsTab] = useState('events');
  const [refOpen, setRefOpen] = useState(false);
  const [honeypotIPs, setHoneypotIPs] = useState({});

  const writes = useRef(new Set());
  const version = useRef(0);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const start = version.current;
        const items = await apiGetSilents();
        if (!alive || start !== version.current) return;
        const ack = {},
          fp = {};
        for (const it of items) {
          if (it.type === 'ack')
            ack[it.key] = { pattern: it.key, summary: it.summary, createdAt: it.created_at, count: 0, lastTs: null };
          if (it.type === 'fp') fp[it.key] = { id: it.key, summary: it.summary, createdAt: it.created_at };
        }
        setBuckets({ ack, fp });
      } catch (e) {
        if (alive) toast('error', 'Could not load suppression rules', e.message);
      }
    };
    void load();
    const timer = setInterval(load, 30_000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, [toast]);

  useEffect(() => {
    let alive = true;
    const load = async () => {
      try {
        const data = await apiHoneypotList();
        if (!alive) return;
        const m = {};
        for (const hp of data.honeypots || []) {
          if (hp.clusterIP) m[`${hp.namespace}/${hp.name}`] = hp.clusterIP;
        }
        setHoneypotIPs(m);
      } catch (e) {
        console.warn('Failed to load honeypot list:', e);
      }
    };
    load();
    const t = setInterval(load, 30000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  // Only publish confirmed changes. A failed request must leave both the
  // selected row and the shared dashboard state untouched.
  const write = async (key, operation) => {
    if (writes.current.has(key)) return;
    writes.current.add(key);
    try {
      await operation();
      version.current++;
    } catch (e) {
      toast('error', 'Could not update anomaly', e.message);
    } finally {
      writes.current.delete(key);
    }
  };

  const suppress = (ev, type) => {
    const key = type === 'ack' ? evtPattern(ev) : String(ev.id);
    const summary = evtSummary(ev);
    if (type === 'ack' && !confirm('Hide matching events in Alerts?\n\n' + summary)) return;
    return write(type + key, async () => {
      await apiPostSilent(type, key, summary);
      const item = {
        summary,
        createdAt: new Date().toISOString(),
        ...(type === 'ack' ? { pattern: key } : { id: key }),
      };
      setBuckets(b => ({ ...b, [type]: { ...b[type], [key]: item } }));
      setSelectedKey(current => (current === anomalyKey(ev) ? null : current));
    });
  };
  const ackEvent = ev => suppress(ev, 'ack');
  const fpEvent = ev => suppress(ev, 'fp');

  const deleteEvent = ev =>
    write(ev.id, async () => {
      const revision = await apiSilenceAnomaly(ev.id);
      publish({ ...ev, revision }, true);
      setSelectedKey(current => (current === anomalyKey(ev) ? null : current));
    });

  const restoreEvent = ev =>
    write(ev.id, async () => {
      const revision = await apiUnsilenceAnomaly(ev.id);
      publish({ ...ev, revision, restored: true });
    });

  const restoreFromBucket = (kind, key) =>
    write(kind + key, async () => {
      await apiDeleteSilent(kind, key);
      setBuckets(b => {
        const next = { ...b, [kind]: { ...b[kind] } };
        delete next[kind][key];
        return next;
      });
    });

  const honeypotAlerts = useMemo(() => {
    return honeypotEvents.map(ev => ({
      id: `hp-${ev.honeypotName}-${ev.timestamp}`,
      kind: 'honeypot_probe',
      ts: honeypotTs(ev.timestamp),
      src_pod: ev.honeypotName,
      src_namespace: ev.namespace,
      src_ip: ev.src_ip,
      src_port: ev.src_port,
      dst_ip: ev.dest_ip && ev.dest_ip !== '0.0.0.0' ? ev.dest_ip : '',
      dst_port: ev.dest_port,
      detail: `${ev.src_ip || '?'}:${ev.src_port || '?'} → ${ev.server || '?'}:${ev.dest_port || '?'}`,
      _isHoneypot: true,
      ...ev,
    }));
  }, [honeypotEvents]);

  const digestEvents = useMemo(() => {
    return results
      .filter(r => {
        if (!r.digestChanged) return false;
        const ts = r.digestChangedAt || r.scannedAt;
        if (!ts) return true;
        return Date.now() - new Date(ts).getTime() < 60 * 60 * 1000;
      })
      .map(r => ({
        id: `digest-${r.name || r.image || r.ref}`,
        kind: 'digest_change',
        ts: r.digestChangedAt || r.scannedAt || new Date().toISOString(),
        src_pod: r.name || r.image || '—',
        src_namespace: r.namespace || '—',
        _currentDigest: (r.digest || '').slice(7, 19),
        _previousDigest: (r.previousDigest || '').slice(7, 19),
        _isDigest: true,
      }));
  }, [results]);

  useEffect(() => {
    let alive = true;
    const fetchStats = async () => {
      try {
        const res = await apiFetch('/anomaly/api/stats');
        if (res.ok) {
          const data = await res.json();
          if (alive) setStats(data);
        }
      } catch {
        // List health comes from the actual feed, not the stats endpoint.
      }
    };
    void fetchStats();
    const timer = setInterval(fetchStats, 30_000);
    return () => {
      alive = false;
      clearInterval(timer);
    };
  }, []);

  useEffect(() => {
    if (bucketsOpen) loadPage(true).catch(pagingError);
  }, [bucketsOpen, loadPage, pagingError]);

  const hasPatterns = Object.keys(buckets.ack).length > 0;
  const isBucketed = useCallback(
    ev => {
      if (!ev) return false;
      if (buckets.fp[ev.id]) return true;
      if (hasPatterns && buckets.ack[evtPattern(ev)]) return true;
      return false;
    },
    [buckets, hasPatterns],
  );

  const { rows: liveEvents, order: nextOrder } = useMemo(() => {
    const merged = new Map();
    for (const event of [...digestEvents, ...honeypotAlerts, ...anomalyEvents]) {
      if (isBucketed(event)) continue;
      const key = event.id || event.ts;
      if ((merged.get(key)?.occurrences || 0) <= (event.occurrences || 1)) merged.set(key, event);
    }
    return anomalyView(merged.values(), order.current);
  }, [digestEvents, honeypotAlerts, anomalyEvents, isBucketed]);

  useEffect(() => {
    order.current = nextOrder;
  }, [nextOrder]);

  const networkCount = liveEvents.filter(e => NETWORK_KINDS.has(e.kind)).length;
  const evilCount = liveEvents.filter(e => EVIL_KINDS.has(e.kind)).length;
  const digestChangedCount = liveEvents.filter(e => e.kind === 'digest_change').length;
  const honeypotCount = liveEvents.filter(e => e.kind === 'honeypot_probe').length;

  const bucketBadge = silentEvents.length + Object.keys(buckets.ack).length + Object.keys(buckets.fp).length;

  const resolveHoneypotIP = useCallback(
    e => {
      if (e.kind !== 'honeypot_probe') return e;
      const cur = e.dst_ip && e.dst_ip !== '0.0.0.0' ? e.dst_ip : '';
      const dst_ip = cur || honeypotIPs[`${e.src_namespace}/${e.honeypotName || e.src_pod}`] || '';
      return dst_ip === e.dst_ip ? e : { ...e, dst_ip };
    },
    [honeypotIPs],
  );

  const visible = useMemo(() => {
    let list;
    if (groupFilter === 'images') list = liveEvents.filter(e => e.kind === 'digest_change');
    else if (groupFilter === 'honeypot') list = liveEvents.filter(e => e.kind === 'honeypot_probe');
    else if (groupFilter === 'all') list = liveEvents;
    else
      list = liveEvents.filter(e => {
        if (groupFilter === 'network' && !NETWORK_KINDS.has(e.kind)) return false;
        if (groupFilter === 'evil' && !EVIL_KINDS.has(e.kind)) return false;
        if (kindFilter !== 'all' && e.kind !== kindFilter) return false;
        return true;
      });
    return list.map(resolveHoneypotIP);
  }, [liveEvents, groupFilter, kindFilter, resolveHoneypotIP]);

  const { row: selectedRow, detail } = useMemo(() => anomalySelection(visible, selectedKey), [visible, selectedKey]);

  return (
    <div className="al-page">
      {}
      <div className="al-topbar">
        <div className="al-topbar-left">
          <span className={`al-live-dot al-live-dot--${status === 'polling' && connected ? 'live' : status}`} />
          <span className="al-live-label">
            {status === 'polling' && connected
              ? 'Live'
              : status === 'polling'
                ? 'Polling'
                : status === 'error'
                  ? 'History unavailable'
                  : 'Connecting…'}
          </span>
        </div>

        <div className="al-topbar-right">
          {stats && (
            <span className="al-stat-pill">
              <b>{stats.processed?.toLocaleString()}</b> events processed
            </span>
          )}
          <button
            className={`al-pause-btn${refOpen ? ' al-pause-btn--paused' : ''}`}
            onClick={() => {
              setRefOpen(o => !o);
              setBucketsOpen(false);
            }}
            title="Reference: what becomes an anomaly and what triggers it"
          >
            ? Reference
          </button>
          <button
            className={`al-pause-btn${bucketsOpen ? ' al-pause-btn--paused' : ''}`}
            onClick={() => {
              setBucketsOpen(o => !o);
              setRefOpen(false);
            }}
            title="Silent: ACK and FP records"
          >
            Silent{bucketBadge > 0 ? ` · ${bucketBadge}` : ''}
          </button>
        </div>
      </div>

      {}
      <div className="al-counters">
        <div
          className={`al-counter al-counter--total${groupFilter === 'all' ? ' al-counter--active' : ''}`}
          onClick={() => {
            setGroupFilter('all');
            setKindFilter('all');
          }}
        >
          <span className="al-counter-n">{liveEvents.length}</span>
          <span className="al-counter-l">Loaded Events</span>
        </div>
        <div
          className={`al-counter${groupFilter === 'network' ? ' al-counter--active' : ''}`}
          onClick={() => {
            setGroupFilter('network');
            setKindFilter('all');
          }}
          title="Network syscall anomalies"
        >
          <span className={`al-counter-n ${networkCount > 0 ? 't-warning' : 't-muted'}`}>{networkCount}</span>
          <span className="al-counter-l">Network Syscalls</span>
        </div>
        <div
          className={`al-counter${groupFilter === 'evil' ? ' al-counter--active' : ''}`}
          onClick={() => {
            setGroupFilter('evil');
            setKindFilter('all');
          }}
          title="Evil / dangerous syscall anomalies"
        >
          <span className={`al-counter-n ${evilCount > 0 ? 't-danger' : 't-muted'}`}>{evilCount}</span>
          <span className="al-counter-l">Evil Syscalls</span>
        </div>
        <div
          className={`al-counter${groupFilter === 'images' ? ' al-counter--active' : ''}`}
          onClick={() => {
            setGroupFilter('images');
            setKindFilter('all');
          }}
          title="Images with digest change in the last hour"
        >
          <span className={`al-counter-n ${digestChangedCount > 0 ? 't-danger' : 't-muted'}`}>
            {digestChangedCount}
          </span>
          <span className="al-counter-l">Digest Changes</span>
        </div>
        <div
          className={`al-counter${groupFilter === 'honeypot' ? ' al-counter--active' : ''}`}
          onClick={() => {
            setGroupFilter('honeypot');
            setKindFilter('all');
          }}
          title="Honeypot connection attempts"
        >
          <span className={`al-counter-n ${honeypotCount > 0 ? 't-danger' : 't-muted'}`}>{honeypotCount}</span>
          <span className="al-counter-l">Honeypot Hits</span>
        </div>
      </div>

      {}
      <div className="al-filters">
        <span className="al-filters-label">Group:</span>
        {[
          { id: 'all', label: `All (${liveEvents.length})` },
          { id: 'network', label: `Network Syscalls (${networkCount})` },
          { id: 'evil', label: `Evil Syscalls (${evilCount})` },
          { id: 'images', label: `Images (${digestChangedCount})` },
          { id: 'honeypot', label: `Honeypot Hits (${honeypotCount})` },
        ].map(g => (
          <button
            key={g.id}
            className={`al-filter-btn${groupFilter === g.id ? ' al-filter-btn--active' : ''}`}
            onClick={() => {
              setGroupFilter(g.id);
              setKindFilter('all');
            }}
          >
            {g.label}
          </button>
        ))}
        {groupFilter !== 'all' && groupFilter !== 'images' && (
          <>
            <span className="al-filters-sep">·</span>
            <span className="al-filters-label">Kind:</span>
            {['all', ...Object.keys(KIND_META).filter(k => KIND_META[k].group === groupFilter)].map(k => (
              <button
                key={k}
                className={`al-filter-btn${kindFilter === k ? ' al-filter-btn--active' : ''}`}
                onClick={() => setKindFilter(k)}
              >
                {k === 'all' ? 'All' : KIND_META[k].label}
              </button>
            ))}
          </>
        )}
      </div>

      {}
      <div className="al-body">
        {}
        <AlertsList
          visible={visible}
          status={status}
          groupFilter={groupFilter}
          kindFilter={kindFilter}
          loadingOlder={busy.older}
          loadOlder={before ? () => loadPage(false, before).catch(pagingError) : null}
          selected={selectedRow}
          setSelected={select}
          ackEvent={ackEvent}
          fpEvent={fpEvent}
          deleteEvent={deleteEvent}
        />
        {}
        {refOpen ? (
          <KindReference onClose={() => setRefOpen(false)} />
        ) : bucketsOpen ? (
          <BucketsPanel
            buckets={buckets}
            silentEvents={silentEvents}
            loadingOlder={busy.silent}
            loadOlder={silentBefore ? () => loadPage(true, silentBefore).catch(pagingError) : null}
            tab={bucketsTab}
            setTab={setBucketsTab}
            onClose={() => setBucketsOpen(false)}
            onRestore={restoreFromBucket}
            onRestoreEvent={restoreEvent}
          />
        ) : (
          <AlertDetail
            onAck={ackEvent}
            onFp={fpEvent}
            onDelete={deleteEvent}
            selected={detail}
            bucketsOpen={bucketsOpen}
            setSelected={select}
          />
        )}
      </div>
    </div>
  );
}
