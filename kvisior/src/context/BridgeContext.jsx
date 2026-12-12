import { apiFetch, sseUrl } from '../data/cluster';
import { createContext, useContext, useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { fetchStats, fetchComponents, fetchK8sMetrics, fetchKafkaStats } from '../data/bridge';
import { reconcileRules } from '../data/syscalls';
import { useApp } from './AppContext';

const BridgeCtx = createContext(null);
export const useBridge = () => useContext(BridgeCtx);

const MAX_EVENTS = 10_000;
const PAGE_SIZE = 1_000;
const HISTORY_CAP = 20_000;

async function fetchPaged(url, pick) {
  const out = [];
  let since = 0;
  while (out.length < HISTORY_CAP) {
    const r = await apiFetch(url(since, PAGE_SIZE), { credentials: 'same-origin' });
    if (!r.ok) break;
    const rows = pick(await r.json()) || [];
    if (!rows.length) break;
    out.push(...rows);
    const last = rows.reduce((m, x) => Math.max(m, Number(x.id) || 0), 0);
    if (rows.length < PAGE_SIZE || last <= since) break;
    since = last;
  }
  return out;
}

const eventKey = e => String(e.forensicGroup ?? e.event_id ?? e.id ?? e.ts ?? '');
function normalizeTraceeEvent(data) {
  const parsed = data.ts ? new Date(data.ts) : null;
  return {
    ...data,
    time: parsed ? parsed.toLocaleString() : '—',
    _tsMs: parsed ? parsed.getTime() : 0,
    pod: data.pod || data.container || '—',
    namespace: data.namespace || '—',
    node: data.node || '—',
    process: data.process || '—',
    execpath: data.execpath || '—',
    cmdline: data.cmdline || '',
  };
}
const TS_WINDOW = 60;

function pushCapped(arr, item) {
  const next = [...arr, item];
  return next.length > TS_WINDOW ? next.slice(next.length - TS_WINDOW) : next;
}

export function BridgeProvider({ children }) {
  const { toast } = useApp();
  const [connected, setConnected] = useState(false);
  const [events, setEvents] = useState([]);
  const [violations, setViolations] = useState([]);
  const [auditEvents, setAuditEvents] = useState([]);
  const [auditViolations, setAuditViolations] = useState([]);
  const [anomalyEvents, setAnomalyEvents] = useState([]);
  const [honeypotEvents, setHoneypotEvents] = useState([]);
  const [snapshot, setSnapshot] = useState(null);
  const [stats, setStats] = useState(null);
  const [components, setComponents] = useState([]);
  const [rulesVersion, setRulesVersion] = useState(0);
  const [k8sMetrics, setK8sMetrics] = useState(null);
  const [kafkaStats, setKafkaStats] = useState(null);
  const [k8sSeries, setK8sSeries] = useState({});
  const [kafkaSeries, setKafkaSeries] = useState({
    totalLag: [],
    totalMessages: [],
    producerBuffered: [],
  });

  const statsRef = useRef(null);
  useEffect(() => {
    statsRef.current = stats;
  }, [stats]);

  const pendingEventsRef = useRef([]);
  const flushTimerRef = useRef(null);

  const flushTraceeEvents = useCallback(() => {
    flushTimerRef.current = null;
    const pending = pendingEventsRef.current;
    if (pending.length === 0) return;
    pendingEventsRef.current = [];
    setEvents(prev => {
      const key = e => e.forensicGroup ?? e.event_id ?? e.id ?? e.ts;
      const byId = new Map(prev.map(e => [key(e), e]));
      for (const e of pending) {
        const id = key(e);
        if (!e.forensicGroup || (e.repeatCount ?? 1) >= (byId.get(id)?.repeatCount ?? 1)) byId.set(id, e);
      }
      return [...byId.values()].sort((a, b) => b._tsMs - a._tsMs).slice(0, MAX_EVENTS);
    });
  }, []);

  const queueTraceeEvent = useCallback(
    event => {
      pendingEventsRef.current.push(event);
      if (flushTimerRef.current === null) {
        flushTimerRef.current = setTimeout(flushTraceeEvents, 250);
      }
    },
    [flushTraceeEvents],
  );

  useEffect(() => {
    let es = null;
    let retryTimer = null;
    let delay = 2_000;
    let alive = true;
    let errorCount = 0;

    let snapshotRequest;
    let snapshotTag;
    let snapshotRetry;
    let snapshotChanged = false;
    const loadSnapshot = async () => {
      if (!alive) return;
      if (snapshotRequest) {
        snapshotChanged = true;
        return;
      }
      clearTimeout(snapshotRetry);
      const request = new AbortController();
      snapshotRequest = request;
      try {
        const response = await apiFetch('/sensor/api/snapshot', {
          credentials: 'same-origin',
          signal: request.signal,
          headers: snapshotTag ? { 'If-None-Match': snapshotTag } : {},
        });
        if (response.status === 304) return;
        if (!response.ok) throw new Error(String(response.status));
        const tag = response.headers.get('etag');
        if (tag && tag === snapshotTag) return;
        const data = await response.json();
        if (alive && !request.signal.aborted) {
          snapshotTag = tag;
          setSnapshot(data);
        }
      } catch {
        if (alive) snapshotRetry = setTimeout(loadSnapshot, 10000);
      } finally {
        snapshotRequest = null;
        if (alive && snapshotChanged) {
          snapshotChanged = false;
          void loadSnapshot();
        }
      }
    };
    const connect = () => {
      if (!alive) return;
      es = new EventSource(sseUrl('/v1/stream?snapshot=ref'));

      es.onopen = () => {
        void loadSnapshot();
        setConnected(true);
        delay = 2_000;
        errorCount = 0;
        apiFetch(`/v1/selected-runtime-events?limit=${MAX_EVENTS}`, { credentials: 'same-origin' })
          .then(r => (r.ok ? r.json() : Promise.reject(new Error('runtime history unavailable'))))
          .then(data => {
            if (alive) (data.events || []).forEach(e => queueTraceeEvent(normalizeTraceeEvent(e)));
          })
          .catch(() => {});
      };

      es.onerror = () => {
        setConnected(false);
        es.close();
        errorCount++;
        if (errorCount % 3 === 0) {
          apiFetch('/auth/me', { credentials: 'same-origin' })
            .then(r => {
              if (r.status === 401) window.dispatchEvent(new Event('sw-auth-failed'));
            })
            .catch(() => {});
        }
        if (!alive) return;
        retryTimer = setTimeout(connect, delay);
        delay = Math.min(delay * 2, 30_000);
      };

      es.onmessage = ev => {
        let msg;
        try {
          msg = JSON.parse(ev.data);
        } catch {
          return;
        }
        const { type, data } = msg;
        if (!data) return;

        if (localStorage.getItem('swSseDebug') === '1') {
          console.debug('[sse]', type, type === 'sensor_snapshot' ? `${ev.data.length}b` : data.rule || data.id || '');
        }

        switch (type) {
          case 'tracee_event': {
            queueTraceeEvent(normalizeTraceeEvent(data));
            break;
          }

          case 'violation': {
            const raw = typeof data.event === 'object' ? data.event : {};
            const v = {
              ...raw,
              sev: (data.sev || 'medium').toUpperCase(),
              _matchedRule: { id: data.ruleId, name: data.rule, sev: data.sev },
              _ruleId: data.ruleId,
              _ruleName: data.rule,
              _fp: data.fingerprint || '',
            };
            setViolations(prev => {
              if (v._fp) {
                if (prev.some(x => x._fp === v._fp)) return prev;
              } else if (v.id != null || v.ts != null) {
                const key = `${v.id ?? v.ts}_${v._ruleId ?? ''}`;
                if (prev.some(x => `${x.id ?? x.ts}_${x._ruleId ?? ''}` === key)) return prev;
              }
              return [...prev, v].slice(-HISTORY_CAP);
            });
            break;
          }

          case 'audit_event': {
            if (!data.id) return;
            setAuditEvents(prev => {
              const byId = new Map(prev.map(e => [e.id, e]));
              byId.set(data.id, data);
              return [...byId.values()].slice(-5_000);
            });
            break;
          }

          case 'audit_violation': {
            const v = {
              ...data,
              sev: (data.sev || 'HIGH').toUpperCase(),
              _matchedRule: { id: data.ruleId, name: data.policy, sev: data.sev },
              _ruleId: data.ruleId,
              _ruleName: data.policy,
              _fp: data.fingerprint || '',
              _eventId: data.eventId,
            };
            setAuditViolations(prev => {
              if (v._fp) {
                if (prev.some(x => x._fp === v._fp)) return prev;
              }
              return [...prev, v].slice(-HISTORY_CAP);
            });
            break;
          }

          case 'sensor_snapshot_ref':
            void loadSnapshot();
            break;
          case 'sensor_snapshot':
            setSnapshot(data);
            break;

          case 'anomaly_event': {
            setAnomalyEvents(prev => {
              const key = eventKey(data);
              const index = key ? prev.findIndex(e => eventKey(e) === key) : -1;
              if (index >= 0) {
                if ((data.occurrences || 1) <= (prev[index].occurrences || 1)) return prev;
                const updated = prev.slice();
                updated[index] = data;
                return updated;
              }
              return [...prev, data].slice(-HISTORY_CAP);
            });
            break;
          }

          case 'honeypot_event': {
            setHoneypotEvents(prev => {
              const exists = prev.some(
                e => e.honeypotName === data.honeypotName && e.timestamp === data.timestamp && e.src_ip === data.src_ip,
              );
              if (exists) return prev;
              return [...prev, data].slice(-1_000);
            });
            const svc = data.server || data.dest_port || '?';
            const src = data.src_ip || '?';
            toast('error', `Honeypot hit: ${data.honeypotName}`, `${src} → ${svc}`);
            break;
          }

          default:
            break;
        }
      };
    };

    connect();
    return () => {
      clearTimeout(snapshotRetry);
      snapshotRequest?.abort();
      alive = false;
      clearTimeout(retryTimer);
      es?.close();
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    };
  }, []);

  useEffect(() => {
    const handler = () => setRulesVersion(v => v + 1);
    window.addEventListener('sw-rules-changed', handler);
    return () => window.removeEventListener('sw-rules-changed', handler);
  }, []);

  useEffect(() => {
    let alive = true;
    fetchPaged(
      (since, limit) => `/v1/violations?type=syscall&limit=${limit}&since=${since}`,
      d => d?.violations,
    )
      .then(rows => {
        if (!alive) return;
        const loaded = rows.map(row => {
          const raw = row.data && typeof row.data === 'object' ? row.data : {};
          return {
            ...raw,
            sev: (row.sev || 'medium').toUpperCase(),
            _matchedRule: { id: row.ruleId, name: row.ruleName, sev: row.sev },
            _ruleId: row.ruleId,
            _ruleName: row.ruleName,
            _fp: row.fingerprint || '',
          };
        });
        setViolations(prev => {
          const seen = new Set(prev.map(x => x._fp).filter(Boolean));
          const merged = [...prev];
          for (const v of loaded) {
            if (v._fp && seen.has(v._fp)) continue;
            if (v._fp) seen.add(v._fp);
            merged.push(v);
          }
          return merged.slice(-HISTORY_CAP);
        });
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    let alive = true;
    fetchPaged(
      (since, limit) => `/v1/violations?type=audit&limit=${limit}&since=${since}`,
      d => d?.violations,
    )
      .then(rows => {
        if (!alive) return;
        const loaded = rows.map(row => {
          const raw = row.data && typeof row.data === 'object' ? row.data : {};
          return {
            _eventId: raw.id,
            policy: row.ruleName,
            ruleId: row.ruleId,
            sev: (row.sev || 'HIGH').toUpperCase(),
            kind: raw.kind,
            resource: raw.resource,
            webhookType: raw.webhookType,
            ns: row.ns || raw.namespace,
            name: row.pod || raw.name,
            user: raw.user,
            serviceAccount: raw.serviceAccount,
            timestamp: raw.timestamp || row.ts,
            uid: raw.uid,
            resourceVersion: raw.resourceVersion,
            source: raw.source,
            groups: raw.groups,
            sourceIPs: raw.sourceIPs,
            userAgent: raw.userAgent,
            commands: raw.commands,
            container: raw.container,
            ports: raw.ports,
            hits: row.hits,
            _matchedRule: { id: row.ruleId, name: row.ruleName, sev: row.sev },
            _ruleId: row.ruleId,
            _ruleName: row.ruleName,
            _fp: row.fingerprint || '',
          };
        });
        setAuditViolations(prev => {
          const seen = new Set(prev.map(x => x._fp).filter(Boolean));
          const merged = [...prev];
          for (const v of loaded) {
            if (v._fp && seen.has(v._fp)) continue;
            if (v._fp) seen.add(v._fp);
            merged.push(v);
          }
          return merged.slice(-HISTORY_CAP);
        });
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    let alive = true;
    apiFetch('/anomaly/api/anomalies?latest=200', { credentials: 'same-origin' })
      .then(async r => (r.ok ? (await r.json()).events || [] : []))
      .then(rows => {
        if (!alive) return;
        setAnomalyEvents(prev => {
          const seen = new Set(prev.map(eventKey).filter(Boolean));
          const merged = [...prev];
          for (const e of rows) {
            const key = eventKey(e);
            if (key && seen.has(key)) continue;
            if (key) seen.add(key);
            merged.push(e);
          }
          return merged.slice(-HISTORY_CAP);
        });
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    let prev = null;
    const poll = async () => {
      try {
        const next = await fetchStats();
        const now = Date.now();
        if (prev && next && typeof next.events_total === 'number') {
          const dt = (now - prev.ts) / 1000;
          const dn = next.events_total - prev.events_total;
          if (dt > 0) next.events_per_sec = Math.max(0, dn / dt);
        }
        prev = { events_total: next?.events_total || 0, ts: now };
        setStats(next);
      } catch {}
    };
    poll();
    const t = setInterval(poll, 5_000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const poll = async () => {
      try {
        const r = await fetchComponents();
        setComponents(Array.isArray(r?.components) ? r.components : []);
      } catch {}
    };
    poll();
    const t = setInterval(poll, 10_000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const poll = async () => {
      try {
        const data = await fetchK8sMetrics();
        setK8sMetrics(data);
        const ts = data.ts || Math.floor(Date.now() / 1000);
        setK8sSeries(prev => {
          const next = { ...prev };
          let totalCPU = 0,
            totalMem = 0,
            totalRst = 0;
          for (const c of data.components || []) {
            totalCPU += c.cpu_milli || 0;
            totalMem += c.mem_bytes || 0;
            totalRst += c.restarts_total || 0;
            const s = next[c.id] || { cpu: [], mem: [], rst: [] };
            next[c.id] = {
              cpu: pushCapped(s.cpu, { x: ts, y: c.cpu_milli || 0 }),
              mem: pushCapped(s.mem, { x: ts, y: c.mem_bytes || 0 }),
              rst: pushCapped(s.rst, { x: ts, y: c.restarts_total || 0 }),
            };
          }
          const ov = next.__overall || { cpu: [], mem: [], rst: [] };
          next.__overall = {
            cpu: pushCapped(ov.cpu, { x: ts, y: totalCPU }),
            mem: pushCapped(ov.mem, { x: ts, y: totalMem }),
            rst: pushCapped(ov.rst, { x: ts, y: totalRst }),
          };
          return next;
        });
      } catch {}
    };
    poll();
    const t = setInterval(poll, 10_000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const poll = async () => {
      try {
        const data = await fetchKafkaStats();
        setKafkaStats(data);
        const ts = data.ts || Math.floor(Date.now() / 1000);
        const k = data.kafka || {};
        setKafkaSeries(prev => ({
          totalLag: pushCapped(prev.totalLag, { x: ts, y: k.total_lag || 0 }),
          totalMessages: pushCapped(prev.totalMessages, { x: ts, y: k.total_messages || 0 }),
          producerBuffered: pushCapped(prev.producerBuffered, {
            x: ts,
            y: statsRef.current?.kafka_buffered_records || 0,
          }),
        }));
      } catch {}
    };
    poll();
    const t = setInterval(poll, 10_000);
    return () => clearInterval(t);
  }, []);

  useEffect(() => {
    const sweep = () => {
      const cutoff = Date.now() - 24 * 60 * 60 * 1000;
      setEvents(prev =>
        prev.filter(e => {
          const t = new Date(e.ts).getTime();
          return Number.isNaN(t) || t > cutoff;
        }),
      );
    };
    const t = setInterval(sweep, 5 * 60 * 1000);
    return () => clearInterval(t);
  }, []);

  const clearPodHistory = useCallback((ns, pod, podUID, containerID) => {
    const keep = e => {
      if (e.namespace !== ns || e.pod !== pod) return true;
      const uid = e.podUID || e.pod_uid;
      if (uid) return uid !== podUID;
      return !containerID || (e.containerId || e.container_id) !== containerID;
    };
    pendingEventsRef.current = pendingEventsRef.current.filter(keep);
    setEvents(prev => prev.filter(keep));
  }, []);

  const clearTraceeEvents = useCallback(() => {
    pendingEventsRef.current = [];
    setEvents([]);
    setViolations([]);
  }, []);

  const clearAuditEvents = useCallback(() => {
    setAuditEvents([]);
    setAuditViolations([]);
  }, []);

  useEffect(() => {
    reconcileRules().catch(() => {});
  }, []);

  const syscallStats = useMemo(() => {
    const m = {};
    events.forEach(e => {
      const k = e.syscall || e.name || 'unknown';
      m[k] = (m[k] || 0) + 1;
    });
    return m;
  }, [events]);

  const nsStats = useMemo(() => {
    const m = {};
    events.forEach(e => {
      const k = e.namespace || 'unknown';
      if (!m[k]) m[k] = { ns: k, total: 0, critical: 0, high: 0 };
      m[k].total++;
      if (e.severity === 'critical') m[k].critical++;
      if (e.severity === 'high') m[k].high++;
    });
    return Object.values(m).sort((a, b) => b.total - a.total);
  }, [events]);

  const nodeStats = useMemo(() => {
    const m = {};
    events.forEach(e => {
      const k = e.node || 'unknown';
      m[k] = (m[k] || 0) + 1;
    });
    return m;
  }, [events]);

  const ruleHits = useMemo(() => {
    const hits = {};
    violations.forEach(v => {
      if (v._ruleId) hits[v._ruleId] = (hits[v._ruleId] || 0) + 1;
    });
    return hits;
  }, [violations, rulesVersion]);

  const auditHits = useMemo(() => {
    const hits = {};
    auditViolations.forEach(v => {
      if (v._ruleId) hits[v._ruleId] = (hits[v._ruleId] || 0) + 1;
    });
    return hits;
  }, [auditViolations, rulesVersion]);

  const getMatchedRules = useCallback(
    rawEvent => {
      const id = rawEvent?.id ?? rawEvent?.ts;
      const matched = violations.filter(v => (v.id ?? v.ts) === id);
      return matched.map(v => v._matchedRule).filter(Boolean);
    },
    [violations, rulesVersion],
  );

  const seenNamespaces = useMemo(() => [...new Set(events.map(e => e.namespace).filter(Boolean))].sort(), [events]);
  const seenPods = useMemo(() => [...new Set(events.map(e => e.pod).filter(Boolean))].sort(), [events]);

  const removeViolation = useCallback(fp => {
    if (fp) setViolations(prev => prev.filter(v => v._fp !== fp));
  }, []);
  const removeAuditViolation = useCallback(fp => {
    if (fp) setAuditViolations(prev => prev.filter(v => v._fp !== fp));
  }, []);

  const allViolations = useMemo(() => [...violations, ...auditViolations], [violations, auditViolations]);

  const counts = useMemo(
    () => ({
      critical: allViolations.filter(v => v.sev === 'CRITICAL').length,
      high: allViolations.filter(v => v.sev === 'HIGH').length,
      medium: allViolations.filter(v => v.sev === 'MEDIUM').length,
      low: allViolations.filter(v => v.sev === 'LOW').length,
      total: allViolations.length,
      active: 0,
    }),
    [allViolations],
  );

  const value = useMemo(
    () => ({
      connected,
      events,
      violations,
      auditViolations,
      stats,
      components,
      counts,
      syscallStats,
      nsStats,
      nodeStats,
      ruleHits,
      auditHits,
      auditEvents,
      anomalyEvents,
      honeypotEvents,
      getMatchedRules,
      seenNamespaces,
      seenPods,
      rulesVersion,
      k8sMetrics,
      kafkaStats,
      k8sSeries,
      kafkaSeries,
      clearTraceeEvents,
      clearPodHistory,
      clearAuditEvents,
      removeViolation,
      removeAuditViolation,
      snapshot,
    }),
    [
      connected,
      events,
      violations,
      auditViolations,
      stats,
      components,
      counts,
      syscallStats,
      nsStats,
      nodeStats,
      ruleHits,
      auditHits,
      auditEvents,
      anomalyEvents,
      honeypotEvents,
      getMatchedRules,
      seenNamespaces,
      seenPods,
      rulesVersion,
      k8sMetrics,
      kafkaStats,
      k8sSeries,
      kafkaSeries,
      clearTraceeEvents,
      clearPodHistory,
      clearAuditEvents,
      removeViolation,
      removeAuditViolation,
      snapshot,
    ],
  );

  return <BridgeCtx.Provider value={value}>{children}</BridgeCtx.Provider>;
}
