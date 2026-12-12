import { apiFetch, sseUrl } from '../data/cluster';
import { subscribeEvents } from '../data/eventStream.mjs';
import { appendViolation, readViolationHistory, reconcileHistory, honeypotIdentity } from './violationHistory.mjs';
import { createContext, useContext, useState, useEffect, useRef, useCallback, useMemo } from 'react';
import { fetchStats, fetchComponents, fetchK8sMetrics, fetchKafkaStats } from '../data/bridge';
import { reconcileRules } from '../data/syscalls';
import { useAnomalyFeed } from './useAnomalyFeed';
import { clearedBy } from '../pages/forensics/podEventIdentity';
import { useApp } from './AppContext';

const BridgeCtx = createContext(null);
export const useBridge = () => useContext(BridgeCtx);

const MAX_EVENTS = 10_000;
function normalizeViolation(row) {
  const raw = row.data && typeof row.data === 'object' ? row.data : {};
  return {
    ...raw,
    ts: row.lastSeen || raw.ts || row.ts,
    sev: (row.sev || 'medium').toUpperCase(),
    _matchedRule: { id: row.ruleId, name: row.ruleName, sev: row.sev },
    _ruleId: row.ruleId,
    _ruleName: row.ruleName,
    _fp: row.fingerprint || '',
  };
}

function normalizeAuditViolation(row) {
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
    timestamp: row.lastSeen || raw.timestamp || row.ts,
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
}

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
  const anomalyFeed = useAnomalyFeed();
  const { events: anomalyEvents, publish: publishAnomaly } = anomalyFeed;
  const [honeypotEvents, setHoneypotEvents] = useState([]);
  const [snapshot, setSnapshot] = useState(null);
  const [sensorOnline, setSensorOnline] = useState(false);
  const [lastUpdated, setLastUpdated] = useState(null);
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
  const cutoffs = useRef([]);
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
      if (cutoffs.current.some(c => clearedBy(event, c))) return;
      pendingEventsRef.current.push(event);
      if (flushTimerRef.current === null) {
        flushTimerRef.current = setTimeout(flushTraceeEvents, 250);
      }
    },
    [flushTraceeEvents],
  );

  useEffect(() => {
    let alive = true;
    let arrival = 0;
    const restored = new Set();
    const seenHits = new Set();
    let historyRequest, historyRetry;
    let historyAgain = false;
    const loadHistory = async () => {
      if (!alive) return;
      if (historyRequest) {
        historyAgain = true;
        return;
      }
      clearTimeout(historyRetry);
      const controller = new AbortController();
      historyRequest = controller;
      const since = arrival;
      const signal = AbortSignal.any([controller.signal, AbortSignal.timeout(30000)]);
      const request = async url => {
        signal.throwIfAborted();
        const response = await apiFetch(url, { signal, cache: 'no-store' });
        if (!response.ok) throw new Error('History unavailable');
        return response.json();
      };
      const restore = async (type, normalize, apply) => {
        const rows = await readViolationHistory(type, request);
        if (!alive || signal.aborted) return;
        const loaded = rows.map(normalize);
        restored.add(type);
        apply(previous => reconcileHistory(loaded, previous, since));
      };
      const results = await Promise.allSettled([
        restore('syscall', normalizeViolation, setViolations),
        restore('audit', normalizeAuditViolation, setAuditViolations),
        request('/v1/selected-runtime-events?limit=' + MAX_EVENTS).then(data => {
          if (alive && !signal.aborted) (data.events || []).forEach(e => queueTraceeEvent(normalizeTraceeEvent(e)));
        }),
      ]);
      historyRequest = null;
      if (!alive) return;
      if (historyAgain) {
        historyAgain = false;
        void loadHistory();
      } else if (results.some(r => r.status === 'rejected')) {
        historyRetry = setTimeout(loadHistory, 30000);
      }
    };
    const sensorResponded = () => {
      setSensorOnline(true);
      setLastUpdated(new Date());
    };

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
      const timeout = setTimeout(() => request.abort(), 15000);
      try {
        const response = await apiFetch('/sensor/api/snapshot', {
          credentials: 'same-origin',
          signal: request.signal,
          headers: snapshotTag ? { 'If-None-Match': snapshotTag } : {},
        });
        if (!alive || request.signal.aborted) return;
        if (response.status === 304) return sensorResponded();
        if (!response.ok) throw new Error(String(response.status));
        const tag = response.headers.get('etag');
        if (tag && tag === snapshotTag) return sensorResponded();
        const data = await response.json();
        if (alive && !request.signal.aborted) {
          sensorResponded();
          snapshotTag = tag;
          setSnapshot(data);
        }
      } catch {
        if (alive) {
          setSensorOnline(false);
          snapshotRetry = setTimeout(loadSnapshot, 10000);
        }
      } finally {
        clearTimeout(timeout);
        snapshotRequest = null;
        if (alive && snapshotChanged) {
          snapshotChanged = false;
          void loadSnapshot();
        }
      }
    };
    const connect = () =>
      subscribeEvents(sseUrl('/v1/stream?snapshot=ref&replay=mark'), {
        onOpen(reconnected) {
          setConnected(true);
          if (reconnected) {
            void loadSnapshot();
            void loadHistory();
          }
        },
        onError(failures) {
          setConnected(false);
          if (failures % 3 === 0) {
            apiFetch('/auth/me', { credentials: 'same-origin' })
              .then(r => {
                if (alive && r.status === 401) window.dispatchEvent(new Event('sw-auth-failed'));
              })
              .catch(() => {});
          }
        },
        onMessage(ev) {
          let msg;
          try {
            msg = JSON.parse(ev.data);
          } catch {
            return;
          }
          const { type, data } = msg;
          if (!data) return;

          if (localStorage.getItem('swSseDebug') === '1') {
            console.debug(
              '[sse]',
              type,
              type === 'sensor_snapshot' ? `${ev.data.length}b` : data.rule || data.id || '',
            );
          }

          switch (type) {
            case 'tracee_event': {
              queueTraceeEvent(normalizeTraceeEvent(data));
              break;
            }

            case 'violation': {
              if (msg.replay && restored.has('syscall')) return;
              const raw = typeof data.event === 'object' ? data.event : {};
              const v = {
                ...raw,
                sev: (data.sev || 'medium').toUpperCase(),
                _matchedRule: { id: data.ruleId, name: data.rule, sev: data.sev },
                _ruleId: data.ruleId,
                _ruleName: data.rule,
                _fp: data.fingerprint || '',
                _arrival: msg.replay ? 0 : ++arrival,
              };
              setViolations(prev => appendViolation(prev, v));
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
              if (msg.replay && restored.has('audit')) return;
              const v = {
                ...data,
                sev: (data.sev || 'HIGH').toUpperCase(),
                _matchedRule: { id: data.ruleId, name: data.policy, sev: data.sev },
                _ruleId: data.ruleId,
                _ruleName: data.policy,
                _fp: data.fingerprint || '',
                _arrival: msg.replay ? 0 : ++arrival,
                _eventId: data.eventId,
              };
              setAuditViolations(prev => appendViolation(prev, v));
              break;
            }

            case 'sensor_snapshot_ref':
              void loadSnapshot();
              break;
            case 'sensor_snapshot':
              setSnapshot(data);
              sensorResponded();
              break;

            case 'anomaly_event':
              publishAnomaly(data);
              break;
            case 'anomaly_silenced':
              publishAnomaly(data, true);
              break;

            case 'honeypot_event': {
              const id = honeypotIdentity(data);
              if (seenHits.has(id)) return;
              seenHits.add(id);
              if (seenHits.size > 5000) seenHits.delete(seenHits.values().next().value);
              setHoneypotEvents(prev => [...prev, data].slice(-1000));
              if (msg.replay) return;
              const svc = data.server || data.dest_port || '?';
              const src = data.src_ip || '?';
              toast('error', `Honeypot hit: ${data.honeypotName}`, `${src} → ${svc}`);
              break;
            }

            default:
              break;
          }
        },
      });

    // SSE can be idle or reconnecting. Fetch immediately and reconcile
    // missed notifications with a conditional request.
    void loadSnapshot();
    const snapshotPoll = setInterval(loadSnapshot, 90000);
    void loadHistory();
    const disconnect = connect();
    return () => {
      clearInterval(snapshotPoll);
      clearTimeout(snapshotRetry);
      snapshotRequest?.abort();
      alive = false;
      clearTimeout(historyRetry);
      historyRequest?.abort();
      disconnect();
      clearTimeout(flushTimerRef.current);
      flushTimerRef.current = null;
    };
  }, [publishAnomaly, queueTraceeEvent, toast]);

  useEffect(() => {
    const handler = () => setRulesVersion(v => v + 1);
    window.addEventListener('sw-rules-changed', handler);
    return () => window.removeEventListener('sw-rules-changed', handler);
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

  const clearAnomalies = anomalyFeed.clearPod;
  const clearPodHistory = useCallback(
    (ns, pod, uid, ids, clearedAt) => {
      const cutoff = { ns, pod, uid, ids, at: Date.parse(clearedAt) || Date.now() };
      cutoffs.current = [...cutoffs.current.filter(c => c.at > cutoff.at - 86_400_000), cutoff];
      const keep = e => !clearedBy(e, cutoff);
      pendingEventsRef.current = pendingEventsRef.current.filter(keep);
      setEvents(prev => prev.filter(keep));
      clearAnomalies(cutoff);
    },
    [clearAnomalies],
  );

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
      anomalyFeed,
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
      sensorOnline,
      lastUpdated,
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
      anomalyFeed,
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
      sensorOnline,
      lastUpdated,
    ],
  );

  return <BridgeCtx.Provider value={value}>{children}</BridgeCtx.Provider>;
}
