import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { sseUrl } from '../../data/cluster';
import { subscribeEvents } from '../../data/eventStream.mjs';
import { mergeAuditWindow } from './windowEvents.mjs';
import { fetchEvents, fetchSummary } from './api';
import { EventDetail, EventTable, isDanger, normalizeEvent, num, objText } from './shared';

const WINDOW_SIZES = [100, 200, 500];
const SCROLL_HOLD = 60;

export function Monitoring({
  ruleNames,
  apiLogConnected,
  canEdit,
  onInvestigate,
  onCreateRule,
  onSilence,
  onOlder,
  onDangerCount,
}) {
  const [events, setEvents] = useState([]);
  const [pending, setPending] = useState(0);
  const [windowSize, setWindowSize] = useState(200);
  const [paused, setPaused] = useState(false);
  const [dangerOnly, setDangerOnly] = useState(false);
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState(null);
  const [lastHour, setLastHour] = useState(null);
  const [error, setError] = useState('');
  const [loaded, setLoaded] = useState(false);
  const [connected, setConnected] = useState(false);
  const [refresh, setRefresh] = useState(0);
  const changes = useRef(null);
  const [fresh, setFresh] = useState(() => new Set());

  const boxRef = useRef(null);
  const bufferRef = useRef([]);
  const pausedRef = useRef(false);
  const sizeRef = useRef(windowSize);
  pausedRef.current = paused;
  sizeRef.current = windowSize;

  const flush = useCallback(() => {
    const incoming = bufferRef.current;
    if (!incoming.length) return;
    bufferRef.current = [];
    setPending(0);
    setFresh(new Set(incoming.map(e => e.key)));
    if (changes.current) for (const row of incoming) changes.current.set(row.uid, row);
    setEvents(prev => mergeAuditWindow(incoming, prev, sizeRef.current));
  }, []);

  useEffect(() => {
    if (paused) return;
    const controller = new AbortController();
    const pending = new Map();
    changes.current = pending;
    setLoaded(false);
    fetchEvents(
      { hours: 24, limit: windowSize },
      {
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]),
      },
    )
      .then(data => {
        if (controller.signal.aborted) return;
        const rows = (data.events || []).map(r => normalizeEvent(r.data, r));
        // Apply live updates and silences that arrived after this request began.
        const current = rows.flatMap(row => {
          const change = pending.get(row.uid);
          if (typeof change === 'function') return [change(row)];
          return change === undefined ? [row] : [];
        });
        const incoming = [...pending.values()].filter(row => row && typeof row !== 'function');
        const latest = mergeAuditWindow(incoming, current, windowSize);
        setEvents(latest);
        setSelected(
          prev => latest.find(row => row.uid && row.uid === prev?.uid) || latest.find(isDanger) || latest[0] || null,
        );
        setError('');
      })
      .catch(e => !controller.signal.aborted && setError(e.message))
      .finally(() => {
        if (!controller.signal.aborted) {
          changes.current = null;
          setLoaded(true);
        }
      });
    return () => {
      controller.abort();
      changes.current = null;
    };
  }, [windowSize, refresh, paused]);

  useEffect(() => {
    let alive = true;
    const load = () =>
      fetchSummary({ hours: 1, buckets: 1 })
        .then(d => alive && setLastHour(d.total))
        .catch(() => {});
    load();
    const t = setInterval(load, 30000);
    return () => {
      alive = false;
      clearInterval(t);
    };
  }, []);

  useEffect(() => {
    if (paused) return;
    return subscribeEvents(sseUrl('/v1/stream?snapshot=ref&feed=audit&replay=none'), {
      onOpen() {
        setConnected(true);
        // Close the gap between the initial GET and the SSE handshake.
        setRefresh(v => v + 1);
      },
      onError() {
        setConnected(false);
      },
      onMessage(msg) {
        let parsed;
        try {
          parsed = JSON.parse(msg.data);
        } catch {
          return;
        }
        const { type, data } = parsed;
        if (!data) return;
        if (type === 'audit_event') {
          if (pausedRef.current) return;
          const row = normalizeEvent(data);
          bufferRef.current.push(row);
          if (bufferRef.current.length > sizeRef.current) bufferRef.current.shift();
          if (boxRef.current && boxRef.current.scrollTop > SCROLL_HOLD) {
            setPending(bufferRef.current.length);
            return;
          }
          flush();
        } else if (type === 'audit_event_silenced') {
          changes.current?.set(data.id, null);
          bufferRef.current = bufferRef.current.filter(ev => ev.uid !== data.id);
          setPending(p => Math.min(p, bufferRef.current.length));
          setEvents(prev => prev.filter(ev => ev.uid !== data.id));
          setSelected(prev => (prev && prev.uid === data.id ? null : prev));
        } else if (type === 'audit_event_update') {
          const patch = ev => {
            if (ev.uid !== data.id) return ev;
            return normalizeEvent(
              { ...ev.raw, ...data, id: ev.uid },
              { id: undefined, ts: ev.ts, origin: 'both', ruleId: data.ruleId || ev.ruleId, sev: data.sev || ev.sev },
            );
          };
          const pending = changes.current?.get(data.id);
          if (changes.current && pending !== null) {
            changes.current.set(data.id, pending && typeof pending !== 'function' ? patch(pending) : patch);
          }
          bufferRef.current = bufferRef.current.map(patch);
          setEvents(prev =>
            prev.map(ev => {
              const next = patch(ev);
              return next === ev ? ev : { ...next, key: ev.key };
            }),
          );
          setSelected(prev => (prev && prev.uid === data.id ? { ...patch(prev), key: prev.key } : prev));
        }
      },
    });
  }, [flush, paused]);

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter(ev => {
      if (dangerOnly && !isDanger(ev)) return false;
      if (!q) return true;
      const rule = (ev.ruleName || ruleNames[ev.ruleId] || '').toLowerCase();
      return `${ev.kind} ${objText(ev)} ${ev.user} ${ev.ip} ${ev.agent}`.toLowerCase().includes(q) || rule.includes(q);
    });
  }, [events, search, dangerOnly, ruleNames]);

  const danger = useMemo(() => events.filter(isDanger).length, [events]);
  const denied = useMemo(() => events.filter(e => e.allowed === false).length, [events]);
  const matched = useMemo(() => {
    const changes = events.filter(e => e.origin !== 'apilog');
    return changes.length ? Math.round((changes.filter(e => e.origin === 'both').length / changes.length) * 100) : 0;
  }, [events]);

  useEffect(() => {
    onDangerCount(danger);
  }, [danger, onDangerCount]);

  const onScroll = () => {
    if (boxRef.current && boxRef.current.scrollTop <= SCROLL_HOLD) flush();
  };
  const jumpToNew = () => {
    if (boxRef.current) boxRef.current.scrollTop = 0;
    flush();
  };
  const togglePause = () => {
    setConnected(false);
    setPaused(p => {
      if (p) {
        bufferRef.current = [];
        setPending(0);
      }
      return !p;
    });
  };

  const emptyText = !loaded
    ? 'Loading the latest events…'
    : error
      ? `Could not load events: ${error}. Check that kvisior can reach the database.`
      : search || dangerOnly
        ? 'Nothing in the window matches. Clear the search or switch to All events; older events are in Investigation.'
        : 'No audit events yet. They appear here as soon as something changes in the cluster.';

  return (
    <div>
      <div className="aul-toolbar">
        <input
          className="aul-input aul-search"
          type="search"
          placeholder="Search user, object, IP, rule"
          aria-label="Search events in the window"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
        <div className="aul-seg" role="group" aria-label="Show">
          <button aria-pressed={!dangerOnly} onClick={() => setDangerOnly(false)}>
            All events
          </button>
          <button aria-pressed={dangerOnly} onClick={() => setDangerOnly(true)}>
            Dangerous only
          </button>
        </div>
        <select
          className="aul-input"
          aria-label="Window size"
          value={windowSize}
          onChange={e => setWindowSize(+e.target.value)}
        >
          {WINDOW_SIZES.map(n => (
            <option key={n} value={n}>
              Window: {n} events
            </option>
          ))}
        </select>
        <button className="btn btn-outline aul-btn" onClick={togglePause}>
          {paused ? 'Resume' : 'Pause'}
        </button>
        <span className={`aul-live${paused || !connected ? ' paused' : ''}`}>
          <span className="aul-pulse" />
          {paused ? 'Paused, new events are not shown' : connected ? 'Live' : 'Connecting…'}
        </span>
      </div>
      <div className="aul-stats">
        <span>
          <b>{lastHour == null ? '—' : num(lastHour)}</b> events in the last hour
        </span>
        <span>
          <b className={danger ? 'hot' : ''}>{danger}</b> dangerous in window
        </span>
        <span>
          <b>{denied}</b> denied
        </span>
        <span>
          {apiLogConnected ? (
            <>
              <b>{matched}%</b> of changes matched to an API log record
            </>
          ) : (
            'API log not connected'
          )}
        </span>
      </div>
      <div className="aul-mon">
        <div className="aul-winwrap">
          {pending > 0 && (
            <button className="btn btn-primary aul-newpill" onClick={jumpToNew}>
              {pending} new event{pending === 1 ? '' : 's'}
            </button>
          )}
          <div className="aul-win" ref={boxRef} onScroll={onScroll} tabIndex={0} aria-label="Recent audit events">
            <EventTable
              events={rows}
              selectedKey={selected?.key}
              onSelect={setSelected}
              ruleNames={ruleNames}
              freshKeys={fresh}
              emptyText={emptyText}
            />
          </div>
          <div className="aul-winfoot">
            <span>
              {rows.length === events.length
                ? `Newest ${num(events.length)} events. Older ones leave the window as new ones arrive.`
                : `${num(rows.length)} of ${num(events.length)} events in the window match.`}
            </span>
            <button className="aul-link" onClick={onOlder}>
              Search older events in Investigation
            </button>
          </div>
        </div>
        <EventDetail
          ev={selected}
          ruleNames={ruleNames}
          apiLogConnected={apiLogConnected}
          canEdit={canEdit}
          onInvestigate={onInvestigate}
          onCreateRule={onCreateRule}
          onSilence={onSilence}
        />
      </div>
    </div>
  );
}
