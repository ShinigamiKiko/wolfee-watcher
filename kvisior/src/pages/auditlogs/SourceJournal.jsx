import { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../../data/cluster';
import { Pager } from '../../components/Pager';
import { EventTable, EventDetail, normalizeEvent } from './shared';

const periods = [
  ['24h', '24 hours'],
  ['7d', '7 days'],
  ['all', 'All available'],
];

function normalizeRows(rows) {
  return (rows || []).map((e, i) => {
    const obj = e.objectRef;
    const ev = normalizeEvent({
      id: e.auditID,
      timestamp: e.stageTimestamp === '0001-01-01T00:00:00Z' ? e.requestReceivedTimestamp : e.stageTimestamp,
      kind: e.verb,
      resource: [obj.resource, obj.subresource].filter(Boolean).join('/'),
      namespace: obj.namespace,
      name: obj.name,
      user: e.user.username,
      sourceIPs: e.sourceIPs,
      statusCode: e.responseStatus.code,
      allowed: e.responseStatus.code ? e.responseStatus.code < 400 : null,
      source: 'apiserver-log',
      stage: e.stage,
    });
    return { ...ev, key: e.auditID + '-' + e.stage + '-' + i };
  });
}

function pageKey(range, snapshot, size, page) {
  return [range, snapshot, size, page].join('/');
}

export function SourceJournal({ ruleNames, canEdit, onInvestigate, onCreateRule, onSilence }) {
  const [query, setQuery] = useState({ range: '24h', page: 1, size: 100, snapshot: '' });
  const [progress, setProgress] = useState(null);
  const [target, setTarget] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState(null);
  // Only this mounted journal owns these pages. Entries are scoped by the
  // reader's immutable snapshot and evicted when they leave the working set.
  const cache = useRef(new Map());
  useEffect(() => {
    const controller = new AbortController();
    const key = (id, page) => pageKey(query.range, id, query.size, page);
    const cached = query.snapshot && cache.current.get(key(query.snapshot, query.page));
    if (cached) {
      setResult(cached);
      setSelected(cached.events[0] || null);
    }
    setLoading(!cached);
    setError('');
    setProgress(cached?.counting ? { filesReady: cached.filesReady, fileCount: cached.fileCount } : null);
    setTarget('');
    const params = new URLSearchParams({ range: query.range, page: query.page, size: query.size });
    if (query.snapshot) params.set('snapshot', query.snapshot);
    params.set('adjacent', '1');
    params.set('preview', '1');
    let timer;
    function remember(value) {
      const k = key(value.snapshot, value.page);
      cache.current.delete(k);
      cache.current.set(k, value);
      while (cache.current.size > 6) cache.current.delete(cache.current.keys().next().value);
    }
    const poll = async () => {
      try {
        const response = await apiFetch('/sentry/api/source-journal?' + params, {
          signal: controller.signal,
          cache: 'no-store',
        });
        if (controller.signal.aborted) return;
        if (response.status === 409 && params.has('snapshot') && !params.has('recover')) {
          cache.current.clear();
          params.delete('snapshot');
          params.set('recover', '1');
          timer = setTimeout(poll, 0);
          return;
        }
        if (!response.ok) throw new Error('Could not read the cluster audit log (HTTP ' + response.status + ').');
        const data = await response.json();
        if (controller.signal.aborted) return;
        if (response.status === 202) {
          params.delete('preview');
          setProgress({ filesReady: data.filesReady, fileCount: data.fileCount });
          // Keep the last navigable page available during a background refresh.
          if (data.events?.length) {
            const events = normalizeRows(data.events);
            setResult(prev => (prev?.snapshot ? prev : { ...data, events }));
            setSelected(prev => prev || events[0]);
          }
          timer = setTimeout(poll, 1000);
          return;
        }
        const { events: raw, nextEvents, ...meta } = data;
        const value = { ...meta, events: normalizeRows(raw) };
        remember(value);
        if (nextEvents?.length) remember({ ...meta, page: data.page + 1, events: normalizeRows(nextEvents) });
        setResult(value);
        setSelected(
          prev =>
            value.events.find(e => e.uid === prev?.uid && e.raw.stage === prev?.raw.stage) || value.events[0] || null,
        );
        setError('');
        setLoading(false);
        setProgress(data.counting ? { filesReady: data.filesReady, fileCount: data.fileCount } : null);
        if (data.counting) {
          params.set('snapshot', data.snapshot);
          timer = setTimeout(poll, 2500);
        } else if (!query.snapshot && query.page === 1) {
          params.delete('snapshot');
          timer = setTimeout(poll, 30000);
        }
      } catch (e) {
        if (!controller.signal.aborted) {
          setLoading(false);
          setProgress(null);
          setError(e.message);
        }
      }
    };
    // A cached page renders immediately. Fetch ahead only if its neighbour
    // is missing, or the reader is still counting the remainder.
    if (
      !cached ||
      cached.counting ||
      (cached.page * query.size < cached.total && !cache.current.has(key(cached.snapshot, cached.page + 1)))
    )
      void poll();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query]);
  const start = (range, refresh = false) => {
    setResult(null);
    setSelected(null);
    setQuery({ range, page: 1, size: query.size, snapshot: refresh ? '' : result?.snapshot || '' });
  };
  const pageCount = Math.max(1, (result?.counting ? Math.floor : Math.ceil)((result?.total || 0) / query.size));
  const go = (page, size = query.size) => {
    if (!result?.snapshot || !Number.isInteger(page) || page < 1 || page > Math.max(1, Math.ceil(result.total / size)))
      return;
    const hit = cache.current.get(pageKey(query.range, result.snapshot, size, page));
    setLoading(!hit);
    if (hit) {
      setResult(hit);
      setSelected(hit.events[0] || null);
    } else setSelected(null);
    setQuery({ ...query, page, size, snapshot: result.snapshot });
  };
  return (
    <section>
      <div className="aul-toolbar">
        <div className="aul-seg" role="group" aria-label="Source log period">
          {periods.map(([range, label]) => (
            <button key={range} aria-pressed={query.range === range} onClick={() => start(range)}>
              {label}
            </button>
          ))}
        </div>
        {result?.archives?.length > 1 && (
          <select
            className="aul-input"
            aria-label="Jump to audit file"
            value=""
            onChange={e => {
              go(Math.floor(Number(e.target.value) / query.size) + 1);
            }}
          >
            <option value="" disabled>
              Jump to audit file
            </option>
            {result.archives.map(a => (
              <option key={a.name} value={a.before}>
                {a.name}
              </option>
            ))}
          </select>
        )}
        <button className="btn btn-outline aul-btn" onClick={() => start(query.range, true)}>
          Refresh
        </button>
      </div>
      {progress && (
        <p role="status">
          Reading audit files {progress.filesReady} / {progress.fileCount}
        </p>
      )}
      {error && result && <p role="status">{error}</p>}
      {result && (
        <p className="aul-stats">
          Source: {result.node} · Oldest available record:{' '}
          {result.oldest && !result.oldest.startsWith('0001') ? new Date(result.oldest).toLocaleString() : 'unknown'}
          {result.skipped > 0 && ' · Unreadable records skipped: ' + result.skipped}
        </p>
      )}
      <div className="aul-mon">
        <div className="aul-winwrap">
          <div className="aul-win">
            <EventTable
              events={loading && result?.snapshot ? [] : result?.events || []}
              selectedKey={selected?.key}
              onSelect={setSelected}
              withDate
              ruleNames={ruleNames}
              emptyText={loading ? 'Reading kube-apiserver log…' : error || 'No retained events in this period.'}
            />
          </div>
          <div className="aul-winfoot">
            <Pager
              total={result?.total || 0}
              page={loading ? query.page : result?.page || 1}
              pageSize={query.size}
              canNext={result?.counting ? (result.page + 1) * query.size <= result.total : undefined}
              onPage={go}
              onPageSize={size => {
                if (result) go(Math.floor(((result.page - 1) * query.size) / size) + 1, size);
                else setQuery({ ...query, page: 1, size });
              }}
              busy={loading}
              range={
                result?.counting
                  ? `Page ${result.page} · ${result.total.toLocaleString()} events counted`
                  : result && result.total == null
                    ? 'Counting retained events...'
                    : undefined
              }
              noun="events"
            />
            {pageCount > 1 && (
              <form
                className="aul-page-jump"
                onSubmit={e => {
                  e.preventDefault();
                  go(Number(target));
                }}
              >
                <label>
                  Page{' '}
                  <input
                    className="aul-input"
                    aria-label="Go to page"
                    type="number"
                    min="1"
                    max={pageCount}
                    required
                    value={target}
                    placeholder={String(result.page)}
                    onChange={e => setTarget(e.target.value)}
                  />
                </label>
                <button className="btn btn-outline btn-sm" disabled={loading}>
                  Go
                </button>
              </form>
            )}
          </div>
        </div>
        <EventDetail
          ev={selected}
          ruleNames={ruleNames}
          apiLogConnected={!!result}
          canEdit={canEdit}
          onInvestigate={onInvestigate}
          onCreateRule={onCreateRule}
          onSilence={onSilence}
        />
      </div>
    </section>
  );
}
