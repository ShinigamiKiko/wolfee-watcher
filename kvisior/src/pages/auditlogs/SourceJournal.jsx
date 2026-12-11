import { useEffect, useState } from 'react';
import { apiFetch } from '../../data/cluster';
import { Pager } from '../../components/Pager';
import { EventTable, EventDetail, normalizeEvent } from './shared';

const periods = [
  ['24h', '24 hours'],
  ['7d', '7 days'],
  ['all', 'All available'],
];

export function SourceJournal({ ruleNames, canEdit, onInvestigate, onCreateRule, onSilence }) {
  const [query, setQuery] = useState({ range: '24h', page: 1, size: 100, snapshot: '' });
  const [progress, setProgress] = useState(null);
  const [target, setTarget] = useState('');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState(null);
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError('');
    setSelected(null);
    setProgress(null);
    setTarget('');
    const params = new URLSearchParams({ range: query.range, page: query.page, size: query.size });
    if (query.snapshot) params.set('snapshot', query.snapshot);
    let timer;
    params.set('preview', '1');
    const load = async () => {
      const response = await apiFetch('/sentry/api/source-journal?' + params, {
        signal: controller.signal,
        cache: 'no-store',
      });
      if (!response.ok)
        throw new Error(
          response.status === 409
            ? 'The audit file rotated out. Refresh to start again.'
            : 'Could not read the cluster audit log (HTTP ' + response.status + ').',
        );
      const data = await response.json();
      const indexing = response.status === 202;
      if (indexing && !controller.signal.aborted) {
        setProgress({ filesReady: data.filesReady, fileCount: data.fileCount });
        params.delete('preview');
        timer = setTimeout(poll, 2000);
        if (!data.events?.length) return false;
      }
      const events = (data.events || []).map((e, i) => {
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
      if (!controller.signal.aborted) {
        setResult({ ...data, events });
        if (!indexing) setProgress(null);
        setSelected(
          prev => events.find(e => e.uid === prev?.uid && e.raw.stage === prev?.raw.stage) || events[0] || null,
        );
        setError('');
      }
      return !indexing;
    };
    const poll = async () => {
      try {
        const ready = await load();
        if (!controller.signal.aborted && ready) {
          setLoading(false);
          if (!query.snapshot && query.page === 1) timer = setTimeout(poll, 30000);
        }
      } catch (e) {
        if (!controller.signal.aborted) {
          setLoading(false);
          setProgress(null);
          setError(e.message);
        }
      }
    };
    void poll();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query]);
  const start = (range, refresh = false) => {
    setResult(null);
    setQuery({ range, page: 1, size: query.size, snapshot: refresh ? '' : result?.snapshot || '' });
  };
  const pageCount = Math.max(1, Math.ceil((result?.total || 0) / query.size));
  const go = (page, size = query.size) => {
    if (!result?.snapshot || !Number.isInteger(page) || page < 1 || page > Math.max(1, Math.ceil(result.total / size)))
      return;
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
          Reading audit files � {progress.filesReady} / {progress.fileCount}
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
              events={result?.events || []}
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
              page={result?.page || 1}
              pageSize={query.size}
              onPage={go}
              onPageSize={size => {
                if (result) go(Math.floor(((result.page - 1) * query.size) / size) + 1, size);
                else setQuery({ ...query, page: 1, size });
              }}
              busy={loading || !!progress}
              range={result && result.total == null ? 'Counting retained events�' : undefined}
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
                <button className="btn btn-outline btn-sm" disabled={loading || !!progress}>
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
