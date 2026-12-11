import { useEffect, useState } from 'react';
import { apiFetch } from '../../data/cluster';
import { EventTable, EventDetail, normalizeEvent } from './shared';

const periods = [
  ['24h', '24 hours'],
  ['7d', '7 days'],
  ['all', 'All available'],
];

export function SourceJournal({ ruleNames, canEdit, onInvestigate, onCreateRule, onSilence }) {
  const [query, setQuery] = useState({ range: '24h', cursor: '' });
  const [pages, setPages] = useState([]);
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  const [selected, setSelected] = useState(null);
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError('');
    setSelected(null);
    setResult(null);
    const params = new URLSearchParams({ range: query.range });
    if (query.cursor) params.set('cursor', query.cursor);
    let timer;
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
      const events = data.events.map((e, i) => {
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
        setSelected(
          prev => events.find(e => e.uid === prev?.uid && e.raw.stage === prev?.raw.stage) || events[0] || null,
        );
        setError('');
      }
    };
    const poll = async () => {
      try {
        await load();
      } catch (e) {
        if (!controller.signal.aborted) setError(e.message);
      } finally {
        if (!controller.signal.aborted) {
          setLoading(false);
          if (!query.cursor) timer = setTimeout(poll, 30000);
        }
      }
    };
    void poll();
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [query]);
  const start = range => {
    setPages([]);
    setQuery({ range, cursor: '' });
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
              setPages([...pages, query.cursor]);
              setQuery({ ...query, cursor: e.target.value });
            }}
          >
            <option value="" disabled>
              Jump to audit file
            </option>
            {result.archives.map(a => (
              <option key={a.cursor} value={a.cursor}>
                {a.name}
              </option>
            ))}
          </select>
        )}
        <button className="btn btn-outline aul-btn" onClick={() => start(query.range)}>
          Refresh
        </button>
      </div>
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
            <button
              className="aul-link"
              disabled={loading || !pages.length}
              onClick={() => {
                setQuery({ ...query, cursor: pages[pages.length - 1] });
                setPages(pages.slice(0, -1));
              }}
            >
              Newer events
            </button>
            <button
              className="aul-link"
              disabled={loading || !result?.next}
              onClick={() => {
                setPages([...pages, query.cursor]);
                setQuery({ ...query, cursor: result.next });
              }}
            >
              Older events
            </button>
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
