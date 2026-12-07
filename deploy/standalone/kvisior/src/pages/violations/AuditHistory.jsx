import { pageFetch } from '../../data/pageReads.mjs';
import { useEffect, useState } from 'react';

const emptyFilters = { from: '', to: '', action: '', user: '', resource: '', namespace: '', client: '' };

export function AuditHistory() {
  const [draft, setDraft] = useState(emptyFilters);
  const [filters, setFilters] = useState(emptyFilters);
  const [cursors, setCursors] = useState(['']);
  const [page, setPage] = useState(0);
  const [data, setData] = useState({ events: [], nextCursor: '' });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [revision, setRevision] = useState(0);

  useEffect(() => {
    const controller = new AbortController();
    const load = async () => {
      setLoading(true); setError('');
      try {
        const params = new URLSearchParams({ limit: '100' });
        for (const [key, value] of Object.entries(filters)) {
          if (!value) continue;
          params.set(key, key === 'from' || key === 'to' ? new Date(value).toISOString() : value);
        }
        if (cursors[page]) params.set('before', cursors[page]);
        const response = await pageFetch(`/v1/audit/history?${params}`, { credentials: 'same-origin', signal: controller.signal });
        if (!response.ok) throw new Error(response.status === 400 ? 'Invalid filters or time range' : 'Audit history unavailable');
        const result = await response.json();
        setData({ events: result.events || [], nextCursor: result.nextCursor || '' });
      } catch (err) { if (err.name !== 'AbortError') { setData({ events: [], nextCursor: '' }); setError(err.message); } }
      finally { if (!controller.signal.aborted) setLoading(false); }
    };
    load();
    return () => controller.abort();
  }, [filters, cursors, page, revision]);

  const apply = e => { e.preventDefault(); setCursors(['']); setPage(0); setFilters({ ...draft }); };
  const next = () => { if (!data.nextCursor) return; setCursors(prev => [...prev.slice(0, page + 1), data.nextCursor]); setPage(p => p + 1); };
  const reset = () => { setDraft(emptyFilters); setFilters({ ...emptyFilters }); setCursors(['']); setPage(0); };

  return (
    <div>
      <div style={{ padding: '12px 16px' }}>
        <strong>Kubernetes API audit history</strong>
        <div style={{ color: 'var(--text-muted)', fontSize: 11 }}>Saved events, newest delivery first. Audit log and admission are separate sources.</div>
      </div>
      <form onSubmit={apply} style={{ display: 'flex', flexWrap: 'wrap', gap: 8, padding: '0 16px 12px' }}>
        {[
          ['from', 'From', 'datetime-local'], ['to', 'Until', 'datetime-local'],
          ['action', 'Action (get, list...)', 'text'], ['user', 'User contains', 'text'],
          ['resource', 'Resource contains', 'text'], ['namespace', 'Namespace contains', 'text'],
          ['client', 'Client contains', 'text'],
        ].map(([key, label, type]) => (
          <label key={key} style={{ fontSize: 11, display: 'flex', flexDirection: 'column', gap: 3 }}>
            {label}<input type={type} value={draft[key]} maxLength={type === 'text' ? 256 : undefined}
              onChange={e => setDraft(prev => ({ ...prev, [key]: e.target.value }))} />
          </label>
        ))}
        <button type="submit" disabled={loading}>Apply</button>
        <button type="button" onClick={reset} disabled={loading}>Reset</button>
        <button type="button" onClick={() => setRevision(n => n + 1)} disabled={loading}>Refresh page</button>
      </form>
      {error && <div role="alert" style={{ padding: '8px 16px' }}>{error}</div>}
      <div className="table-wrap" style={{ maxHeight: 420, overflow: 'auto' }}>
        <table className="data-table">
          <thead><tr><th>Time</th><th>Action</th><th>Resource</th><th>Namespace / name</th><th>User</th><th>Source IP</th><th>Client</th><th>Source</th><th>Status</th></tr></thead>
          <tbody>{data.events.map((e, i) => (
            <tr key={e.id || i}><td>{e.timestamp ? new Date(e.timestamp).toLocaleString() : '—'}</td><td>{e.kind}</td><td>{e.resource}</td><td>{e.namespace || '—'} / {e.name || '—'}</td><td>{e.user || '—'}</td><td>{e.sourceIPs?.join(', ') || '—'}</td><td>{e.userAgent || '—'}</td><td>{e.source || 'admission'}</td><td>{e.outcomeKnown ? e.statusCode : 'pending'}</td></tr>
          ))}</tbody>
        </table>
        {!loading && !error && data.events.length === 0 && <div style={{ padding: 16 }}>No events match these filters.</div>}
      </div>
      <div style={{ display: 'flex', gap: 8, padding: 12, alignItems: 'center' }}>
        <button type="button" disabled={loading || page === 0} onClick={() => setPage(p => p - 1)}>Previous</button>
        <span>Page {page + 1} · {data.events.length} events{loading ? ' · Loading…' : ''}</span>
        <button type="button" disabled={loading || !data.nextCursor} onClick={next}>Next</button>
      </div>
    </div>
  );
}
