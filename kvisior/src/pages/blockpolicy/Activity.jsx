import { useEffect, useState } from 'react';
import { hitMessage, request, root } from './model';
import { Badge } from './PolicyDetails';
import { DataWindow } from '../../components/DataWindow';
import { Pager } from '../../components/Pager';
import { usePageSize } from '../../hooks/usePaged';
export function Activity({ policies, filter, setFilter, onSelect }) {
  const [pageSize, setPageSize] = usePageSize('block-policy-hits');
  const [alerts, setAlerts] = useState(false),
    [cursor, setCursor] = useState(0),
    [trail, setTrail] = useState([]),
    [page, setPage] = useState(null),
    [error, setError] = useState(''),
    [tick, setTick] = useState(0);
  const [previousFilter, setPreviousFilter] = useState(filter);
  if (previousFilter !== filter) {
    setPreviousFilter(filter);
    setCursor(0);
    setTrail([]);
    setPage(null);
  }
  useEffect(() => {
    const abort = new AbortController();
    const query = new URLSearchParams({
      policy: filter,
      alerts: String(alerts),
      before: String(cursor),
      limit: String(pageSize),
    });
    setError('');
    setPage(null);
    request(root + '/activity?' + query, { signal: abort.signal })
      .then(setPage)
      .catch(e => {
        if (!abort.signal.aborted) setError(e.message);
      });
    return () => abort.abort();
  }, [filter, alerts, cursor, tick, pageSize]);
  function reset() {
    setCursor(0);
    setTrail([]);
  }
  return (
    <section className="bp-panel bp-history">
      <h2>Policy activity · last 24 hours</h2>
      <div className="bp-actions">
        <select aria-label="Filter activity by policy" value={filter} onChange={e => setFilter(e.target.value)}>
          <option value="">All policies</option>
          {[...new Set([...policies.map(p => p.name), ...(filter ? [filter] : [])])].map(n => (
            <option key={n}>{n}</option>
          ))}
        </select>
        <label className="bp-choice">
          <input
            type="checkbox"
            checked={alerts}
            onChange={e => {
              setAlerts(e.target.checked);
              reset();
            }}
          />
          With alerts only
        </label>
        <button onClick={() => setTick(tick + 1)}>Refresh</button>
      </div>
      <DataWindow
        key={cursor}
        label="Policy hits"
        className="bp-window"
        deps={[!!page, !!error]}
        footer={
          page && (
            <Pager
              total={page.total}
              page={trail.length + 1}
              pageSize={pageSize}
              noun="hits"
              canPrev={trail.length > 0}
              canNext={!!page.next}
              onPageSize={n => {
                setPageSize(n);
                reset();
              }}
              onPrev={() => {
                setCursor(trail[trail.length - 1]);
                setTrail(trail.slice(0, -1));
              }}
              onNext={() => {
                setTrail([...trail, cursor]);
                setCursor(page.next);
              }}
            />
          )
        }
      >
        {error ? (
          <p role="alert" className="bp-error">
            {error}
          </p>
        ) : !page ? (
          <p>Loading…</p>
        ) : !page.items.length ? (
          <p className="bp-empty">No policy hits match these filters in the last 24 hours.</p>
        ) : (
          <table>
            <thead className="dw-sticky">
              <tr>
                {['Time', 'Policy / rule', 'Resource / namespace', 'Decision', 'Alert'].map(s => (
                  <th key={s}>{s}</th>
                ))}
              </tr>
            </thead>
            <tbody>
              {page.items.map(e => (
                <tr key={e.id}>
                  <td>{new Date(e.at).toLocaleString('ru-RU')}</td>
                  <td>
                    {policies.some(p => p.name === e.policy) ? (
                      <button onClick={() => onSelect(e.policy)}>{e.policy}</button>
                    ) : (
                      e.policy
                    )}
                    <small>{hitMessage(e.message)}</small>
                  </td>
                  <td>
                    {[e.resource, e.name || e.pod].filter(Boolean).join('/') || '—'}
                    <small>{e.namespace}</small>
                  </td>
                  <td>
                    <Badge mode={e.mode} />
                  </td>
                  <td>{e.alert ? 'Yes' : '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </DataWindow>
    </section>
  );
}
