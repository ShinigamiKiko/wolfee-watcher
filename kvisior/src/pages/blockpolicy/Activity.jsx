import { useEffect, useState } from 'react';
import { request, root } from './model';
import { Badge } from './PolicyDetails';
export function Activity({ policies, filter, setFilter, onSelect }) {
  const [alerts, setAlerts] = useState(false),
    [cursor, setCursor] = useState(0),
    [trail, setTrail] = useState([]),
    [page, setPage] = useState(null),
    [error, setError] = useState(''),
    [tick, setTick] = useState(0);
  useEffect(() => {
    const abort = new AbortController();
    const query = new URLSearchParams({ policy: filter, alerts: String(alerts), before: String(cursor) });
    setError('');
    setPage(null);
    request(root + '/activity?' + query, { signal: abort.signal })
      .then(setPage)
      .catch(e => {
        if (!abort.signal.aborted) setError(e.message);
      });
    return () => abort.abort();
  }, [filter, alerts, cursor, tick]);
  function reset() {
    setCursor(0);
    setTrail([]);
  }
  return (
    <section className="bp-panel bp-history">
      <h2>Журнал срабатываний · 24 ч</h2>
      <div className="bp-actions">
        <select
          aria-label="Политика в журнале"
          value={filter}
          onChange={e => {
            setFilter(e.target.value);
            reset();
          }}
        >
          <option value="">Все политики</option>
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
          Только с алертом
        </label>
        <button onClick={() => setTick(tick + 1)}>Обновить</button>
      </div>
      {error ? (
        <p role="alert" className="bp-error">
          {error}
        </p>
      ) : !page ? (
        <p>Загрузка…</p>
      ) : !page.items.length ? (
        <p className="bp-empty">За этот период записей аудита по выбранным условиям нет.</p>
      ) : (
        <>
          <div className="bp-scroll">
            <table>
              <thead>
                <tr>
                  {['Время', 'Политика / правило', 'Pod / namespace', 'Решение', 'Алерт'].map(s => (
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
                      <small>{e.message}</small>
                    </td>
                    <td>
                      {e.pod || '—'}
                      <small>{e.namespace}</small>
                    </td>
                    <td>
                      <Badge mode={e.mode} />
                    </td>
                    <td>{e.alert ? 'Да' : '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="bp-actions">
            <button
              disabled={!trail.length}
              onClick={() => {
                setCursor(trail[trail.length - 1]);
                setTrail(trail.slice(0, -1));
              }}
            >
              Назад
            </button>
            <button
              disabled={!page.next}
              onClick={() => {
                setTrail([...trail, cursor]);
                setCursor(page.next);
              }}
            >
              Дальше
            </button>
            <small>{page.total} за 24 ч</small>
          </div>
        </>
      )}
    </section>
  );
}
