import { useState, useEffect, useCallback } from 'react';
import { usePerms } from '../../context/PermissionsContext';
import { useClusters } from '../../context/ClusterContext';
import { Icon } from '../../components/Icon';
import { PolicyDetails, Badge } from './PolicyDetails';
import { PolicyForm } from './PolicyForm';
import { Activity } from './Activity';
import { Metrics } from './Metrics';
import { AuditNotice } from './AuditNotice';
import { root, registry, request, send, rules, kyRow } from './model';
import './blockpolicy.scss';
function loadImports(key) {
  try {
    return JSON.parse(localStorage.getItem(key) || '[]').map(d => kyRow(d, true));
  } catch {
    return [];
  }
}
export function BlockPolicy() {
  const { current } = useClusters();
  return <Workspace key={current} cluster={current} />;
}
function Workspace({ cluster }) {
  const { isAdmin } = usePerms();
  const key = 'wolfee.blockpolicy.imports.' + cluster;
  const [imports, setImports] = useState(() => loadImports(key)),
    [rows, setRows] = useState(null),
    [warnings, setWarnings] = useState([]),
    [error, setError] = useState(''),
    [tick, setTick] = useState(0),
    [summary, setSummary] = useState(null),
    [tab, setTab] = useState('list'),
    [form, setForm] = useState(''),
    [selected, setSelected] = useState(''),
    [query, setQuery] = useState(''),
    [source, setSource] = useState(''),
    [eventFilter, setEventFilter] = useState(''),
    [busy, setBusy] = useState(false),
    [notice, setNotice] = useState('');
  const reload = useCallback(() => setTick(x => x + 1), []);
  useEffect(() => {
    const a = new AbortController();
    setError('');
    request(root, { signal: a.signal })
      .then(raw => {
        setRows(registry(raw));
        setWarnings(raw.warnings || []);
      })
      .catch(e => {
        if (!a.signal.aborted) setError(e.message);
      });
    request(root + '/summary', { signal: a.signal })
      .then(setSummary)
      .catch(() => {
        if (!a.signal.aborted) setSummary(null);
      });
    return () => a.abort();
  }, [tick]);
  useEffect(() => {
    const timer = setInterval(reload, 30000);
    return () => clearInterval(timer);
  }, [reload]);
  const list = [...(rows || []), ...imports.filter(i => !rows?.some(p => p.id === i.id))];
  const filtered = list.filter(
    p =>
      (!source || p.source === source) &&
      [
        p.name,
        p.scope,
        ...(p.selection?.rules || []).map(k => rules[k]?.name + ' ' + rules[k]?.field),
        ...(p.selection?.cis
          ? Object.values(rules)
              .filter(r => r.cis)
              .map(r => r.name + ' ' + r.field)
          : []),
        ...(p.selection?.images?.patterns || []),
        ...(p.source === 'ky' ? p.docs[0].spec.rules.map(r => r.name) : []),
      ]
        .join(' ')
        .toLowerCase()
        .includes(query.trim().toLowerCase()),
  );
  const row = filtered.find(p => p.id === selected) || filtered[0];
  function pick(id) {
    setQuery('');
    setSource('');
    setSelected(id);
    setTab('list');
  }
  function imported(items) {
    const merged = [...items, ...imports.filter(i => !items.some(n => n.id === i.id))];
    setImports(merged);
    try {
      localStorage.setItem(key, JSON.stringify(merged.map(p => p.docs[0])));
    } catch {
      setNotice('Imported files are available until you close this page.');
    }
    setForm('');
    pick(items[0].id);
  }
  async function toggle(alerts) {
    setBusy(true);
    try {
      await send(root + '/' + encodeURIComponent(row.name), 'PATCH', { alerts });
      reload();
    } catch (e) {
      setNotice(e.message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="block-policy">
      <div className="bp-heading">
        <div>
          <h1>Block Policies</h1>
          <p>Manage Kubernetes admission policies and review policy hits.</p>
        </div>
        <div className="bp-actions">
          <button onClick={() => setForm('import')}>
            <Icon name="download" size={16} />
            Import Kyverno
          </button>
          {isAdmin && (
            <button className="bp-primary" onClick={() => setForm('create')}>
              <Icon name="plus" size={16} />
              Create policy
            </button>
          )}
        </div>
      </div>
      <AuditNotice cluster={cluster} tick={tick} />
      {notice && (
        <p role="status">
          {notice}{' '}
          <button aria-label="Dismiss message" onClick={() => setNotice('')}>
            ×
          </button>
        </p>
      )}
      {error && (
        <p className="bp-error" role="alert">
          {error} <button onClick={reload}>Retry</button>
        </p>
      )}
      {warnings.map(w => (
        <p key={w} className="bp-error">
          {w}
        </p>
      ))}
      <Metrics list={rows && list} summary={summary} />
      <nav className="bp-tabs" aria-label="Block Policies sections">
        <button aria-pressed={tab === 'list'} onClick={() => setTab('list')}>
          <Icon name="auditlogs" size={16} /> Policies <span className="bp-count">{rows ? list.length : '—'}</span>
        </button>
        <button
          aria-pressed={tab === 'events'}
          onClick={() => {
            setEventFilter('');
            setTab('events');
          }}
        >
          <Icon name="syshealth" size={16} /> Policy hits <span className="bp-count">{summary?.total ?? '—'}</span>
        </button>
      </nav>
      {tab === 'list' ? (
        <div className="bp-workspace">
          <section className="bp-panel">
            <h2>Policy registry</h2>
            <div className="bp-filters">
              <input
                type="search"
                aria-label="Search policies"
                placeholder="Search policies or restrictions"
                value={query}
                onChange={e => setQuery(e.target.value)}
              />
              <select aria-label="Source" value={source} onChange={e => setSource(e.target.value)}>
                <option value="">All sources</option>
                <option value="vap">Kubernetes</option>
                <option value="ky">Kyverno</option>
              </select>
            </div>
            <div className="bp-list-head">
              <span>Policy / source</span>
              <span>Mode</span>
            </div>
            {filtered.map(p => (
              <button key={p.id} className="bp-row" aria-pressed={p.id === row?.id} onClick={() => setSelected(p.id)}>
                <span className={'bp-tile bp-' + p.source}>
                  <Icon name={p.source === 'ky' ? 'configmgmt' : 'vulnmgmt'} size={18} />
                </span>
                <span className="bp-identity">
                  <b>{p.name}</b>
                  <small>
                    {p.source === 'ky' ? 'Kyverno' : 'Kubernetes'} · {p.scope}
                    {p.imported ? ' · from file' : ''}
                  </small>
                </span>
                <Badge mode={p.mode} />
                <Icon name="chevron-right" size={16} />
              </button>
            ))}
            {!filtered.length && (
              <p className="bp-empty">
                {!rows
                  ? error
                    ? 'Could not load the policy registry.'
                    : 'Loading…'
                  : list.length
                    ? 'No policies match your search.'
                    : 'No policies yet. Create a Kubernetes policy or import Kyverno YAML.'}
                {rows && list.length > 0 && (
                  <button
                    onClick={() => {
                      setQuery('');
                      setSource('');
                    }}
                  >
                    Clear filters
                  </button>
                )}
              </p>
            )}
          </section>
          <PolicyDetails
            key={row?.id}
            row={row}
            isAdmin={isAdmin}
            onToggle={toggle}
            busy={busy}
            onActivity={name => {
              setEventFilter(name);
              setTab('events');
            }}
          />
        </div>
      ) : (
        <Activity
          policies={list.filter(p => p.source === 'vap')}
          filter={eventFilter}
          setFilter={setEventFilter}
          onSelect={name => pick('vap:' + name)}
        />
      )}
      {form && (
        <PolicyForm
          kind={form}
          onClose={() => setForm('')}
          onImport={imported}
          onCreated={name => {
            setForm('');
            pick('vap:' + name);
            setNotice('Policy and binding created in the cluster.');
            reload();
          }}
        />
      )}
    </section>
  );
}
