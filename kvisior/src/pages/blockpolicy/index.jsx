import { useState, useEffect, useLayoutEffect, useRef, useCallback } from 'react';
import { usePerms } from '../../context/PermissionsContext';
import { useClusters } from '../../context/ClusterContext';
import { Icon } from '../../components/Icon';
import { DataWindow } from '../../components/DataWindow';
import { Pager, PAGE_SIZES } from '../../components/Pager';
import { usePageSize } from '../../hooks/usePaged';
import { PolicyDetails, Badge } from './PolicyDetails';
import { PolicyForm } from './PolicyForm';
import { Activity } from './Activity';
import { Metrics } from './Metrics';
import { AuditNotice } from './AuditNotice';
import { AdmissionWebhooks } from './AdmissionWebhooks';
import { root, registry, request, send, rules } from './model';
import './blockpolicy.scss';
export function BlockPolicy() {
  const { current } = useClusters();
  const { me } = usePerms();
  return (
    <div className="page active bp-page">
      <Workspace key={JSON.stringify([current, me?.username, me?.effective_role])} cluster={current} />
    </div>
  );
}
function Workspace({ cluster }) {
  const { isAdmin } = usePerms();
  const [imports, setImports] = useState([]),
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
  const registryGeneration = useRef(0);
  const showingWebhooks = tab === 'webhooks';
  useEffect(() => {
    if (showingWebhooks) return;
    const a = new AbortController();
    const generation = registryGeneration.current;
    setError('');
    request(root, { signal: a.signal })
      .then(raw => {
        if (a.signal.aborted || generation !== registryGeneration.current) return;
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
  }, [tick, showingWebhooks]);
  useEffect(() => {
    const timer = setInterval(reload, 30000);
    return () => clearInterval(timer);
  }, [reload]);
  const list = [...(rows || []), ...imports];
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
  const [pageSize, setPageSize] = usePageSize('block-policies');
  const selectedIndex = Math.max(
    0,
    filtered.findIndex(p => p.id === selected),
  );
  const row = filtered[selectedIndex];
  const page = Math.floor(selectedIndex / pageSize) + 1;
  const offset = (page - 1) * pageSize;
  const selectedButton = useRef(null);
  useLayoutEffect(() => {
    const button = selectedButton.current;
    if (!button) return;
    const container = button.parentElement;
    const bounds = container.getBoundingClientRect();
    const item = button.getBoundingClientRect();
    if (item.top < bounds.top) container.scrollTop += item.top - bounds.top;
    else if (item.bottom > bounds.bottom) container.scrollTop += item.bottom - bounds.bottom;
  }, [row?.id, page, pageSize, tab]);
  function pick(id) {
    setQuery('');
    setSource('');
    setSelected(id);
    setTab('list');
  }
  function imported(items) {
    const merged = [...items, ...imports.filter(i => !items.some(n => n.id === i.id))];
    setImports(merged);
    setForm('');
    pick(items[0].id);
  }
  async function toggle(alerts) {
    setBusy(true);
    try {
      const { uid, resourceVersion } = row.docs[0].metadata;
      const updated = await send(root + '/' + encodeURIComponent(row.name), 'PATCH', { alerts, uid, resourceVersion });
      registryGeneration.current++;
      setRows(current =>
        current?.map(p => {
          if (p.docs[0].metadata.uid !== uid || p.docs[0].metadata.resourceVersion !== resourceVersion) return p;
          return {
            ...p,
            selection: { ...p.selection, alerts },
            docs: [{ ...p.docs[0], ...updated }, ...p.docs.slice(1)],
          };
        }),
      );

      reload();
    } catch (e) {
      setNotice(e.message);
      reload();
    } finally {
      setBusy(false);
    }
  }
  return (
    <section className="block-policy">
      <div className="bp-heading">
        <div>
          <h1>Block Policies</h1>
          <p>
            {tab === 'webhooks'
              ? 'Inspect the services that validate Kubernetes API requests.'
              : 'Manage Kubernetes admission policies and review policy hits.'}
          </p>
        </div>
        {tab !== 'webhooks' && (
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
        )}
      </div>
      {tab !== 'webhooks' && <AuditNotice cluster={cluster} tick={tick} />}
      {notice && (
        <p role="status">
          {notice}{' '}
          <button aria-label="Dismiss message" onClick={() => setNotice('')}>
            ×
          </button>
        </p>
      )}
      {!showingWebhooks && error && (
        <p className="bp-error" role="alert">
          {error} <button onClick={reload}>Retry</button>
        </p>
      )}
      {!showingWebhooks &&
        warnings.map(w => (
          <p key={w} className="bp-error">
            {w}
          </p>
        ))}
      {tab !== 'webhooks' && <Metrics list={rows} summary={summary} />}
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
        <button aria-pressed={tab === 'webhooks'} onClick={() => setTab('webhooks')}>
          <Icon name="configmgmt" size={16} /> Admission webhooks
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
            <DataWindow
              key={page}
              label="Policy registry"
              className="bp-window"
              deps={[filtered.length > PAGE_SIZES[0]]}
              footer={
                filtered.length > PAGE_SIZES[0] && (
                  <Pager
                    total={filtered.length}
                    page={page}
                    pageSize={pageSize}
                    noun="policies"
                    onPage={n => setSelected(filtered[(n - 1) * pageSize].id)}
                    onPageSize={setPageSize}
                  />
                )
              }
            >
              {filtered.slice(offset, offset + pageSize).map(p => (
                <button
                  key={p.id}
                  ref={p.id === row?.id ? selectedButton : null}
                  className="bp-row"
                  aria-pressed={p.id === row?.id}
                  onClick={() => setSelected(p.id)}
                >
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
            </DataWindow>
          </section>
          <PolicyDetails
            key={row?.id}
            row={row}
            isAdmin={isAdmin}
            onToggle={toggle}
            cluster={cluster}
            onChange={reload}
            onNotice={setNotice}
            busy={busy}
            onActivity={name => {
              setEventFilter(name);
              setTab('events');
            }}
          />
        </div>
      ) : tab === 'webhooks' ? (
        <AdmissionWebhooks tick={tick} onRetry={reload} />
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
