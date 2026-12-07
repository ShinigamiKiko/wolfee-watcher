import { useEffect, useState } from 'react';
import { DataWindow } from '../../components/DataWindow';
import { Icon } from '../../components/Icon';
import { request, root } from './model';
import { WebhookDetails } from './WebhookDetails';

function matchesHook(hook, term) {
  return [hook.name, hook.handler, ...(hook.rules || []).flatMap(rule => rule.resources || [])].some(value =>
    value?.toLowerCase().includes(term),
  );
}

export function AdmissionWebhooks({ tick, onRetry }) {
  const [items, setItems] = useState(null);
  const [error, setError] = useState('');
  const [query, setQuery] = useState('');
  const [selected, setSelected] = useState('');
  useEffect(() => {
    const abort = new AbortController();
    request(root + '/inventory/webhooks', { signal: abort.signal })
      .then(data => {
        if (!abort.signal.aborted) {
          setItems(data);
          setError('');
        }
      })
      .catch(e => {
        if (!abort.signal.aborted) setError(e.message);
      });
    return () => abort.abort();
  }, [tick]);

  const term = query.trim().toLowerCase();
  const matches = (items || []).filter(
    cfg => cfg.name.toLowerCase().includes(term) || cfg.webhooks.some(hook => matchesHook(hook, term)),
  );
  const current = matches.find(cfg => cfg.name === selected) || matches[0];
  const suggested = current?.webhooks.find(hook => matchesHook(hook, term));

  return (
    <div className="bp-workspace bp-webhooks">
      <section className="bp-panel">
        <h2>Webhook registry</h2>
        <div className="bp-filters">
          <input
            type="search"
            aria-label="Search webhooks"
            placeholder="Search by name, handler or resource"
            value={query}
            onChange={e => setQuery(e.target.value)}
          />
        </div>
        {error && (
          <p className="bp-error" role="alert">
            {error} <button onClick={onRetry}>Retry</button>
          </p>
        )}
        <div className="bp-list-head">
          <span>Configuration{items && ' (' + matches.length + ')'}</span>
          <span>Webhooks</span>
        </div>
        <DataWindow label="Webhook registry" className="bp-window" deps={[!!error]}>
          {matches.map(cfg => {
            const targets = [...new Set(cfg.webhooks.map(hook => hook.handler).filter(Boolean))];
            return (
              <button
                key={cfg.name}
                className="bp-row"
                aria-pressed={cfg === current}
                onClick={() => setSelected(cfg.name)}
              >
                <span className="bp-tile">
                  <Icon name="configmgmt" size={18} />
                </span>
                <span className="bp-identity">
                  <b>{cfg.name}</b>
                  <small>
                    {targets[0] || 'No handler'}
                    {targets.length > 1 && ' +' + (targets.length - 1)}
                  </small>
                </span>
                <span className="bp-count">{cfg.webhooks.length}</span>
                <Icon name="chevron-right" size={16} />
              </button>
            );
          })}
          {!matches.length && (
            <div className="bp-empty">
              {items === null
                ? error
                  ? 'Webhook registry unavailable.'
                  : 'Loading…'
                : items.length
                  ? 'No matching configurations.'
                  : 'No validating webhook configurations.'}
              {items?.length > 0 && <button onClick={() => setQuery('')}>Clear search</button>}
            </div>
          )}
        </DataWindow>
      </section>
      {current ? (
        <WebhookDetails key={JSON.stringify([current.name, term])} config={current} suggested={suggested?.name} />
      ) : (
        <aside className="bp-panel bp-empty">Select a configuration to see its matching rules.</aside>
      )}
    </div>
  );
}
