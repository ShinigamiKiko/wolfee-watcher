import { useEffect, useState } from 'react';
import { DataWindow } from '../../components/DataWindow';
import { request, root } from './model';

function selectorText(selector) {
  const labels = Object.entries(selector?.matchLabels || {}).map(([key, value]) => key + '=' + value);
  for (const { key, operator, values } of selector?.matchExpressions || []) {
    if (operator === 'Exists') labels.push(key);
    else if (operator === 'DoesNotExist') labels.push('!' + key);
    else labels.push(key + ' ' + operator + ' (' + (values || []).join(', ') + ')');
  }
  return labels.join(' AND ') || 'All';
}

function Hook({ hook }) {
  return (
    <article className="bp-hook">
      <h4>{hook.name}</h4>
      <dl>
        <dt>Handler</dt>
        <dd>{hook.handler || 'Unspecified'}</dd>
        <dt>Namespace selector</dt>
        <dd>{selectorText(hook.namespaceSelector)}</dd>
        <dt>Object selector</dt>
        <dd>{selectorText(hook.objectSelector)}</dd>
        <dt>On call failure</dt>
        <dd>{hook.failurePolicy === 'Ignore' ? 'Continue the request' : 'Reject the request'}</dd>
        <dt>API matching</dt>
        <dd>{hook.matchPolicy || 'Equivalent'}</dd>
      </dl>
      {hook.rules?.length ? (
        <ul>
          {hook.rules.map((r, i) => (
            <li key={i}>
              <strong>{r.operations.join(', ')}</strong> · {r.resources.join(', ')}
              <small>
                API group: {r.apiGroups.map(g => g || 'core').join(', ')} · Version: {r.apiVersions.join(', ')} · Scope:{' '}
                {r.scope || '*'}
              </small>
            </li>
          ))}
        </ul>
      ) : (
        <p>No matching resource rules.</p>
      )}
      {hook.conditions?.map(c => (
        <p key={c.name}>
          <strong>{c.name}</strong> · <code>{c.expression}</code>
        </p>
      ))}
    </article>
  );
}

export function AdmissionWebhooks({ tick, onRetry }) {
  const [items, setItems] = useState(null),
    [error, setError] = useState('');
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
  return (
    <section className="bp-panel bp-history">
      <h2>Validating webhook configurations</h2>
      <p>These services review matching requests. Each service defines its own validation logic.</p>
      {error && (
        <p className="bp-error" role="alert">
          {error} <button onClick={onRetry}>Retry</button>
        </p>
      )}
      <DataWindow label="Validating webhook configurations" className="bp-window" deps={[!!error]}>
        {items === null ? (
          !error && <p className="bp-empty">Loading…</p>
        ) : items.length === 0 ? (
          <p className="bp-empty">No validating webhook configurations.</p>
        ) : (
          items.map(cfg => (
            <section className="bp-hook-config" key={cfg.name}>
              <h3>{cfg.name}</h3>
              {cfg.webhooks.length ? (
                cfg.webhooks.map(h => <Hook key={h.name} hook={h} />)
              ) : (
                <p>No webhooks configured.</p>
              )}
            </section>
          ))
        )}
      </DataWindow>
    </section>
  );
}
