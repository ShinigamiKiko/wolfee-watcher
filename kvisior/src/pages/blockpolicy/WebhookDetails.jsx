import { useState } from 'react';
import { DataWindow } from '../../components/DataWindow';

function selectorText(selector) {
  const labels = Object.entries(selector?.matchLabels || {}).map(([key, value]) => key + '=' + value);
  for (const { key, operator, values } of selector?.matchExpressions || []) {
    if (operator === 'Exists') labels.push(key);
    else if (operator === 'DoesNotExist') labels.push('!' + key);
    else labels.push(key + ' ' + operator + ' (' + (values || []).join(', ') + ')');
  }
  return labels.join(' AND ') || 'All';
}

function list(values, all) {
  return (values || []).map(value => (value === '*' ? all : value || 'core')).join(', ') || '—';
}

function MatchingRule({ rule }) {
  return (
    <dl className="bp-hook-fields">
      <dt>Resources</dt>
      <dd>{list(rule.resources, 'All resources')}</dd>
      <dt>Operations</dt>
      <dd>{list(rule.operations, 'All operations')}</dd>
      <dt>API groups</dt>
      <dd>{list(rule.apiGroups, 'All groups')}</dd>
      <dt>API versions</dt>
      <dd>{list(rule.apiVersions, 'All versions')}</dd>
      <dt>Scope</dt>
      <dd>{rule.scope && rule.scope !== '*' ? rule.scope : 'Cluster and namespaced'}</dd>
    </dl>
  );
}

export function WebhookDetails({ config, suggested }) {
  const [choice, setChoice] = useState(null);
  const hooks = config.webhooks;
  const hook =
    hooks.find(item => item.name === (choice?.suggested === suggested ? choice?.name : suggested)) || hooks[0];
  return (
    <aside className="bp-panel">
      <div className="bp-detail-head">
        <small>ValidatingWebhookConfiguration</small>
        <h2>{config.name}</h2>
      </div>
      {hook ? (
        <>
          <div className="bp-hook-picker">
            <label htmlFor="bp-hook-name">Webhook</label>
            {hooks.length > 1 ? (
              <select
                id="bp-hook-name"
                value={hook.name}
                onChange={e => setChoice({ suggested, name: e.target.value })}
              >
                {hooks.map(item => (
                  <option key={item.name} value={item.name}>
                    {item.name}
                  </option>
                ))}
              </select>
            ) : (
              <span>{hook.name}</span>
            )}
          </div>
          <DataWindow key={hook.name} label="Webhook details" className="bp-window bp-hook-body">
            <dl className="bp-hook-fields">
              <dt>Handler</dt>
              <dd>{hook.handler || 'Unspecified'}</dd>
              <dt>On call failure</dt>
              <dd>{hook.failurePolicy === 'Ignore' ? 'Continue the request' : 'Reject the request'}</dd>
            </dl>
            <h3>Matching rules</h3>
            {hook.rules?.length ? (
              hook.rules.map((rule, i) => <MatchingRule key={i} rule={rule} />)
            ) : (
              <p>No matching resource rules.</p>
            )}
            <details className="bp-hook-options">
              <summary>Selectors and conditions</summary>
              <dl className="bp-hook-fields">
                <dt>Namespaces</dt>
                <dd>{selectorText(hook.namespaceSelector)}</dd>
                <dt>Objects</dt>
                <dd>{selectorText(hook.objectSelector)}</dd>
                <dt>API matching</dt>
                <dd>{hook.matchPolicy || 'Equivalent'}</dd>
                {hook.conditions?.map(condition => (
                  <div className="bp-hook-condition" key={condition.name}>
                    <dt>{condition.name}</dt>
                    <dd>
                      <code>{condition.expression}</code>
                    </dd>
                  </div>
                ))}
              </dl>
            </details>
          </DataWindow>
        </>
      ) : (
        <p className="bp-empty">No webhooks configured.</p>
      )}
    </aside>
  );
}
