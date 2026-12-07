import { useEffect, useState } from 'react';
import { request, root } from './model';

const messages = {
  disconnected: [
    'Audit log is not connected',
    'Connect the audit log to see new policy hits and alerts in this cluster. Policies still apply.',
  ],
  partial: [
    'Audit log is unavailable on some nodes',
    'Policy hits and alerts from those nodes may be missing. Policies still apply.',
  ],
  unconfirmed: [
    'Audit reader has not reported its status',
    'New policy hits and alerts may be delayed. Policies still apply.',
  ],
  unknown: ['Could not check the audit log', 'The connection status will refresh automatically.'],
};

export function AuditNotice({ cluster, tick }) {
  const key = 'wolfee.blockpolicy.audit-notice.' + cluster;
  const [state, setState] = useState(null);
  const [hidden, setHidden] = useState(() => {
    try {
      return sessionStorage.getItem(key);
    } catch {
      return null;
    }
  });
  useEffect(() => {
    const controller = new AbortController();
    request(root + '/audit-source', { signal: controller.signal })
      .then(data => {
        if (controller.signal.aborted) return;
        const status = data?.state;
        setState(status === 'connected' || Object.hasOwn(messages, status) ? status : 'unknown');
        if (status === 'connected') {
          setHidden(null);
          try {
            sessionStorage.removeItem(key);
          } catch {
            /* Storage is optional. */
          }
        }
      })
      .catch(() => {
        if (!controller.signal.aborted) setState('unknown');
      });
    return () => controller.abort();
  }, [key, tick]);
  if (!messages[state] || hidden === state) return null;
  const [title, detail] = messages[state];
  function dismiss() {
    setHidden(state);
    try {
      sessionStorage.setItem(key, state);
    } catch {
      /* Keep dismissal in memory. */
    }
  }
  return (
    <aside className="bp-audit-notice" aria-label="Audit log status">
      <div role="status">
        <strong>{title}</strong>
        <p>{detail}</p>
      </div>
      <button type="button" onClick={dismiss} aria-label="Dismiss audit log warning">
        ×
      </button>
    </aside>
  );
}
