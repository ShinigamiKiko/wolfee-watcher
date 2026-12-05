import { useEffect, useState } from 'react';
import { request, root } from './model';

const messages = {
  disconnected: [
    'Журнал аудита не подключён',
    'Без audit.log новые срабатывания и алерты в этом кластере не появятся. Политики продолжают действовать.',
  ],
  partial: [
    'Журнал аудита доступен не на всех узлах',
    'Срабатывания и алерты с части узлов могут отсутствовать. Политики продолжают действовать.',
  ],
  unconfirmed: [
    'Нет подтверждения от сборщика аудита',
    'Новые срабатывания и алерты могут появляться с задержкой. Политики продолжают действовать.',
  ],
  unknown: ['Не удалось проверить журнал аудита', 'Статус подключения обновится при следующей проверке.'],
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
    <aside className="bp-audit-notice" aria-label="Состояние журнала аудита">
      <div role="status">
        <strong>{title}</strong>
        <p>{detail}</p>
      </div>
      <button type="button" onClick={dismiss} aria-label="Закрыть предупреждение о журнале аудита">
        ×
      </button>
    </aside>
  );
}
