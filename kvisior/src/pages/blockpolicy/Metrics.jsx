import { Icon } from '../../components/Icon';

export function Metrics({ list, summary }) {
  const values = [
    ['configmgmt', 'Всего политик', list?.length, 'в реестре'],
    ['vulnmgmt', 'Блокировка', list?.filter(p => p.mode === 'Deny').length, 'Deny'],
    ['alertlog', 'С алертом', list?.filter(p => p.selection?.alerts).length, ''],
    ['syshealth', 'Срабатывания', summary?.total, 'за 24 ч'],
  ];
  const bins = summary?.hours || [];
  const peak = Math.max(1, ...bins);
  return (
    <section className="bp-metrics" aria-label="Сводка">
      {values.map(([icon, label, value, note]) => (
        <div key={icon}>
          <div className="bp-mini">
            <Icon name={icon} size={16} />
            {label}
          </div>
          <div className="bp-metric-data">
            <strong>{value ?? '—'}</strong>
            <small>{note}</small>
            {icon === 'syshealth' && bins.length > 0 && (
              <span className="bp-bars" aria-hidden="true">
                {bins.map((count, i) => (
                  <i key={i} style={{ height: 2 + (22 * count) / peak, opacity: count ? 1 : 0.35 }} />
                ))}
              </span>
            )}
          </div>
        </div>
      ))}
    </section>
  );
}
