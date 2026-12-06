import { Icon } from '../../components/Icon';

export function Metrics({ list, summary }) {
  const values = [
    ['configmgmt', 'Total policies', list?.length, 'in registry'],
    ['vulnmgmt', 'Blocking', list?.filter(p => !p.imported && p.mode === 'Deny').length, 'Deny'],
    ['alertlog', 'Alerts enabled', list?.filter(p => p.selection?.alerts).length, ''],
    ['syshealth', 'Policy hits', summary?.total, 'in the last 24 hours'],
  ];
  const bins = summary?.hours || [];
  const peak = Math.max(1, ...bins);
  return (
    <section className="bp-metrics" aria-label="Policy summary">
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
