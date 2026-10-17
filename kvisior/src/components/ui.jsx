export function SevBadge({ sev }) {
  if (!sev) return null;
  return <span className={`sev sev-${sev.toLowerCase()}`}>{sev}</span>;
}

export function StatusDot({ type, label }) {
  return <span className={`status-dot status-${type}`}>{label}</span>;
}

export function Tabs({ tabs, active, onSwitch }) {
  return (
    <div className="tabs" role="tablist">
      {tabs.map(t => (
        <button
          key={t.id}
          type="button"
          role="tab"
          aria-selected={active === t.id}
          className={`tab${active === t.id ? ' active' : ''}`}
          onClick={() => onSwitch(t.id)}
        >
          {t.label}
          {t.count != null && <span className={`tab-count${t.hot ? ' hot' : ''}`}>{t.count}</span>}
        </button>
      ))}
    </div>
  );
}
