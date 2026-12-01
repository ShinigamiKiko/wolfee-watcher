import { SearchInput, KindBadge } from '../../components/kit';
import { Icon } from '../../components/Icon';

export { KindBadge };

export function FilterInput({ value, onChange }) {
  return <SearchInput size="sm" value={value} onChange={onChange} placeholder="Filter…" />;
}

export function EmptyRow({ cols, msg, sensorOnline }) {
  return (
    <tr className="empty-row">
      <td colSpan={cols}>
        {sensorOnline === false ? (
          <span className="ic-label">
            <Icon name="alert" /> Sensor offline - no data
          </span>
        ) : (
          msg
        )}
      </td>
    </tr>
  );
}

export const Open = () => (
  <td className="t-muted">
    <Icon name="chevron-right" />
  </td>
);

export function Section({ title, meta, search, setSearch, children }) {
  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">
          {title}
          {meta && <span className="card-sub">{meta}</span>}
        </div>
        <FilterInput value={search} onChange={setSearch} />
      </div>
      {children}
    </div>
  );
}
