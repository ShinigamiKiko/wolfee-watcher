import { SevBadge, StatusDot } from '../../components/ui';
import { EmptyState } from '../../components/EmptyState';
import { SortTh, Tag, sevTone, cx } from '../../components/kit';
import { epssLabel, epssTone } from '../../data/scanner';
import { Pager } from './VulnPager';
import { Icon } from '../../components/Icon';

const Dash = () => <span className="t-muted">—</span>;

function CveRow({ c, selected, onSelect }) {
  const epss = c.epssScore > 0 ? epssLabel(c.epssScore) : null;
  const tone = sevTone(c.severity);
  return (
    <tr className={selected ? 'selected' : ''} onClick={onSelect}>
      <td className="td-primary mono t-sm">{c.id}</td>
      <td title={c.bduId ? `${c.bduId}${c.bduSeverity ? ` · ${c.bduSeverity}` : ''}` : 'Not found in the FSTEC BDU'}>
        {c.bduId ? (
          <Tag tone="danger" mono>
            {c.bduId}
          </Tag>
        ) : (
          <Dash />
        )}
      </td>
      <td>
        <SevBadge sev={c.severity?.toUpperCase()} />
      </td>
      <td className={cx('mono t-sm t-strong', tone && `t-${tone}`)}>
        {c.cvssV3Score > 0 ? c.cvssV3Score.toFixed(1) : '—'}
      </td>
      <td className={cx('mono t-xs', epssTone(c.epssScore) ? `t-${epssTone(c.epssScore)}` : 't-muted')}>
        {epss?.text || '—'}
      </td>
      <td>
        {c.riskScore > 0 ? (
          <Tag tone={sevTone(c.riskLabel)} mono>
            {Number(c.riskScore).toFixed(1)}
          </Tag>
        ) : (
          <Dash />
        )}
      </td>
      <td className="t-sm">{c.pkgName}</td>
      <td className="mono t-xs t-muted">{c.pkgVersion}</td>
      <td className="mono t-xs t-muted clip clip--sm" title={c._imageName}>
        {c._imageName || '—'}
      </td>
      <td>
        {c.inKev ? (
          <span className="t-danger" title="CISA KEV - actively exploited">
            <Icon name="flame" />
          </span>
        ) : (
          <Dash />
        )}
      </td>
      <td>
        {c.pocs?.length > 0 ? (
          <span className="ic-label t-sm" title={`${c.pocs.length} PoC(s)`}>
            <Icon name="code" />
            {c.pocs.length}
          </span>
        ) : (
          <Dash />
        )}
      </td>
      <td>
        <StatusDot type={c.hasFix ? 'active' : 'error'} label={c.hasFix ? 'Yes' : 'No'} />
      </td>
    </tr>
  );
}

export function VulnCvesTab({
  total,
  rows,
  selected,
  setSelected,
  sortProps,
  filterInput,
  agentOnline,
  onScan,
  paginate,
  pagerProps,
}) {
  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">
          CVEs {total > 0 && <span className="card-sub">({total.toLocaleString()})</span>}
        </div>
        {filterInput}
      </div>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>CVE ID</th>
              <th title="FSTEC BDU - Russian national vulnerability database identifier">BDU</th>
              <th>Severity</th>
              <SortTh col="cvss" label="CVSS" {...sortProps} />
              <SortTh col="epss" label="EPSS" {...sortProps} />
              <SortTh col="risk" label="Risk" {...sortProps} />
              <th>Package</th>
              <th>Version</th>
              <th>Image</th>
              <th>KEV</th>
              <th>PoC</th>
              <th>Fix</th>
            </tr>
          </thead>
          <tbody>
            {total === 0 ? (
              <tr className="static">
                <td colSpan={12}>
                  <EmptyState
                    icon={agentOnline ? 'search' : 'wifi-off'}
                    title={agentOnline ? 'No scan results yet' : 'Scanner agent offline'}
                    sub={
                      agentOnline
                        ? 'Run a scan to detect CVEs in your cluster images.'
                        : 'Deploy scanner-agent to start vulnerability detection.'
                    }
                    action={
                      agentOnline && (
                        <button type="button" className="btn btn-primary" onClick={onScan}>
                          Start Scan
                        </button>
                      )
                    }
                  />
                </td>
              </tr>
            ) : (
              paginate(rows).map((c, i) => (
                <CveRow
                  key={i}
                  c={c}
                  selected={selected === c}
                  onSelect={() => setSelected(selected === c ? null : c)}
                />
              ))
            )}
          </tbody>
        </table>
      </div>
      <Pager {...pagerProps} total={rows.length} />
    </div>
  );
}
