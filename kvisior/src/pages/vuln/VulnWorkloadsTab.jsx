import { SevBadge } from '../../components/ui';
import { EmptyState } from '../../components/EmptyState';
import { Crumbs, KindBadge, cx } from '../../components/kit';
import { relTime } from '../../utils/format';
import { Pager } from './VulnPager';
import { Icon } from '../../components/Icon';

const SEVERITIES = ['critical', 'high', 'medium', 'low'];

function WorkloadList({ rows, q, paginate, pagerProps, onOpen }) {
  const filtered = rows.filter(
    r => !q || r.name.toLowerCase().includes(q) || r.ns.includes(q) || r.kind.toLowerCase().includes(q),
  );
  return (
    <>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Name</th>
              <th>Controller</th>
              <th>Namespace</th>
              <th>Images</th>
              <th>Total CVEs</th>
              <th aria-label="Open" />
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr className="static">
                <td colSpan={6}>
                  <EmptyState
                    icon="layers"
                    title="No workload data"
                    sub="Sensor must be online to load real workloads from the cluster."
                  />
                </td>
              </tr>
            ) : (
              paginate(filtered).map((r, i) => (
                <tr key={i} onClick={() => onOpen(r)}>
                  <td className="td-primary">{r.name}</td>
                  <td>
                    <KindBadge kind={r.kind} />
                  </td>
                  <td className="t-sm">{r.ns}</td>
                  <td className="t-sm t-muted">{r.images.length}</td>
                  <td className={cx('mono t-sm', r.totalCVEs > 0 ? 't-danger' : 't-muted')}>{r.totalCVEs || '—'}</td>
                  <td className="t-muted">
                    <Icon name="chevron-right" />
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <Pager {...pagerProps} total={filtered.length} />
    </>
  );
}

function WorkloadImages({ workload, paginate, pagerProps, onOpenImage }) {
  return (
    <>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Image</th>
              <th>Severity</th>
              <th>Total CVEs</th>
              <th>Scanned</th>
              <th aria-label="Open" />
            </tr>
          </thead>
          <tbody>
            {paginate(workload.images).map((img, i) => {
              const res = workload.imageResults.find(r => r.image === img || r.name === img || img.startsWith(r.name));
              const topSev = res ? (SEVERITIES.find(s => res.summary?.[s] > 0) || '').toUpperCase() : null;
              return (
                <tr key={i} className={res ? '' : 'static t-muted'} onClick={() => res && onOpenImage(res)}>
                  <td className="td-primary mono t-xs">{img}</td>
                  <td>
                    {topSev ? <SevBadge sev={topSev} /> : <span className="t-muted t-xs">{res ? 'Clean' : '—'}</span>}
                  </td>
                  <td className={cx('mono t-sm', res?.summary?.total > 0 ? 't-danger' : 't-muted')}>
                    {res?.summary?.total != null ? res.summary.total : '—'}
                  </td>
                  <td className="t-sm t-muted">{res?.scannedAt ? relTime(res.scannedAt) : 'Not scanned'}</td>
                  <td className="t-muted">{res && <Icon name="chevron-right" />}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      <Pager {...pagerProps} total={workload.images.length} />
    </>
  );
}

export function VulnWorkloadsTab({ rows, drill, setDrill, q, filterInput, paginate, pagerProps, onOpenImage }) {
  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">
          {drill ? (
            <Crumbs
              items={[{ label: 'Workloads', onClick: () => setDrill(null) }, { label: drill.name }]}
              meta={`${drill.images.length} images`}
            />
          ) : (
            <>
              Workloads <span className="card-sub">({rows.length})</span>
            </>
          )}
        </div>
        {drill ? (
          <button type="button" onClick={() => setDrill(null)} className="btn btn-outline btn-sm">
            <Icon name="arrow-left" /> Back
          </button>
        ) : (
          filterInput
        )}
      </div>
      {drill ? (
        <WorkloadImages workload={drill} paginate={paginate} pagerProps={pagerProps} onOpenImage={onOpenImage} />
      ) : (
        <WorkloadList rows={rows} q={q} paginate={paginate} pagerProps={pagerProps} onOpen={setDrill} />
      )}
    </div>
  );
}
