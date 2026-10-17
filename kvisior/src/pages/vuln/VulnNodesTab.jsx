import { EmptyState } from '../../components/EmptyState';
import { Crumbs, cx } from '../../components/kit';
import { relTime } from '../../utils/format';
import { Pager } from './VulnPager';
import { Icon } from '../../components/Icon';

function NodeList({ rows, q, paginate, pagerProps, onOpen }) {
  const filtered = rows.filter(n => !q || n.name.includes(q));
  return (
    <>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Node</th>
              <th>Images</th>
              <th>Total CVEs</th>
              <th>Live Events</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr className="static">
                <td colSpan={4}>
                  <EmptyState
                    icon="server"
                    title="No node data"
                    sub="Nodes are loaded from the sensor. Make sure sensor is deployed."
                  />
                </td>
              </tr>
            ) : (
              paginate(filtered).map((n, i) => (
                <tr key={i} onClick={() => onOpen(n)}>
                  <td className="td-primary mono t-sm">{n.name}</td>
                  <td className={cx('t-sm', n.imageCount > 0 ? 't-primary' : 't-muted')}>{n.imageCount || '—'}</td>
                  <td className={cx('mono t-sm', n.total > 0 ? 't-danger' : 't-muted')}>{n.total || '—'}</td>
                  <td className={cx('mono t-sm', n.events > 0 ? 't-accent' : 't-muted')}>{n.events || '—'}</td>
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

function NodeImages({ node, paginate, pagerProps, onOpenImage }) {
  return (
    <>
      <div className="table-wrap">
        <table className="data-table">
          <thead>
            <tr>
              <th>Image</th>
              <th>Total CVEs</th>
              <th>Fixable</th>
              <th>Scanned</th>
            </tr>
          </thead>
          <tbody>
            {paginate(node.imageResults).map((r, i) => (
              <tr key={i} onClick={() => onOpenImage(r)}>
                <td className="td-primary mono t-xs">{r.name}</td>
                <td className={cx('mono t-sm', r.summary?.total > 0 ? 't-danger' : 't-ok')}>
                  {r.summary?.total || '—'}
                </td>
                <td className="t-sm t-ok">{r.summary?.fixable || '—'}</td>
                <td className="t-sm t-muted">{r.scannedAt ? relTime(r.scannedAt) : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager {...pagerProps} total={node.imageResults.length} />
    </>
  );
}

export function VulnNodesTab({ rows, drill, setDrill, q, filterInput, paginate, pagerProps, onOpenImage }) {
  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">
          {drill ? (
            <Crumbs
              items={[{ label: 'Nodes', onClick: () => setDrill(null) }, { label: drill.name }]}
              meta={`${drill.imageResults.length} images`}
            />
          ) : (
            <>
              Nodes - Image CVE Exposure <span className="card-sub">({rows.length})</span>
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
        <NodeImages node={drill} paginate={paginate} pagerProps={pagerProps} onOpenImage={onOpenImage} />
      ) : (
        <NodeList rows={rows} q={q} paginate={paginate} pagerProps={pagerProps} onOpen={setDrill} />
      )}
    </div>
  );
}
