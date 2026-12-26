import { Icon } from '../../components/Icon';

const fmtSize = n =>
  !n || n <= 0
    ? '—'
    : n < 1024
      ? `${n} B`
      : n < 1024 * 1024
        ? `${(n / 1024).toFixed(1)} KB`
        : `${(n / 1024 / 1024).toFixed(1)} MB`;

function Loading() {
  return (
    <>
      <Icon name="loader" /> Loading…
    </>
  );
}

export function FsDiffPanel({ diff, loading, error, watching, anomalyWatch, gone, onRefresh }) {
  return (
    <div className="fns-fsdiff">
      {error && (
        <div className="fns-empty" role="status">
          {error === 'timeout' ? 'FS Diff timed out.' : 'Could not load FS Diff.'}{' '}
          <button className="fns-btn" disabled={loading} onClick={onRefresh}>
            Retry
          </button>
        </div>
      )}
      {!gone && anomalyWatch && (
        <div className="fns-empty">
          Anomaly Watch does not record FS Diff. Stop it, then press Watch to start recording.
        </div>
      )}
      {!error && !watching && (gone || !anomalyWatch) && diff.length === 0 && (
        <div className="fns-empty">
          {loading ? (
            <Loading />
          ) : gone ? (
            'No file system changes were recorded for this pod'
          ) : (
            'Press Watch to record file changes. History is kept for 24 hours.'
          )}
        </div>
      )}
      {!error && watching && diff.length === 0 && (
        <div className="fns-empty">
          {loading ? <Loading /> : 'No changes yet. Checked every 2 minutes. History is kept for 24 hours.'}
        </div>
      )}
      {diff.length > 0 && (
        <>
          <div className="fns-fsdiff-hdr">
            <span>
              {diff.length} {diff.length === 1 ? 'change' : 'changes'}
            </span>
            <button className="fns-btn" onClick={onRefresh} disabled={loading}>
              {loading ? (
                <Icon name="loader" />
              ) : (
                <>
                  <Icon name="refresh" /> Refresh
                </>
              )}
            </button>
          </div>
          <div className="fns-fsdiff-list">
            <div className="fns-fsdiff-row fns-fsdiff-row--hdr">
              <span>Op</span>
              <span>Path</span>
              <span>Size</span>
              <span>Modified</span>
              <span>Container</span>
            </div>
            {diff.map((e, i) => (
              <div key={i} className={`fns-fsdiff-row fns-fsdiff-row--${e.op}`}>
                <span className={`fns-fsdiff-op fns-fsdiff-op--${e.op}`}>
                  {e.op}
                  {e.baseline && (
                    <span className="fns-fsdiff-base" title="Already in the container layer when watching started">
                      before watch
                    </span>
                  )}
                </span>
                <span className="fns-fsdiff-path" title={e.sha256 ? `${e.path}\nsha256 ${e.sha256}` : e.path}>
                  {e.path}
                </span>
                <span className="fns-fsdiff-size">{fmtSize(e.size)}</span>
                <span className="fns-fsdiff-time">{e.mtime ? new Date(e.mtime).toLocaleString() : '—'}</span>
                <span className="fns-fsdiff-ctr" title={e.container_id || ''}>
                  {e.container_id ? e.container_id.slice(0, 12) : '—'}
                </span>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
