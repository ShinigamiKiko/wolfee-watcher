import { useMemo } from 'react';
import { filterPodStats } from './usePodStats';
import { TimelineBars } from './TimelineBars';
import { EventRow } from './EventRow';
import { BinaryFilter } from './BinaryFilter';
import { Pager } from './Pager';
import { DataWindow } from '../../components/DataWindow';
import { Icon } from '../../components/Icon';
import { historyKey } from './forensicHistory.mjs';

const WINDOWS = [1, 6, 12, 24];

const COLUMNS = [
  { key: 'ts', label: 'Timestamp' },
  { key: 'sev', label: 'Severity' },
  { key: 'syscall', label: 'Syscall' },
  { key: 'cmdline', label: 'Cmdline / Args' },
  { key: 'process', label: 'Process' },
  { key: 'container', label: 'Container ID' },
  { key: 'pid', label: 'PID' },
  { key: 'podIP', label: 'Pod IP' },
];

function Stat({ tone, label, value, sub }) {
  return (
    <div className={`fns-stat fns-stat--${tone}`}>
      <div className="fns-stat-lbl">{label}</div>
      <div className="fns-stat-val">{value}</div>
      <div className="fns-stat-sub">{sub}</div>
    </div>
  );
}

export function RuntimeEventsTab({
  table,
  stats,
  windowH,
  setWindowH,
  coverage,
  anomalyError,
  loadingAnomalies,
  onLoadOlder,
  activeContainer,
  podIP,
  getSev,
}) {
  const { visible, paged } = table;
  const activity = useMemo(
    () =>
      stats
        ? [
            ...filterPodStats(stats, activeContainer, table.filterSev, table.filterBins, getSev),
            ...visible.filter(e => e._anomaly),
          ]
        : visible,
    [stats, activeContainer, table.filterSev, table.filterBins, getSev, visible],
  );
  const count = sev =>
    activity.reduce(
      (n, e) =>
        n +
        (!sev || (!e._anomaly && getSev(e.syscall, e.execpath, e.process) === sev)
          ? (e.count ?? e.repeatCount ?? 1)
          : 0),
      0,
    );
  const procs = new Set(activity.map(e => e.process).filter(Boolean)).size;
  const containerNote = activeContainer ? ` · ${activeContainer}` : '';

  return (
    <>
      <div className="fns-toolbar">
        <span className="fns-toolbar-label">Window:</span>
        <div className="fns-pills">
          {WINDOWS.map(h => (
            <div
              key={h}
              className={`fns-pill ${windowH === h ? 'fns-pill--active' : ''}`}
              onClick={() => setWindowH(h)}
            >
              {h}h
            </div>
          ))}
        </div>
      </div>

      <div className="fns-stats">
        <Stat tone="red" label="Critical" value={count('critical')} sub="events" />
        <Stat tone="orange" label="High" value={count('high')} sub="events" />
        <Stat tone="yellow" label="Medium" value={count('medium')} sub="events" />
        <Stat tone="blue" label={stats ? 'Stored' : 'Loaded'} value={count()} sub={`last ${windowH}h`} />
        <Stat tone="green" label="Processes" value={procs} sub="unique" />
      </div>

      <div className="fns-timeline">
        <div className="fns-section-hdr">
          <span className="fns-section-title">Activity timeline</span>
          <span className="fns-section-count">
            {windowH}h window{containerNote}
          </span>
        </div>
        <TimelineBars events={activity} windowH={windowH} />
        <div className="fns-bar-labels">
          <span>{windowH}h ago</span>
          <span>{Math.round(windowH / 2)}h ago</span>
          <span>now</span>
        </div>
      </div>

      <div className="fns-filter-row">
        <span className="fns-toolbar-label">Filter:</span>
        <BinaryFilter
          filterSev={table.filterSev}
          onSevChange={table.setFilterSev}
          filterBins={table.filterBins}
          onBinsChange={table.setFilterBins}
        />
      </div>

      <div>
        <div className="fns-section-hdr">
          <span className="fns-section-title">Runtime events</span>
          <span className="fns-section-count">
            {visible.length} rows{containerNote}
            {coverage.loading && <> · loading older events…</>}
            {!coverage.loading && coverage.has && (
              <span className="t-warning">
                {' '}
                · more history available{' '}
                <button className="fns-btn" onClick={onLoadOlder}>
                  Load older events
                </button>
              </span>
            )}
          </span>
        </div>
        {coverage.unidentified && (
          <div role="status">No pod UID, container ID or IP is available to identify this pod.</div>
        )}
        {coverage.initial && <div role="status">Loading runtime history…</div>}
        {!coverage.initial && loadingAnomalies && <div role="status">Loading anomalies…</div>}
        {coverage.error && <div role="status">Runtime history unavailable. Retrying…</div>}
        {coverage.olderError && (
          <div role="status">Could not load older events. Select Load older events to retry.</div>
        )}
        {anomalyError && <div role="status">Could not refresh anomalies. Retrying…</div>}
        <DataWindow
          label="Runtime events"
          fit={false}
          className="fns-events-window"
          deps={[windowH, activeContainer]}
          footer={
            <Pager
              total={visible.length}
              page={table.page}
              setPage={table.setPage}
              pageSize={table.pageSize}
              setPageSize={table.setPageSize}
            />
          }
        >
          <div className="fns-etable">
            <div className="fns-etable-hdr dw-sticky">
              {COLUMNS.map(c => (
                <div key={c.key} className="fns-col-head fns-col-head--sort" onClick={() => table.toggleSort(c.key)}>
                  {c.label}
                  {table.sortCol === c.key && (
                    <>
                      {' '}
                      <Icon name={table.sortDir === 'asc' ? 'chevron-up' : 'chevron-down'} />
                    </>
                  )}
                </div>
              ))}
            </div>
            {visible.length === 0
              ? !loadingAnomalies &&
                !coverage.unidentified &&
                !coverage.initial &&
                !coverage.error &&
                !anomalyError && (
                  <div className="fns-empty">
                    {coverage.has ? 'No matching events in loaded pages' : 'No events for this window'}
                  </div>
                )
              : paged.map((ev, index) => (
                  <EventRow
                    key={historyKey(ev) || `${ev.ts}-${ev.syscall}-${ev.pid}-${index}`}
                    ev={ev}
                    podIP={podIP}
                    getSev={getSev}
                  />
                ))}
          </div>
        </DataWindow>
      </div>
    </>
  );
}
