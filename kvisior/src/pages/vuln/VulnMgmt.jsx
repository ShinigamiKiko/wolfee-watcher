import { useState, useMemo, useEffect, useRef } from 'react';
import { useScanner } from '../../context/ScannerContext';
import { useBridge } from '../../context/BridgeContext';
import { useApp } from '../../context/AppContext';
import { useSensor } from '../../context/SensorContext';
import { Tabs } from '../../components/ui';
import { PageHeader, SearchInput, Stat, Tag, Notice } from '../../components/kit';
import { CveDetail } from './CveDetail';
import { SbomDetail } from './SbomDetail';
import { ScheduleModal } from './vulnWidgets';
import { TABS } from './sbom';
import { usePageSize } from '../../hooks/usePaged';
import { VulnLibsTab } from './VulnLibsTab';
import { VulnImagesTab } from './VulnImagesTab';
import { VulnCvesTab } from './VulnCvesTab';
import { VulnWorkloadsTab } from './VulnWorkloadsTab';
import { VulnNodesTab } from './VulnNodesTab';
import { useImageRows, useWorkloadRows, useNodeRows } from './useVulnRows';
import { Icon } from '../../components/Icon';
import { ProgressLine } from '../../components/ProgressLine';
import { useReportDownload } from '../../reports/useReportDownload';
import '../../styles/vuln.scss';

const fmt = v => (typeof v === 'number' && v > 999 ? v.toLocaleString() : v);

export function VulnMgmt() {
  const { toast } = useApp();
  const {
    allCVEs,
    results,
    summary,
    clusterImages,
    agentOnline,
    scanning,
    startScan,
    stopScan,
    schedule,
    updateSchedule,
    progress,
    scanErrors,
  } = useScanner();
  const { nodeStats } = useBridge();
  const { nodes: sensorNodes, workloads } = useSensor();

  const [tab, setTab] = useState(() => {
    return localStorage.getItem('wv_vuln_image') ? 'Images' : 'CVEs';
  });
  const [selected, setSelected] = useState(null);
  const [search, setSearch] = useState(() => {
    const img = localStorage.getItem('wv_vuln_image');
    if (img) localStorage.removeItem('wv_vuln_image');
    return img || '';
  });
  const [sortCol, setSortCol] = useState('cvss');
  const [sortDir, setSortDir] = useState('desc');
  const [pageSize, setPageSize] = usePageSize('vuln');
  const [page, setPage] = useState(1);
  const [nodeDrill, setNodeDrill] = useState(null);
  const [deployDrill, setDeployDrill] = useState(null);
  const [imageDrill, setImageDrill] = useState(null);
  const [scheduleOpen, setScheduleOpen] = useState(false);
  const [showProgress, setShowProgress] = useState(false);
  const [errorsDismissed, setErrorsDismissed] = useState(false);
  const [logCollapsed, setLogCollapsed] = useState(false);
  const [sbomSelected, setSbomSelected] = useState(null);
  const [sbomSearch, setSbomSearch] = useState('');
  const [sbomFilter, setSbomFilter] = useState('all');
  const [libsExtraH, setLibsExtraH] = useState(0);
  const [summaryH, setSummaryH] = useState(null);
  const summaryRef = useRef(null);

  const [starting, setStarting] = useState(false);
  const { busy: reporting, download } = useReportDownload();

  const exportPDF = () =>
    download('vuln', async ctx => {
      const { vulnReport } = await import('../../reports/vulnReport');
      return vulnReport({ results, cves: allCVEs, summary, ...ctx });
    });

  const handleScanAll = async () => {
    setShowProgress(true);
    setLogCollapsed(false);
    setErrorsDismissed(false);
    setSummaryH(null);
    setStarting(true);
    const res = await startScan([]);
    setStarting(false);
    if (res?.ok) {
      toast('info', 'Scan started', `Queued ${res.queued} image${res.queued === 1 ? '' : 's'} for scanning…`);
    } else if (res?.reason === 'empty') {
      toast('warn', 'Nothing to scan', res.message);
    } else if (res?.reason === 'busy') {
      toast('warn', 'Scan already running', res.message);
    } else {
      toast('error', 'Scan failed to start', res?.message || 'Scanner did not respond');
    }
  };

  const failedResults = useMemo(() => results.filter(r => r.status === 'error' || r.error), [results]);
  const okResults = results.length - failedResults.length;

  const wasScanningRef = useRef(false);
  useEffect(() => {
    if (wasScanningRef.current && !scanning) {
      const failed = failedResults.length || scanErrors.length;
      if (failed > 0) {
        toast(
          'error',
          'Scan finished with errors',
          `${failed} image${failed === 1 ? '' : 's'} failed - see the banner above the table`,
        );
      } else {
        toast('success', 'Scan complete', `${okResults} image${okResults === 1 ? '' : 's'} scanned`);
      }
    }
    wasScanningRef.current = scanning;
  }, [scanning]);

  const dragCleanupRef = useRef(null);
  useEffect(
    () => () => {
      dragCleanupRef.current?.();
    },
    [],
  );
  const startRowDrag = (e, onMove) => {
    e.preventDefault();
    dragCleanupRef.current?.();
    const startY = e.clientY;
    const move = ev => onMove(startY - ev.clientY);
    const cleanup = () => {
      window.removeEventListener('mousemove', move);
      window.removeEventListener('mouseup', cleanup);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
      dragCleanupRef.current = null;
    };
    dragCleanupRef.current = cleanup;
    document.body.style.cursor = 'row-resize';
    document.body.style.userSelect = 'none';
    window.addEventListener('mousemove', move);
    window.addEventListener('mouseup', cleanup);
  };
  const onLibsResizeDown = e => {
    const startH = libsExtraH;
    startRowDrag(e, dy => setLibsExtraH(Math.max(0, Math.min(400, startH + dy))));
  };
  const onSummaryResizeDown = e => {
    const el = summaryRef.current;
    if (!el) return;
    const full = el.scrollHeight;
    const startH = el.offsetHeight;
    startRowDrag(e, dy => {
      const h = Math.max(0, Math.min(full, startH - dy));
      setSummaryH(h >= full ? null : h);
    });
  };
  const handleStop = async () => {
    const res = await stopScan();
    if (res?.ok) toast('info', 'Stopping scan', 'Cancelling running Trivy processes…');
    else toast('error', 'Stop failed', res?.message || 'Could not stop the scan');
  };

  const totalCVEs = summary?.total || allCVEs.length;
  const critCVEs = summary?.critical || allCVEs.filter(c => c.severity?.toUpperCase() === 'CRITICAL').length;
  const highCVEs = summary?.high || allCVEs.filter(c => c.severity?.toUpperCase() === 'HIGH').length;
  const fixableCVEs = summary?.fixable || allCVEs.filter(c => c.hasFix).length;
  const critImages = results.filter(r => r.summary?.critical > 0).length;

  const imageRows = useImageRows(clusterImages, results);
  const deployRows = useWorkloadRows(workloads, results);
  const nodeRows = useNodeRows(sensorNodes, clusterImages, results, nodeStats);

  const q = search.toLowerCase();
  const toggleSort = col => {
    if (sortCol === col) setSortDir(d => (d === 'desc' ? 'asc' : 'desc'));
    else {
      setSortCol(col);
      setSortDir('desc');
    }
  };
  const sortProps = { sort: sortCol, dir: sortDir, onSort: toggleSort };

  const sortedFiltered = useMemo(() => {
    const filtered = allCVEs.filter(
      c =>
        !q ||
        c.id?.toLowerCase().includes(q) ||
        c.bduId?.toLowerCase().includes(q) ||
        c.pkgName?.toLowerCase().includes(q) ||
        c._imageName?.toLowerCase().includes(q),
    );
    const dir = sortDir === 'desc' ? 1 : -1;
    return [...filtered].sort((a, b) => {
      if (sortCol === 'cvss') return dir * ((b.cvssV3Score || 0) - (a.cvssV3Score || 0));
      if (sortCol === 'risk') return dir * ((b.riskScore || 0) - (a.riskScore || 0));
      if (sortCol === 'epss') return dir * ((b.epssScore || 0) - (a.epssScore || 0));
      return 0;
    });
  }, [allCVEs, q, sortCol, sortDir]);

  useEffect(() => {
    setPage(1);
  }, [q, sortCol, sortDir, pageSize, tab, imageDrill, deployDrill, nodeDrill, sbomSearch, sbomFilter]);

  const paginate = arr => {
    const tp = Math.max(1, Math.ceil(arr.length / pageSize));
    const cp = Math.min(page, tp);
    return arr.slice((cp - 1) * pageSize, cp * pageSize);
  };

  const filterInput = (
    <SearchInput size="sm" value={search} onChange={setSearch} placeholder={`Filter ${tab.toLowerCase()}…`} />
  );

  const exportCSV = () => {
    const rows = [
      ['CVE ID', 'BDU ID', 'BDU Severity', 'Severity', 'CVSS', 'EPSS', 'Package', 'Version', 'Has Fix', 'Image'],
    ];
    allCVEs.forEach(c =>
      rows.push([
        c.id,
        c.bduId || '',
        c.bduSeverity || '',
        c.severity,
        c.cvssV3Score,
        c.epssScore?.toFixed(4) || '',
        c.pkgName,
        c.pkgVersion,
        c.hasFix ? 'Yes' : 'No',
        c._imageName || '',
      ]),
    );
    const blob = new Blob([rows.map(r => r.join(',')).join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vulns.csv';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 60_000);
    toast('success', 'Exported', `${allCVEs.length} CVEs`);
  };

  const switchTab = t => {
    setTab(t);
    setSelected(null);
    setSearch('');
    setNodeDrill(null);
    setDeployDrill(null);
    setImageDrill(null);
  };
  const openImage = res => {
    setNodeDrill(null);
    setTab('Images');
    setImageDrill(res);
  };
  const doneCount = progress.filter(p => p.kind === 'ok').length;
  const failCount = progress.filter(p => p.kind === 'fail').length;
  const pagerProps = { pageSize, page, setPage, setPageSize };
  const shown = v => (scanning && !v ? '…' : fmt(v || 0));

  return (
    <div className="page active flex-page split-page" id="page-vulnmgmt">
      <div className="split-head">
        <PageHeader
          className="mb-12"
          title="Vulnerability Management"
          subtitle={
            <span className="row row--wrap">
              CVEs across images, deployments and nodes
              {agentOnline ? (
                <span className="row row--tight t-ok t-xs">
                  <span className="dot dot--ok" /> scanner online · {okResults} images scanned
                  {failedResults.length > 0 && <span className="t-danger"> · {failedResults.length} failed</span>}
                </span>
              ) : (
                <span className="row row--tight t-warning t-xs">
                  <Icon name="alert" /> scanner offline
                </span>
              )}
            </span>
          }
          actions={
            <>
              <button type="button" className="btn btn-outline" onClick={() => setScheduleOpen(true)}>
                <Icon name="clock" /> Schedule
                {schedule?.enabled && <Tag tone="accent">ON</Tag>}
              </button>
              {!scanning && (
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleScanAll}
                  disabled={!agentOnline || starting}
                  title={agentOnline ? 'Scan every image running in the cluster' : 'Scanner agent is offline'}
                >
                  {starting ? (
                    <>
                      <Icon name="loader" /> Starting…
                    </>
                  ) : (
                    <>
                      <Icon name="scan" /> Scan All Images
                    </>
                  )}
                </button>
              )}
              {scanning && (
                <button
                  type="button"
                  className="btn btn-danger"
                  onClick={handleStop}
                  title="Cancel running Trivy processes and clear the queue"
                >
                  <Icon name="loader" /> Stop Scan
                </button>
              )}
              {allCVEs.length > 0 && (
                <button type="button" className="btn btn-outline" onClick={exportCSV}>
                  <Icon name="download" /> CSV
                </button>
              )}
              {results.length > 0 && (
                <button
                  type="button"
                  className="btn btn-outline"
                  onClick={exportPDF}
                  disabled={!!reporting || scanning}
                  title={
                    scanning ? 'Wait for the scan to finish' : 'Download a PDF report of images and vulnerabilities'
                  }
                >
                  <Icon name={reporting ? 'loader' : 'download'} /> {reporting ? 'Building…' : 'PDF'}
                </button>
              )}
            </>
          }
        />

        <div
          ref={summaryRef}
          className="vuln-summary"
          style={summaryH == null ? undefined : { maxHeight: summaryH, opacity: Math.min(1, summaryH / 60) }}
        >
          {failedResults.length > 0 && !errorsDismissed && (
            <Notice tone="danger" icon="circle-x">
              <div className="row row--between">
                <span className="t-strong">
                  {failedResults.length} image{failedResults.length === 1 ? '' : 's'} failed to scan
                </span>
                <button
                  type="button"
                  className="btn-icon btn-icon--sm"
                  aria-label="Close scan errors"
                  onClick={() => setErrorsDismissed(true)}
                >
                  <Icon name="x" />
                </button>
              </div>
              <div className="scan-errors">
                {failedResults.slice(0, 6).map(r => (
                  <div key={r.image}>
                    <b>{r.image}</b> - {r.error || 'unknown error'}
                  </div>
                ))}
                {failedResults.length > 6 && <div>…and {failedResults.length - 6} more</div>}
              </div>
            </Notice>
          )}

          <div className="stats-grid stats-grid--5 mb-16">
            <Stat
              label="Total CVEs"
              tone="danger"
              value={shown(totalCVEs)}
              sub={critCVEs > 0 ? `${critCVEs} critical · ${highCVEs} high` : 'No critical CVEs'}
            />
            <Stat
              label="Images Scanned"
              tone="warning"
              value={shown(okResults)}
              sub={
                failedResults.length > 0
                  ? `${failedResults.length} failed to scan`
                  : critImages > 0
                    ? `${critImages} with critical`
                    : 'No critical images'
              }
            />
            <Stat
              label="Fixable"
              tone="ok"
              value={shown(fixableCVEs)}
              sub={totalCVEs > 0 ? `${Math.round((fixableCVEs / totalCVEs) * 100)}% of total` : '—'}
            />
            <Stat label="CISA KEV" tone="danger" value={shown(summary?.inKev)} sub="Actively exploited" />
            <Stat label="With PoC" tone="warning" value={shown(summary?.hasPoc)} sub="Public exploit code" />
          </div>

          {(scanning || (showProgress && progress.length > 0)) && (
            <div className="scan-log" data-open={!logCollapsed}>
              <div className="scan-log-head">
                <button
                  type="button"
                  className="scan-log-toggle"
                  aria-expanded={!logCollapsed}
                  onClick={() => setLogCollapsed(c => !c)}
                >
                  <Icon name={logCollapsed ? 'chevron-right' : 'chevron-down'} />
                  {scanning ? (
                    <span className="row row--tight t-accent t-strong">
                      <Icon name="loader" /> Scanning images…
                    </span>
                  ) : (
                    <span className="row row--tight t-ok t-strong">
                      <Icon name="check" /> Scan complete
                    </span>
                  )}
                  <span className="t-xs t-muted">
                    {doneCount} done{failCount > 0 && ` · ${failCount} errors`}
                  </span>
                </button>
                <button
                  type="button"
                  className="btn-icon btn-icon--sm"
                  aria-label="Hide scan log"
                  onClick={() => setShowProgress(false)}
                >
                  <Icon name="x" />
                </button>
              </div>
              {!logCollapsed && (
                <div className="scan-log-body">
                  {progress.slice(-30).map((line, i) => (
                    <ProgressLine key={i} line={line} compact />
                  ))}
                </div>
              )}
            </div>
          )}
        </div>

        <Tabs tabs={TABS.map(t => ({ id: t, label: t }))} active={tab} onSwitch={switchTab} />
        <div
          className="resize-grip vuln-grip"
          onMouseDown={onSummaryResizeDown}
          onDoubleClick={() => setSummaryH(null)}
          title="Drag up to enlarge the table · double-click to reset"
        />
      </div>

      {tab !== 'Libs' && (
        <div className="split-body">
          <div className="split-main">
            {tab === 'CVEs' && (
              <VulnCvesTab
                total={allCVEs.length}
                rows={sortedFiltered}
                selected={selected}
                setSelected={setSelected}
                sortProps={sortProps}
                filterInput={filterInput}
                agentOnline={agentOnline}
                onScan={handleScanAll}
                paginate={paginate}
                pagerProps={pagerProps}
              />
            )}

            {tab === 'Images' && (
              <VulnImagesTab
                imageDrill={imageDrill}
                setImageDrill={setImageDrill}
                imageRows={imageRows}
                q={q}
                results={results}
                agentOnline={agentOnline}
                handleScanAll={handleScanAll}
                paginate={paginate}
                pageSize={pageSize}
                page={page}
                setPage={setPage}
                setPageSize={setPageSize}
                setSelected={setSelected}
                filterInput={filterInput}
              />
            )}

            {tab === 'Deployments' && (
              <VulnWorkloadsTab
                rows={deployRows}
                drill={deployDrill}
                setDrill={setDeployDrill}
                q={q}
                filterInput={filterInput}
                paginate={paginate}
                pagerProps={pagerProps}
                onOpenImage={openImage}
              />
            )}

            {tab === 'Nodes' && (
              <VulnNodesTab
                rows={nodeRows}
                drill={nodeDrill}
                setDrill={setNodeDrill}
                q={q}
                filterInput={filterInput}
                paginate={paginate}
                pagerProps={pagerProps}
                onOpenImage={openImage}
              />
            )}
          </div>

          <CveDetail item={selected} onClose={() => setSelected(null)} />
        </div>
      )}

      {tab === 'Libs' && (
        <VulnLibsTab
          results={results}
          sbomSearch={sbomSearch}
          setSbomSearch={setSbomSearch}
          sbomFilter={sbomFilter}
          setSbomFilter={setSbomFilter}
          sbomSelected={sbomSelected}
          setSbomSelected={setSbomSelected}
          libsExtraH={libsExtraH}
          onLibsResizeDown={onLibsResizeDown}
          setLibsExtraH={setLibsExtraH}
          paginate={paginate}
          pageSize={pageSize}
          page={page}
          setPage={setPage}
          setPageSize={setPageSize}
        />
      )}

      <SbomDetail pkg={sbomSelected} onClose={() => setSbomSelected(null)} />

      {scheduleOpen && (
        <ScheduleModal schedule={schedule} onSave={updateSchedule} onClose={() => setScheduleOpen(false)} />
      )}
    </div>
  );
}
