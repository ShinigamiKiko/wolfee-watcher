import { apiFetch } from '../../data/cluster';
import { useState, useEffect, useCallback, useRef } from 'react';
import { useSensor } from '../../context/SensorContext';
import { FSTEC } from './frameworks/fstec';
import '../../styles/compliance.scss';
import { CIS } from './frameworks/cis';
import { NIST } from './frameworks/nist';
import { PCI } from './frameworks/pci';
import { HIPAA } from './frameworks/hipaa';
import { Icon } from '../../components/Icon';
import { Pager } from '../../components/Pager';
import { usePaged } from '../../hooks/usePaged';

const STANDARDS = [
  { id: 'CIS', label: 'CIS Kubernetes 1.5', checks: CIS, color: 'var(--accent)' },
  { id: 'NIST', label: 'NIST 800-190', checks: NIST, color: 'var(--accent-2)' },
  { id: 'PCI', label: 'PCI DSS', checks: PCI, color: 'var(--warning)' },
  { id: 'HIPAA', label: 'HIPAA', checks: HIPAA, color: 'var(--accent-3)' },
  { id: 'FSTEC', label: 'FSTEC 118', checks: FSTEC, color: 'var(--danger)' },
];

function runStandard(std, data) {
  const results = std.checks.map(c => {
    try {
      const r = c.fn(data);
      return { ...c, ...r, score: Math.round((r.passing / r.total) * 100) };
    } catch (e) {
      return { ...c, passing: 0, total: 1, score: 0, entities: [], fix: '', err: e.message };
    }
  });
  const overall = results.length ? Math.round(results.reduce((s, r) => s + r.score, 0) / results.length) : 0;
  return { ...std, results, overall };
}

function scoreColor(n) {
  return n >= 80 ? 'var(--accent-3)' : n >= 50 ? 'var(--warning)' : 'var(--danger)';
}

function Donut({ value, size = 72, stroke = 7, color }) {
  const r = (size - stroke) / 2,
    circ = 2 * Math.PI * r;
  const dash = (Math.min(value, 100) / 100) * circ;
  const c = color || scoreColor(value);
  return (
    <svg className="co-donut" width={size} height={size}>
      <circle cx={size / 2} cy={size / 2} r={r} fill="none" stroke="var(--bg-elevated)" strokeWidth={stroke} />
      <circle
        cx={size / 2}
        cy={size / 2}
        r={r}
        fill="none"
        stroke={c}
        strokeWidth={stroke}
        strokeDasharray={`${dash} ${circ}`}
        strokeLinecap="round"
        className="co-donut__value"
      />
    </svg>
  );
}

const REFRESH_MS = 10 * 60 * 1000;

export function Compliance() {
  const { snapshot } = useSensor();
  const [standards, setStandards] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [lastScan, setLastScan] = useState(null);
  const [nextIn, setNextIn] = useState(REFRESH_MS);
  const [activeStd, setActiveStd] = useState('CIS');
  const [expanded, setExpanded] = useState(null);
  const [catFilter, setCatFilter] = useState('all');
  const timerRef = useRef(null);
  const countRef = useRef(null);

  const scan = useCallback(async () => {
    if (!snapshot) return;
    setLoading(true);
    setError(null);
    try {
      const [scanRes, anomalyRes] = await Promise.all([
        apiFetch('/scanner/results', { credentials: 'same-origin' }).catch(() => null),
        apiFetch('/anomaly/api/anomalies?latest=200', {
          credentials: 'same-origin',
          signal: AbortSignal.timeout(5000),
        }).catch(() => null),
      ]);
      const data = {
        snap: snapshot,
        scan: scanRes?.ok ? await scanRes.json() : { results: [] },
        anomaly: anomalyRes?.ok ? await anomalyRes.json() : { events: [] },
      };
      setStandards(STANDARDS.map(std => runStandard(std, data)));
      setLastScan(new Date());
      setNextIn(REFRESH_MS);
    } catch (e) {
      setError(e.message);
    }
    setLoading(false);
  }, [snapshot]);

  useEffect(() => {
    scan();
    timerRef.current = setInterval(scan, REFRESH_MS);
    countRef.current = setInterval(() => setNextIn(n => Math.max(0, n - 1000)), 1000);
    return () => {
      clearInterval(timerRef.current);
      clearInterval(countRef.current);
    };
  }, [scan]);

  const fmtCountdown = ms => {
    const s = Math.ceil(ms / 1000);
    return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
  };

  const current = standards.find(s => s.id === activeStd);
  const cats = current ? ['all', ...new Set(current.results.map(r => r.cat))] : ['all'];
  const visible = current
    ? current.results
        .filter(r => catFilter === 'all' || r.cat === catFilter)
        .slice()
        .sort((a, b) => a.score - b.score)
    : [];
  const { pageItems: pageControls, pager } = usePaged(visible, 'compliance.controls', [activeStd, catFilter]);

  return (
    <div className="co-page">
      <div className="co-header">
        <div>
          <span className="co-header-sub">CIS Kubernetes · NIST 800-190 · PCI DSS · HIPAA · FSTEC 118</span>
        </div>
        <div className="co-header-right">
          {lastScan && !loading && (
            <span className="co-next-scan">
              <Icon name="clock" /> in {fmtCountdown(nextIn)}
            </span>
          )}
          {lastScan && <span className="co-last-scan">Last scan: {lastScan.toLocaleTimeString()}</span>}
          <button className="co-btn" onClick={scan} disabled={loading}>
            <Icon name={loading ? 'loader' : 'refresh'} /> Scan now
          </button>
        </div>
      </div>

      {error && (
        <div className="co-banner">
          <Icon name="alert" /> {error}
        </div>
      )}
      {loading && (
        <div className="co-splash">
          <div className="np-spinner" />
          <span>Running compliance scan…</span>
        </div>
      )}

      {!loading && !error && (
        <>
          {}
          <div className="co-standards-bar">
            {standards.map(std => (
              <div
                key={std.id}
                className={`co-std-card${activeStd === std.id ? ' co-std-card--active' : ''}`}
                style={{ '--std-color': std.color }}
                onClick={() => {
                  setActiveStd(std.id);
                  setCatFilter('all');
                  setExpanded(null);
                }}
              >
                <div className="co-std-donut-wrap">
                  <Donut value={std.overall} size={60} stroke={6} color={std.color} />
                  <span className="co-std-pct" style={{ color: std.color }}>
                    {std.overall}%
                  </span>
                </div>
                <div>
                  <div className="co-std-name">{std.label}</div>
                  <div className="co-std-sub">
                    {std.results.filter(r => r.score === 100).length}/{std.results.length} controls
                  </div>
                </div>
              </div>
            ))}
          </div>

          {current && (
            <div className="co-main">
              {}
              <div className="co-cat-sidebar">
                <div className="co-cat-title">Categories</div>
                {cats.map(cat => {
                  const cr = cat === 'all' ? current.results : current.results.filter(r => r.cat === cat);
                  const score = cr.length ? Math.round(cr.reduce((s, r) => s + r.score, 0) / cr.length) : 0;
                  return (
                    <div
                      key={cat}
                      className={`co-cat-item${catFilter === cat ? ' active' : ''}`}
                      onClick={() => setCatFilter(cat)}
                    >
                      <span className="co-cat-name">{cat}</span>
                      {cat !== 'all' && (
                        <span className="co-cat-score" style={{ color: scoreColor(score) }}>
                          {score}%
                        </span>
                      )}
                    </div>
                  );
                })}
              </div>

              {}
              <div className="co-controls-wrap">
                <div className="co-controls-topbar">
                  <span className="co-controls-title">
                    {current.label}
                    {catFilter !== 'all' ? ` - ${catFilter}` : ''}
                    <span className="card-sub"> ({visible.length})</span>
                  </span>
                  <div className="co-controls-legend">
                    <span className="dot dot--ok" />
                    100%
                    <span className="dot dot--warning co-leg-gap" />
                    partial
                    <span className="dot dot--danger co-leg-gap" />
                    0%
                  </div>
                </div>

                <div className="co-controls">
                  {pageControls.map(r => (
                    <div
                      key={r.id}
                      className={`co-ctrl${expanded === r.id ? ' co-ctrl--open' : ''}`}
                      onClick={() => setExpanded(expanded === r.id ? null : r.id)}
                    >
                      <div className="co-ctrl-row">
                        <div className="co-ctrl-donut">
                          <Donut value={r.score} size={34} stroke={4} />
                          <span className="co-ctrl-donut-pct" style={{ color: scoreColor(r.score) }}>
                            {r.score}%
                          </span>
                        </div>
                        <div className="co-ctrl-body">
                          <span className="co-ctrl-title">{r.title}</span>
                          <span className="co-ctrl-sub">
                            {r.passing}/{r.total} {r.total === 1 ? 'check' : 'entities'} passing
                          </span>
                        </div>
                        <span className="co-ctrl-cat">{r.cat}</span>
                        <span className="co-ctrl-chev">
                          <Icon name={expanded === r.id ? 'chevron-down' : 'chevron-right'} />
                        </span>
                      </div>

                      {expanded === r.id && (
                        <div className="co-ctrl-expand">
                          <div className="co-ctrl-expand-row">
                            <span>Score</span>
                            <code className="co-ctrl-score" style={{ color: scoreColor(r.score) }}>
                              {r.score}%
                            </code>
                          </div>
                          <div className="co-ctrl-expand-row">
                            <span>Passing</span>
                            <code>
                              {r.passing} / {r.total}
                            </code>
                          </div>
                          {r.total - r.passing > 0 && (
                            <div className="co-ctrl-expand-row co-ctrl-expand-row--top">
                              <span>Failing</span>
                              <div className="co-ctrl-entities co-ctrl-entities--scroll">
                                {r.entities?.length > 0 ? (
                                  r.entities.map((e, i) => (
                                    <span key={i} className="co-ctrl-entity">
                                      {e}
                                    </span>
                                  ))
                                ) : (
                                  <span className="co-ctrl-entity co-ctrl-entity--more">
                                    {r.total - r.passing} entities
                                  </span>
                                )}
                              </div>
                            </div>
                          )}
                          <div className="co-ctrl-expand-row co-ctrl-expand-row--top">
                            <span>Fix</span>
                            <span className="t-xs t-secondary">{r.fix}</span>
                          </div>
                          {r.err && (
                            <div className="co-ctrl-expand-row">
                              <span>Error</span>
                              <code className="t-danger">{r.err}</code>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
                {visible.length > 0 && (
                  <div className="dw-foot">
                    <Pager {...pager} noun="controls" />
                  </div>
                )}
              </div>
            </div>
          )}
        </>
      )}
    </div>
  );
}
