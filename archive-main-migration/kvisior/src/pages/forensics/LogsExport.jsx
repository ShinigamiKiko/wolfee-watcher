import { useEffect, useRef, useState } from 'react';
import { apiFetch } from '../../data/cluster';
import { Icon } from '../../components/Icon';

const HOURS = [1, 3, 6, 12, 24];

function saveBlob(blob, name) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

export function LogsExport({ ns, pod, container, gone }) {
  const [open, setOpen] = useState(false);
  const [hours, setHours] = useState(6);
  const [loading, setLoading] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState(null);
  const [note, setNote] = useState(null);
  const wrapRef = useRef(null);

  useEffect(() => {
    const handler = e => {
      if (wrapRef.current && !wrapRef.current.contains(e.target)) {
        setOpen(false);
        setError(null);
      }
    };
    document.addEventListener('mousedown', handler);
    return () => document.removeEventListener('mousedown', handler);
  }, []);

  const download = async h => {
    setOpen(false);
    setError(null);
    setNote(null);
    setProgress(0);
    setLoading(true);
    const sinceSeconds = h * 3600;
    const name = container?.includes(':') ? container.split(':')[0] : container;
    const qs = name ? `&container=${encodeURIComponent(name)}` : '';
    const base = `/sensor/api/pods/${ns}/${pod}/logs?format=text&sinceSeconds=${sinceSeconds}${qs}`;
    const prevBase = `/sensor/api/pods/${ns}/${pod}/logs?format=text&previous=true&sinceSeconds=${sinceSeconds}${qs}`;
    const parts = ['[\n'];
    let count = 0;

    const collect = async (res, containerId) => {
      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let rest = '';
      const take = (text, final) => {
        const lines = (rest + text).split('\n');
        rest = final ? '' : lines.pop();
        const out = [];
        for (const l of lines) {
          if (!l.trim()) continue;
          const ts = l.match(/^\d{4}-\d{2}-\d{2}T[\d:.]+Z/)?.[0] || null;
          out.push(
            JSON.stringify({
              timestamp: ts,
              pod,
              namespace: ns,
              container: name || null,
              containerId,
              log: (ts ? l.slice(ts.length) : l).replace(/\x1b\[[0-9;]*m/g, '').trim(),
            }),
          );
        }
        if (!out.length) return;
        parts.push((count ? ',\n' : '') + out.join(',\n'));
        count += out.length;
      };
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        take(decoder.decode(value, { stream: true }), false);
        setProgress(count);
      }
      take(decoder.decode(), true);
    };

    try {
      const fetchOk = url =>
        apiFetch(url, { credentials: 'same-origin' })
          .then(r => (r.ok ? r : null))
          .catch(() => null);
      const prevRes = gone ? null : await fetchOk(prevBase);
      if (prevRes) await collect(prevRes, 'previous');
      const curRes = await fetchOk(base);
      if (curRes) await collect(curRes, 'current');
      if (!curRes && !prevRes) {
        setError('Sensor is unavailable or the pod was not found');
        return;
      }
      if (curRes?.headers.get('X-Logs-Truncated') === 'true') {
        setNote(`The ${h}h window is larger than the export limit; the file has its most recent lines.`);
      }
      parts.push('\n]\n');
      saveBlob(new Blob(parts, { type: 'application/json' }), `logs-${pod}-${container || 'all'}-${h}h.json`);
    } catch (err) {
      setError(`Failed to load: ${err.message}`);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="fns-snap-wrap" ref={wrapRef}>
      <button
        className="fns-btn"
        disabled={loading}
        onClick={() => {
          setOpen(o => !o);
          setError(null);
        }}
      >
        {loading ? (
          <>
            <Icon name="loader" /> {progress ? `${progress.toLocaleString()} lines…` : 'Loading…'}
          </>
        ) : (
          <>
            <Icon name="download" /> Logs · {hours}h
          </>
        )}
        {!loading && (
          <span className="fns-arrow">
            <Icon name="chevron-down" />
          </span>
        )}
      </button>
      {error && <div className="fns-snap-error">{error}</div>}
      {note && <div className="fns-snap-note">{note}</div>}
      {open && (
        <div className="fns-snap-menu">
          <div className="fns-snap-pod">logs · {pod.slice(0, 28)}</div>
          {HOURS.map(h => (
            <div
              key={h}
              className={`fns-snap-opt ${h === hours ? 'fns-snap-opt--active' : ''}`}
              onClick={() => {
                setHours(h);
                download(h);
              }}
            >
              Last {h} hour{h > 1 ? 's' : ''}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
