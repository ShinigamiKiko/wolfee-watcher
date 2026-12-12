import { apiFetch, sseUrl } from '../data/cluster';
import { subscribeEvents } from './eventStream.mjs';

const BASE = '/scanner';

export async function listImages() {
  const r = await apiFetch(`${BASE}/images`, { credentials: 'same-origin' });
  if (!r.ok) throw new Error(`images: HTTP ${r.status}`);
  return r.json();
}

export async function getResults() {
  const r = await apiFetch(`${BASE}/results`, { credentials: 'same-origin' });
  if (!r.ok) throw new Error(`results: HTTP ${r.status}`);
  return r.json();
}

export async function getHistories() {
  const r = await apiFetch(`${BASE}/histories`, { credentials: 'same-origin' });
  if (!r.ok) throw new Error(`histories: HTTP ${r.status}`);
  return r.json();
}

export async function triggerScan(images = []) {
  const r = await apiFetch(`${BASE}/scan`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ images }),
  });
  if (r.status === 409) throw new Error('Scan already in progress');
  if (!r.ok) throw new Error(`scan: HTTP ${r.status}`);
  return r.json();
}

export async function stopScan() {
  const r = await apiFetch(`${BASE}/scan/stop`, { method: 'POST', credentials: 'same-origin' });
  if (!r.ok) throw new Error(`stop: HTTP ${r.status}`);
  return r.json();
}

export async function scannerHealth() {
  const r = await apiFetch(`${BASE}/health`, { credentials: 'same-origin' });
  if (!r.ok) return null;
  return r.json();
}

export function subscribeScanStream(onEvent, onError) {
  return subscribeEvents(sseUrl(`${BASE}/stream`), {
    onMessage(e) {
      try {
        onEvent(JSON.parse(e.data));
      } catch {}
    },
    onError(failures) {
      if (failures === 1) onError?.(new Error('Scanner stream interrupted. Reconnecting…'));
    },
  });
}

export function epssLabel(score) {
  const pct = (score * 100).toFixed(2) + '%';
  if (score >= 0.5) return { text: pct, color: 'var(--danger)' };
  if (score >= 0.1) return { text: pct, color: 'var(--warning)' };
  return { text: pct, color: 'var(--text-muted)' };
}

export function epssTone(score) {
  if (score >= 0.5) return 'danger';
  if (score >= 0.1) return 'warning';
  return undefined;
}

export function sortByRisk(cves) {
  return [...cves].sort((a, b) => {
    if (b.riskScore !== a.riskScore) return b.riskScore - a.riskScore;
    return b.cvssV3Score - a.cvssV3Score;
  });
}

export async function saveSchedule(schedule) {
  const r = await apiFetch(`${BASE}/schedule`, {
    method: 'PUT',
    credentials: 'same-origin',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(schedule),
  });
  if (!r.ok) throw new Error(`schedule: HTTP ${r.status}`);
  return r.json();
}
