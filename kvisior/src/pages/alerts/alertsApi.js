import { apiFetch } from '../../data/cluster.js';
async function apiGetSilents() {
  const res = await apiFetch('/anomaly/api/silents', { credentials: 'same-origin' });
  if (!res.ok) throw new Error(`silents: ${res.status}`);
  const data = await res.json();
  return data.items || [];
}

async function apiPostSilent(type, key, summary) {
  const res = await apiFetch('/anomaly/api/silents', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body: JSON.stringify({ type, key, summary }),
  });
  if (!res.ok) throw new Error(`silents POST: ${res.status}`);
}

async function apiDeleteSilent(type, key) {
  const res = await apiFetch(`/anomaly/api/silents?type=${encodeURIComponent(type)}&key=${encodeURIComponent(key)}`, {
    method: 'DELETE',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`silents DELETE: ${res.status}`);
}

async function apiDeleteAnomaly(id) {
  const res = await apiFetch(`/anomaly/api/anomalies/delete?id=${encodeURIComponent(id)}`, {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`anomaly DELETE: ${res.status}`);
}

async function updatedRevision(res) {
  const { updated, revision } = await res.json();
  if (!updated) throw new Error('No matching anomaly was updated. Refresh and retry.');
  return revision;
}

async function apiSilenceAnomaly(id) {
  const res = await apiFetch(`/anomaly/api/anomalies/silence?id=${encodeURIComponent(id)}`, {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`anomaly silence: ${res.status}`);
  return updatedRevision(res);
}

async function apiUnsilenceAnomaly(id) {
  const res = await apiFetch(`/anomaly/api/anomalies/unsilence?id=${encodeURIComponent(id)}`, {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`anomaly unsilence: ${res.status}`);
  return updatedRevision(res);
}

export { apiGetSilents, apiPostSilent, apiDeleteSilent, apiDeleteAnomaly, apiSilenceAnomaly, apiUnsilenceAnomaly };
