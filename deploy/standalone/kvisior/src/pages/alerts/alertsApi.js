import { pageFetch } from '../../data/pageReads.mjs';
async function apiGetSilents() {
  const res = await pageFetch('/anomaly/api/silents', { credentials: 'same-origin' });
  if (!res.ok) throw new Error(`silents: ${res.status}`);
  const data = await res.json();
  return data.items || [];
}

async function apiPostSilent(type, key, summary) {
  const res = await pageFetch('/anomaly/api/silents', {
    method:  'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    body:    JSON.stringify({ type, key, summary }),
  });
  if (!res.ok) throw new Error(`silents POST: ${res.status}`);
}

async function apiDeleteSilent(type, key) {
  const res = await pageFetch(`/anomaly/api/silents?type=${encodeURIComponent(type)}&key=${encodeURIComponent(key)}`, {
    method: 'DELETE',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`silents DELETE: ${res.status}`);
}

async function apiDeleteAnomaly(id) {
  const res = await pageFetch(`/anomaly/api/anomalies/delete?id=${encodeURIComponent(id)}`, {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`anomaly DELETE: ${res.status}`);
}

async function apiSilenceAnomaly(id) {
  const res = await pageFetch(`/anomaly/api/anomalies/silence?id=${encodeURIComponent(id)}`, {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`anomaly silence: ${res.status}`);
}

async function apiUnsilenceAnomaly(id) {
  const res = await pageFetch(`/anomaly/api/anomalies/unsilence?id=${encodeURIComponent(id)}`, {
    method: 'POST',
    credentials: 'same-origin',
  });
  if (!res.ok) throw new Error(`anomaly unsilence: ${res.status}`);
}

async function apiGetSilentAnomalies() {
  const res = await pageFetch('/anomaly/api/anomalies/silent', { credentials: 'same-origin' });
  if (!res.ok) throw new Error(`silent anomalies: ${res.status}`);
  const data = await res.json();
  return data.events || [];
}

export {
  apiGetSilents, apiPostSilent, apiDeleteSilent, apiDeleteAnomaly,
  apiSilenceAnomaly, apiUnsilenceAnomaly, apiGetSilentAnomalies,
};
