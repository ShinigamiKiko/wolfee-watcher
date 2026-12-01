import { writeSummaryCache } from './summaryCache.mjs';

async function fetchPods(fetchImpl, url) {
  const response = await fetchImpl(url, { credentials: 'same-origin' });
  if (!response.ok) throw new Error(`${url} unavailable`);
  return response.json();
}

export async function prefetchForensics(fetchImpl = fetch) {
  const [summary, anomalies] = await Promise.allSettled([
    fetchPods(fetchImpl, '/v1/forensics/summary'),
    fetchPods(fetchImpl, '/v1/forensics/anomaly-summary'),
  ]);
  if (summary.status === 'fulfilled') writeSummaryCache(summary.value.pods || [], 'forensics');
  if (anomalies.status === 'fulfilled') writeSummaryCache(anomalies.value.pods || [], 'forensics-anomalies');
}

export function startForensicsPrefetch({
  fetchImpl = fetch,
  intervalMs = 30_000,
  setIntervalFn = setInterval,
  clearIntervalFn = clearInterval,
} = {}) {
  let active = true;
  const load = () => active ? prefetchForensics(fetchImpl) : Promise.resolve();
  load();
  const timer = setIntervalFn(load, intervalMs);
  return () => {
    active = false;
    clearIntervalFn(timer);
  };
}
