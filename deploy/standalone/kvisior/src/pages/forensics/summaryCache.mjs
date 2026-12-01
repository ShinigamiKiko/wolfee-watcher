const summaries = new Map();

export function readSummaryCache(key = 'default') {
  const entry = summaries.get(key);
  if (!entry) return null;
  return { ...entry, items: structuredClone(entry.items) };
}

export function writeSummaryCache(items, key = 'default') {
  summaries.set(key, { items: structuredClone(items), cachedAt: Date.now() });
  return readSummaryCache(key);
}

export function summaryCacheIsStale(entry, ttlMs = 30_000, now = Date.now()) {
  return !entry || now - entry.cachedAt >= ttlMs;
}

export function clearSummaryCache(key = 'default') {
  summaries.delete(key);
}
