import test from 'node:test';
import assert from 'node:assert/strict';
import { readSummaryCache, writeSummaryCache, summaryCacheIsStale, clearSummaryCache } from './summaryCache.mjs';

test('summary cache immediately returns the last summary without mutating it', () => {
  const key = 'immediate-test';
  clearSummaryCache(key);
  writeSummaryCache([{ namespace: 'prod', pod: 'api', count: 7 }], key);
  const first = readSummaryCache(key);
  first.items[0].count = 99;
  assert.equal(readSummaryCache(key).items[0].count, 7);
  assert.equal(summaryCacheIsStale(first, 30_000, first.cachedAt + 1_000), false);
});

test('summary cache marks old entries stale', () => {
  const key = 'stale-test';
  clearSummaryCache(key);
  const entry = writeSummaryCache([], key);
  assert.equal(summaryCacheIsStale(entry, 30_000, entry.cachedAt + 30_001), true);
});
