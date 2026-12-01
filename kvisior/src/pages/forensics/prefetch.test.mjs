import test from 'node:test';
import assert from 'node:assert/strict';
import { prefetchForensics, startForensicsPrefetch } from './prefetch.mjs';
import { clearSummaryCache, readSummaryCache } from './summaryCache.mjs';

const flush = () => new Promise(resolve => setImmediate(resolve));

function fetchImplFactory(calls) {
  return async (url, options) => {
    calls.push({ url, options });
    const anomaly = url === '/v1/forensics/anomaly-summary';
    return {
      ok: true,
      json: async () => ({ pods: [anomaly ? { namespace: 'prod', pod: 'api', count: 2 } : { namespace: 'prod', pod: 'api', count: 7 }] }),
    };
  };
}

test('prefetch fills both Forensics summary caches', async t => {
  clearSummaryCache('forensics');
  clearSummaryCache('forensics-anomalies');
  t.after(() => { clearSummaryCache('forensics'); clearSummaryCache('forensics-anomalies'); });
  const calls = [];
  await prefetchForensics(fetchImplFactory(calls));
  assert.equal(readSummaryCache('forensics').items[0].count, 7);
  assert.equal(readSummaryCache('forensics-anomalies').items[0].count, 2);
  assert.deepEqual(calls.map(call => call.url).sort(), ['/v1/forensics/anomaly-summary', '/v1/forensics/summary']);
  calls.forEach(call => assert.equal(call.options.credentials, 'same-origin'));
});

test('background prefetch polls before Forensics opens and stops cleanly', async () => {
  const calls = [];
  let scheduled;
  let cleared;
  const stop = startForensicsPrefetch({
    fetchImpl: fetchImplFactory(calls),
    setIntervalFn: (fn, ms) => { scheduled = fn; assert.equal(ms, 30_000); return 17; },
    clearIntervalFn: id => { cleared = id; },
  });
  await flush();
  assert.equal(calls.length, 2);
  scheduled();
  await flush();
  assert.equal(calls.length, 4);
  stop();
  assert.equal(cleared, 17);
  scheduled();
  await flush();
  assert.equal(calls.length, 4);
});
