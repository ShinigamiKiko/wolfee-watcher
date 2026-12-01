import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createOverviewCache } from './overviewCache.mjs';

test('navigation reuses an in-flight prefetch and a failed refresh keeps the last snapshot', async () => {
  let load;
  let calls = 0;
  const cache = createOverviewCache(() => {
    calls++;
    return new Promise((ok, fail) => {
      load = { ok, fail };
    });
  });
  const first = cache.refresh();
  assert.equal(first, cache.refresh());
  await Promise.resolve();
  load.ok({ events: [1] });
  await first;
  const second = cache.refresh();
  await Promise.resolve();
  assert.deepEqual(cache.getSnapshot().data.events, [1]);
  load.fail(new Error('offline'));
  await second;
  assert.equal(calls, 2);
  assert.deepEqual(cache.getSnapshot(), { data: { events: [1] }, error: true });
});

test('obsolete responses cannot repopulate invalidated history or another cluster', async () => {
  const wait = [];
  const a = createOverviewCache(() => new Promise(ok => wait.push(ok)));
  const b = createOverviewCache(async () => ['other cluster']);
  const old = a.refresh();
  await Promise.resolve();
  const current = a.invalidate();
  await Promise.resolve();
  wait[1]([]);
  await current;
  wait[0](['removed pod']);
  await old;
  await b.refresh();
  assert.deepEqual(a.getSnapshot().data, []);
  assert.deepEqual(b.getSnapshot().data, ['other cluster']);
});
