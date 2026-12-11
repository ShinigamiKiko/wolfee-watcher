import test from 'node:test';
import assert from 'node:assert/strict';
import { startPageReads, pageFetch } from './pageReads.mjs';

test('background reads share one request only within the authenticated cluster', async t => {
  const calls = [];
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    calls.push([url, opts.method || 'GET', new Headers(opts.headers).get('X-Cluster-ID')]);
    return Response.json({ url, revision: calls.length });
  });
  const a = { headers: { 'X-Cluster-ID': 'A' } };
  const b = { headers: { 'X-Cluster-ID': 'B' } };
  const modules = [];
  const stop = startPageReads(['/one', '/two', '/three'], a, [() => modules.push('ready')]);
  t.after(stop);
  await new Promise(resolve => setTimeout(resolve, 150));
  assert.deepEqual(modules, ['ready']);
  assert.equal(calls.length, 3);
  assert.equal((await (await pageFetch('/one', a)).json()).revision, 1);
  await pageFetch('/two', b);
  assert.equal(calls.length, 4);
  await pageFetch('/edit', { ...a, method: 'PUT' });
  await pageFetch('/three', a);
  assert.equal(calls.length, 6);
  stop();
  await pageFetch('/two', a);
  assert.equal(calls.length, 7);
});

test('a failed or private background response is fetched again on navigation', async t => {
  const calls = new Map();
  t.mock.method(globalThis, 'fetch', async url => {
    const n = (calls.get(url) || 0) + 1;
    calls.set(url, n);
    return Response.json(
      { revision: n },
      {
        status: url === '/unavailable' && n === 1 ? 503 : 200,
        headers: url === '/private' ? { 'Cache-Control': 'private, no-store' } : {},
      },
    );
  });
  const urls = ['/unavailable', '/private', '/ready'];
  const stop = startPageReads(urls);
  t.after(stop);
  await new Promise(resolve => setTimeout(resolve, 150));
  for (const url of urls) {
    const response = await pageFetch(url);
    assert.equal(response.status, 200);
    assert.equal((await response.json()).revision, url === '/ready' ? 1 : 2);
  }
});

test('two foreground reads and idle prefetch share one request before the TTL', async t => {
  let calls = 0;
  t.mock.method(globalThis, 'fetch', async () => Response.json({ revision: ++calls }));
  const stop = startPageReads(['/alerts']);
  t.after(stop);
  const responses = await Promise.all([pageFetch('/alerts'), pageFetch('/alerts')]);
  assert.deepEqual(await Promise.all(responses.map(r => r.json())), [{ revision: 1 }, { revision: 1 }]);
  await new Promise(resolve => setTimeout(resolve, 150));
  assert.equal(calls, 1);
});
