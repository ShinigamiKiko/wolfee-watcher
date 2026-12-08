import test from 'node:test';
import assert from 'node:assert/strict';
import { loadWatchedEvents } from './watchEvents.mjs';

test('loads selected live syscall events for the requested pod', async () => {
  const controller = new AbortController();
  let request;
  const events = await loadWatchedEvents({
    fetchImpl: async (url, options) => {
      request = { url, options };
      return {
        ok: true,
        json: async () => ({ events: ['{"id":"one","syscall":"openat"}', { id: 'two', syscall: 'execve' }] }),
      };
    },
    ns: 'prod',
    pod: 'api-0',
    signal: controller.signal,
  });

  assert.equal(request.url, '/v1/pod-syscall-events?ns=prod&pod=api-0');
  assert.equal(request.options.credentials, 'same-origin');
  assert.equal(request.options.signal, controller.signal);
  assert.deepEqual(events, [
    { id: 'one', syscall: 'openat' },
    { id: 'two', syscall: 'execve' },
  ]);
});

test('a live watch overlaps one stored openat group without inflating the count', async () => {
  const { mergeWatchGroups } = await import('./watchGroups.mjs');
  const a = { id: 'a', ts: '2026-12-08T09:41:32+03:00', syscall: 'openat', cmdline: 'token', process: 'reports-control', containerId: 'cid' };
  const b = { ...a, id: 'b', pid: 123 };
  const saved = { ...a, forensicGroup: 'fg4:test', repeatCount: 2 };
  assert.deepEqual(mergeWatchGroups([saved], [b, a, b]), [saved]);
  assert.deepEqual(mergeWatchGroups([], [a, b, b]), [{ ...a, repeatCount: 2 }]);
  assert.equal(mergeWatchGroups([saved], [{ ...a, id: 'c', containerId: 'other' }]).length, 2);
});
