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
