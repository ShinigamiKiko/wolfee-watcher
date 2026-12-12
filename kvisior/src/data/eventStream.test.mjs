import test from 'node:test';
import assert from 'node:assert/strict';
import { subscribeEvents } from './eventStream.mjs';

test('disconnect after handshake backs off and resync skips another replay on the selected cluster', t => {
  const streams = [],
    timers = new Map(),
    opens = [],
    errors = [];
  const oldSource = globalThis.EventSource,
    oldWindow = globalThis.window;
  t.after(() => {
    globalThis.EventSource = oldSource;
    globalThis.window = oldWindow;
  });
  globalThis.window = { location: { href: 'https://test.invalid/ui/' } };
  globalThis.EventSource = class {
    constructor(url) {
      this.url = url;
      streams.push(this);
    }
    addEventListener(type, cb) {
      this[type] = cb;
    }
    close() {
      this.closed = true;
    }
  };
  t.mock.method(globalThis, 'setTimeout', (fn, delay) => {
    timers.set(fn, delay);
    return fn;
  });
  t.mock.method(globalThis, 'clearTimeout', fn => timers.delete(fn));
  const stop = subscribeEvents('/v1/stream?cluster=red&replay=mark', {
    onOpen: reconnect => opens.push(reconnect),
    onError: attempt => errors.push(attempt),
    onMessage() {
      throw Error('message after close');
    },
  });
  streams[0].onopen();
  streams[0].resync({ type: 'resync' });
  streams[0].onerror({ type: 'error' });
  assert.equal(timers.size, 1);
  const [[fn, delay]] = timers;
  assert.ok(delay >= 2000 && delay < 2500);
  timers.delete(fn);
  fn();
  assert.equal(streams[0].closed, true);
  const url = new URL(streams[1].url);
  assert.equal(url.searchParams.get('cluster'), 'red');
  assert.equal(url.searchParams.get('replay'), 'none');
  streams[1].onopen();
  streams[1].onerror({ type: 'error' });
  assert.deepEqual(opens, [false, true]);
  assert.deepEqual(errors, [1, 2]);
  assert.ok([...timers.values()][0] >= 4000);
  stop();
  streams[1].onmessage({});
  assert.equal(timers.size, 0);
});
