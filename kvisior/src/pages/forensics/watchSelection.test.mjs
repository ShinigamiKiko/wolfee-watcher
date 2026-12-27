import test from 'node:test';
import assert from 'node:assert/strict';
import { setImmediate as tick } from 'node:timers/promises';
import { watchNotice, watchSelection } from './watchSelection.mjs';

test('Watch distinguishes replay from a full ring and supports the older API', () => {
  assert.equal(watchNotice({ partial: false }), '');
  assert.match(watchNotice({ partial: true, missing: ['mmap'] }), /restored for mmap/);
  assert.match(watchNotice({ partial: true, limited: ['connect'] }), /buffer.*connect/);
  assert.match(watchNotice({ partial: true }), /unavailable/);
  assert.match(watchNotice({ replaying: true }), /Restoring/);
});

function fixture() {
  const pending = [];
  const reports = [];
  const queue = watchSelection(
    [],
    next =>
      new Promise((resolve, reject) => {
        pending.push({ next, resolve, reject });
      }),
    (...args) => reports.push(args),
  );
  return { pending, reports, queue };
}

test('rapid clicks reflect the latest selection immediately and queue one full update', async () => {
  const { queue, pending, reports } = fixture();
  const calls = new Set(['mmap', 'read']);
  queue.toggle('mmap', calls, 1);
  queue.toggle('read', calls, 1);
  queue.toggle('security_file_permission', new Set(['security_file_permission']), 1);
  queue.toggle('mmap', calls, 1);
  assert.equal(pending.length, 1);
  assert.deepEqual(reports.at(-1), [['security_file_permission'], [], true, false]);
  pending[0].resolve();
  await tick();
  assert.deepEqual(pending[1].next, ['security_file_permission']);
  pending[1].reject();
  await tick();
  assert.deepEqual(reports.at(-1), [['mmap'], ['mmap'], false, true]);
});

test('retry latest selection after earlier failure but never update a different pod', async () => {
  const { queue, pending, reports } = fixture();
  const family = new Set(['mmap', 'open']);
  queue.toggle('mmap', family, 6);
  queue.toggle('open', family, 6);
  pending[0].reject();
  await tick();
  assert.deepEqual(pending[1].next, ['mmap', 'open']);
  pending[1].resolve();
  await tick();
  assert.deepEqual(reports.at(-1), [['mmap', 'open'], ['mmap', 'open'], false, false]);
  queue.toggle('open', family, 6);
  queue.toggle('mmap', family, 6);
  queue.close();
  const count = reports.length;
  pending[2].resolve();
  await tick();
  assert.equal(pending.length, 3);
  assert.equal(reports.length, count);
});
