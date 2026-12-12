import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mergeWatchGroups } from './watchGroups.mjs';

const call = {
  ts: '2026-01-01T10:00:00Z',
  syscall: 'execve',
  containerId: 'cid',
  process: 'sh',
  cmdline: 'tool a b',
  execpath: '/usr/bin/tool',
  args: { argv: ['a', 'b'] },
  uid: 1000,
  source: { returnValue: 0 },
};

test('execution grouping preserves path, argv boundaries, UID and return value', () => {
  const calls = [
    { ...call, id: 'a' },
    { ...call, id: 'b', execpath: '/opt/tool' },
    { ...call, id: 'c', args: { argv: ['a b'] } },
    { ...call, id: 'd', uid: 0 },
    { ...call, id: 'e', source: { returnValue: -1 } },
  ];
  assert.equal(mergeWatchGroups([], calls).length, 5);
});

test('overlap between history and repeated Watch delivery does not inflate the count', () => {
  const history = [{ ...call, id: 'a', repeatCount: 2, forensicGroup: 'fg5:group' }];
  const a = { ...call, id: 'a' };
  const b = { ...call, id: 'b' };
  const rows = mergeWatchGroups(history, [a, b, b]);
  assert.equal(rows.length, 1);
  assert.equal(rows[0].repeatCount, 2);
});

test('connect distinguishes destination ports and normalizes port representations', () => {
  const connect = (id, port) => ({
    ...call,
    id,
    syscall: 'connect',
    args: { addr: { sin6_addr: '::1', sin6_port: port } },
  });
  const rows = mergeWatchGroups([], [connect('a', '80'), connect('b', 80), connect('c', 443)]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0].repeatCount, 2);
});
