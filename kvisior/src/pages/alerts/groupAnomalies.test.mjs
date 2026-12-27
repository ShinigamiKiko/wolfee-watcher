import test from 'node:test';
import assert from 'node:assert/strict';
import { mergeAnomalies } from './anomalyFeed.mjs';
import { anomalyKey, anomalySelection, anomalyView, groupAnomalies } from './groupAnomalies.mjs';

const stamp = sec => new Date(Date.UTC(2026, 11, 16, 10, 0, sec)).toISOString();
const event = (id, sec, kind = 'unexpected_binary') => ({
  id,
  kind,
  ts: stamp(sec),
  last_seen: stamp(sec),
  occurrences: 1,
  revision: id,
});
const ids = rows => rows.map(e => e.id);

test('VFS read bytes accumulate only within one result and operation', () => {
  const part = { kind: 'sensitive_file_read', syscall: 'vfs_read', read_result: 'read', detail: 'a (read)' };
  const rows = [
    { ...part, read_bytes: 3 },
    { ...part, read_bytes: 4 },
    { ...part, read_result: 'zero bytes', detail: 'a (zero bytes)' },
    { ...part, syscall: 'vfs_readv', read_bytes: 9 },
  ].map((row, i) => ({ ...row, id: String(i), ts: stamp(i) }));
  const items = groupAnomalies(rows);
  assert.deepEqual(items.map(row => row.read_bytes).sort(), [0, 7, 9]);
  assert.equal(items.find(row => row.read_bytes === 7).occurrences, 2);
});

test('file access groups keep distinct paths, outcomes and categories', () => {
  const rows = ['a opened', 'a opened', 'a denied', 'b opened'].map((detail, i) => ({
    id: String(i),
    ts: stamp(i),
    kind: 'sensitive_file_open',
    detail,
  }));
  const grouped = groupAnomalies([...rows, { ...rows[0], id: '4', kind: 'container_recon' }]);
  assert.deepEqual(grouped.map(row => row.occurrences).sort(), [1, 1, 1, 2]);
});

test('repeats refresh the selected anomaly without promoting it or changing its page', () => {
  const events = Array.from({ length: 53 }, (_, i) => event(String(i + 1), i));
  const before = anomalyView(events);
  const repeat = { ...events[1], revision: '54', last_seen: stamp(70), occurrences: 2 };
  const incoming = mergeAnomalies(events, [repeat]);
  const after = anomalyView(incoming, before.order);
  assert.deepEqual(ids(after.rows), ids(before.rows));
  assert.deepEqual(ids(after.rows.slice(50)), ['3', '2', '1']);
  assert.equal(anomalySelection(after.rows, '2').detail, repeat);
  assert.equal(mergeAnomalies(incoming, [events[1]]), incoming);
  const latest = anomalyView([...incoming, event('55', 71)], after.order);
  assert.equal(latest.rows[0].id, '55');
});

test('equal timestamps keep a deterministic order across polling, replay and older pages', () => {
  const a = event('9007199254740992', 1);
  const b = event('9007199254740993', 1);
  const repeat = { ...a, revision: '9007199254740994', occurrences: 2 };
  const initial = groupAnomalies([a, b]);
  assert.deepEqual(ids(initial), [b.id, a.id]);
  assert.deepEqual(ids(groupAnomalies([b, repeat, event('99', 1)])), [b.id, a.id, '99']);
  assert.deepEqual(ids(groupAnomalies([repeat, b])), ids(initial));
});

test('a late sample corrects first seen without moving the open live-only group', () => {
  const live = { ...event('live:abc', 3, 'unexpected_listen'), revision: undefined };
  const other = event('4', 2);
  const initial = anomalyView([other, live]);
  const next = { ...live, ts: stamp(1), last_seen: stamp(6), occurrences: 3 };
  const after = anomalyView(mergeAnomalies([other, live], [next]), initial.order);
  assert.deepEqual(ids(after.rows), [live.id, other.id]);
  assert.equal(after.rows[0].ts, stamp(1));
  assert.equal(after.rows[0].last_seen, stamp(6));
  const removed = anomalyView([other], after.order);
  assert.equal(removed.order.has(live.id), false);
  assert.deepEqual(ids(anomalyView([other, next], removed.order).rows), [other.id, live.id]);
});

test('legacy groups keep their selection while actions still target the chosen member', () => {
  const legacy = (id, sec) => ({ id, kind: 'unexpected_listen', ts: stamp(sec), src_pod: 'web' });
  const a = legacy('11', 3);
  const b = legacy('12', 5);
  const other = event('13', 2);
  const first = anomalyView([b, a, other]);
  const key = anomalyKey(first.rows[0]);
  const earlier = legacy('10', 1);
  const next = anomalyView([earlier, other, a, b], first.order);
  const selected = anomalySelection(next.rows, key);
  assert.equal(selected.row, next.rows[0]);
  assert.equal(selected.detail.occurrences, 3);
  assert.equal(selected.detail.ts, earlier.ts);
  assert.equal(selected.detail.last_seen, b.ts);
  assert.deepEqual(ids(selected.detail.members), ['10', '11', '12']);
  for (const member of [a, b, earlier]) {
    const pick = anomalySelection(next.rows, member.id);
    assert.equal(pick.row, selected.row);
    assert.equal(pick.detail, member);
  }
  assert.equal(anomalySelection(first.rows, earlier.id).detail, undefined);
});

test('legacy grouping keeps hours and workloads separate and leaves server groups intact', () => {
  const base = { kind: 'unexpected_binary', id: '1', src_pod: 'app', ts: stamp(0) };
  const server = { ...base, id: '4', occurrences: 3, last_seen: stamp(90) };
  const { rows } = anomalyView([
    base,
    { ...base, id: '2', ts: stamp(3600) },
    { ...base, id: '3', src_pod: 'worker' },
    server,
  ]);
  assert.equal(rows.length, 4);
  assert.equal(rows[0].id, '2');
  assert.equal(anomalySelection(rows, server.id).detail, server);
});
