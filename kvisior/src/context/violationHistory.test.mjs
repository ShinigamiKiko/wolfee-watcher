import test from 'node:test';
import assert from 'node:assert/strict';
import {
  appendViolation,
  compareViolations,
  honeypotIdentity,
  normalizeAuditViolation,
  normalizeRuntimeViolation,
  postureRows,
  readViolationHistory,
  reconcileHistory,
  violationKey,
} from './violationHistory.mjs';
import { postureState } from '../pages/violations/postureState.mjs';
import { mergeAuditWindow } from '../pages/auditlogs/windowEvents.mjs';

const records = Array.from({ length: 23000 }, (_, i) => ({ id: i + 1, _fp: 'v' + (i + 1) }));

test('latest history retains in-flight live events at the 20k limit', async () => {
  const page = await readViolationHistory('syscall', async url => {
    assert.match(url, /type=syscall&latest=1&limit=20000/);
    return { latest: true, violations: records.slice(2800, 22800) };
  });
  const live = records.slice(22800).map((r, i) => ({ ...r, _arrival: i + 1 }));
  const next = reconcileHistory(page, [records[0], ...live], 0);
  assert.equal(next.length, 20000);
  assert.equal(next[0].id, 3001);
  assert.equal(next.at(-1).id, 23000);
  assert.equal(next.filter(x => x.id > 22800).length, 200);
});

test('legacy pagination uses the cursor and keeps the newest window', async () => {
  const result = await readViolationHistory('audit', async url => {
    const params = new URL(url, 'https://test.invalid').searchParams;
    const since = Number(params.get('since'));
    const limit = params.has('latest') ? 200 : Number(params.get('limit'));
    return { violations: records.slice(since, since + limit) };
  });
  assert.equal(result.length, 20000);
  assert.equal(result[0].id, 3001);
  assert.equal(result.at(-1).id, 23000);
});

test('live repeat replaces the same fingerprint and replay cannot overwrite it', () => {
  const live = { ...records[1], _arrival: 4, hits: 10 };
  const merged = reconcileHistory(records.slice(0, 3), [live], 3);
  assert.equal(merged.length, 3);
  assert.equal(merged.at(-1).hits, 10);
  assert.equal(appendViolation(merged, records[1]), merged);
  assert.equal(appendViolation(merged, { ...live, _arrival: 5, hits: 11 }).at(-1).hits, 11);
  assert.equal(reconcileHistory([], merged, 4).length, 0);
  assert.notEqual(honeypotIdentity({ namespace: 'a' }), honeypotIdentity({ namespace: 'b' }));
});

const at = seconds => new Date(Date.UTC(2026, 0, 1, 0, 0, seconds)).toISOString();
const liveHit = (fingerprint, seconds) => ({
  ...normalizeRuntimeViolation({
    fingerprint,
    ruleId: 'rule',
    rule: 'Exec',
    event: { id: seconds, ts: at(seconds), pid: 100 + seconds },
  }),
  _arrival: seconds,
});
const displayOrder = rows => [...rows].sort(compareViolations).map(violationKey);

test('repeated syscalls refresh the event without changing the order of findings', () => {
  const first = liveHit('a', 1);
  let rows = [first, liveHit('b', 2)];
  for (const hit of [liveHit('a', 3), liveHit('b', 4), liveHit('a', 5)]) {
    rows = appendViolation(rows, hit);
    assert.deepEqual(displayOrder(rows), ['a', 'b']);
    assert.equal(rows.at(-1).pid, hit.pid);
  }
  assert.equal(rows.at(-1)._firstSeenMs, Date.parse(at(1)));
  assert.equal(rows.at(-1).ts, at(5));
  assert.equal(first.pid, 101);
  assert.deepEqual(displayOrder(appendViolation(rows, liveHit('c', 6))), ['a', 'b', 'c']);
});

test('a late history response supplies first seen while the live payload wins', () => {
  const history = normalizeRuntimeViolation({
    fingerprint: 'a',
    ruleId: 'rule',
    ruleName: 'Exec',
    ts: at(1),
    lastSeen: at(5),
    data: { id: 4, ts: at(4), pid: 104 },
  });
  assert.equal(history.ts, at(5));
  const other = liveHit('b', 2);
  const rows = reconcileHistory([other, history], [liveHit('a', 6)], 5);
  assert.deepEqual(displayOrder(rows), ['a', 'b']);
  assert.equal(rows.at(-1)._firstSeenMs, Date.parse(at(1)));
  assert.equal(rows.at(-1).pid, 106);
  assert.equal(rows.at(-1).ts, at(6));
  assert.equal(appendViolation(rows, { ...history, _arrival: 0 }), rows);
  assert.deepEqual(displayOrder(reconcileHistory([other, history], rows, 6)), ['a', 'b']);
});

test('simultaneous rows keep deterministic positions when the history window rotates', () => {
  const rows = [liveHit('b', 1), liveHit('a', 1)];
  assert.deepEqual(displayOrder(rows), ['a', 'b']);
  assert.deepEqual(displayOrder(appendViolation(rows, liveHit('b', 2))), ['a', 'b']);
  assert.notEqual(violationKey({ id: 1, _ruleId: 'a' }), violationKey({ id: 1, _ruleId: 'b' }));
});

test('live Unix seconds and legacy timestamps match the persisted detection time', () => {
  const iso = '2026-01-01T00:00:02.500Z';
  const ms = Date.parse(iso);
  for (const event of [{ ts: ms / 1000 }, { ts: ms }, { timestamp: iso }, { ts: 'invalid', timestamp: ms / 1000 }]) {
    const row = normalizeRuntimeViolation({ event });
    assert.equal(row._firstSeenMs, ms);
    assert.equal(row.ts, iso);
  }
});

test('audit repeats keep the original position and replace the selected event details', () => {
  const first = normalizeAuditViolation({
    fingerprint: 'a',
    ruleId: 'r',
    ruleName: 'Exec',
    ts: at(1),
    lastSeen: at(3),
    data: { id: 'one', timestamp: at(2), commands: ['one'] },
    hits: 2,
  });
  const other = normalizeAuditViolation({ fingerprint: 'b', timestamp: at(2) });
  const hit = {
    ...normalizeAuditViolation({
      fingerprint: 'a',
      ruleId: 'r',
      policy: 'Exec',
      timestamp: at(4),
      eventId: 'two',
      commands: ['two'],
    }),
    _arrival: 1,
  };
  const rows = appendViolation([first, other], hit);
  assert.deepEqual(displayOrder(rows), ['a', 'b']);
  const latest = rows.find(v => violationKey(v) === violationKey(first));
  assert.equal(latest._firstSeenMs, Date.parse(at(1)));
  assert.equal(latest.timestamp, at(4));
  assert.deepEqual(latest.commands, ['two']);
  assert.equal(latest._eventId, 'two');
  assert.deepEqual(displayOrder(reconcileHistory([other, first], [hit], 0)), ['a', 'b']);
});

test('Build and Deploy preserve first detection across polls, but forget removed findings', () => {
  for (const prefix of ['bld', 'dep']) {
    const row = (id, time) => ({ _fp: prefix + id, _detectedAt: time, detail: String(time) });
    const initial = postureRows([row('a', 1), row('b', 1)]);
    const next = postureRows([row('b', 2), row('a', 3), row('c', 4)], initial.firstSeen);
    assert.deepEqual(displayOrder(next.rows), [prefix + 'a', prefix + 'b', prefix + 'c']);
    assert.equal(next.rows[1]._firstSeenMs, 1);
    assert.equal(next.rows[1].detail, '3');
    const cleared = postureRows([], next.firstSeen);
    assert.equal(postureRows([row('a', 5)], cleared.firstSeen).rows[0]._firstSeenMs, 5);
  }
});

test('Deploy distinguishes same-name workloads without changing the suppression fingerprint', () => {
  const v = { _fp: 'dep::same', _policyId: 'policy', ns: 'test', workload: 'app', _detectedAt: 1 };
  const { rows } = postureRows([
    { ...v, kind: 'Deployment' },
    { ...v, kind: 'DaemonSet' },
  ]);
  assert.notEqual(violationKey(rows[0]), violationKey(rows[1]));
  assert.equal(rows[0]._fp, rows[1]._fp);
  assert.deepEqual(displayOrder(rows), displayOrder([...rows].reverse()));
});

test('live audit rows win over a late response and stay in timestamp order', () => {
  const events = mergeAuditWindow(
    [
      { uid: 'a', ts: 3 },
      { uid: 'c', ts: 4 },
    ],
    [
      { uid: 'a', ts: 1 },
      { uid: 'b', ts: 2 },
    ],
    2,
  );
  assert.deepEqual(events, [
    { uid: 'c', ts: 4 },
    { uid: 'a', ts: 3 },
  ]);
});

test('stale or absent posture cannot be shown as an empty successful scan', () => {
  const evaluatedAt = '2026-01-02T03:04:05Z';
  assert.match(postureState({ stale: true, evaluatedAt: null, findings: [] }).message, /Not evaluated/);
  assert.match(postureState({ stale: true, evaluatedAt, findings: [] }).message, /stale/);
  assert.match(postureState(null).message, /refresh/);
  assert.deepEqual(postureState({ evaluatedAt, findings: [] }), { findings: [] });
  assert.equal(postureState({ unavailable: true, findings: [] }).legacy, true);
  assert.deepEqual(postureState({ disabled: true, evaluatedAt: null, findings: [] }), { disabled: true, findings: [] });
});
