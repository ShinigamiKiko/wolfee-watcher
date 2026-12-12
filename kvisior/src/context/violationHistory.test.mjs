import test from 'node:test';
import assert from 'node:assert/strict';
import { appendViolation, honeypotIdentity, readViolationHistory, reconcileHistory } from './violationHistory.mjs';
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
