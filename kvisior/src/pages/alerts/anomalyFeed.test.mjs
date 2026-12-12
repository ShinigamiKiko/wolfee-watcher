import test from 'node:test';
import assert from 'node:assert/strict';
import { initialFeed, updateFeed, pollAnomalies, anomalyPageURL, storedAnomaly } from './anomalyFeed.mjs';
import { evtPattern } from './eventFormat.js';
import { networkEvents, isBlockedEvent } from '../network/networkEvents.mjs';
import { apiSilenceAnomaly, apiUnsilenceAnomaly } from './alertsApi.js';

const row = (id, revision, occurrences = 1) => ({ id, revision, occurrences });
function apply(state, type, events, extra = {}, before) {
  return updateFeed(state, { type, page: { events, ...extra }, browsing: true, before });
}

test('older page cursors stay independent of live events and silent pages', () => {
  const oldestID = '9007199254740993';
  let s = apply(initialFeed, 'latest', [row(oldestID, '1')], { oldestID, hasOlder: true });
  s = apply(s, 'live', [row('4', '8', 3), row('topic:0:1:binary')]);
  s = apply(s, 'silent', [row('54', '7')], { oldestID: '54', hasOlder: true });
  assert.equal(anomalyPageURL({ before: s.before }), '/anomaly/api/anomalies?before=9007199254740993&limit=200');
  assert.equal(
    anomalyPageURL({ silent: true, before: s.silentBefore }),
    '/anomaly/api/anomalies/silent?before=54&limit=200',
  );
  s = apply(s, 'older', [row('4', '6', 2)], { hasOlder: false }, oldestID);
  assert.equal(s.events.length, 3);
  assert.equal(s.events.find(e => e.id === '4').occurrences, 3);
  assert.equal(s.before, '');
  assert.equal(s.silentBefore, '54');
  s = apply(s, 'silent', [row('33', '6')], {}, '54');
  assert.deepEqual(
    s.silent.map(e => e.id),
    ['54', '33'],
  );
  assert.equal(s.silentBefore, '');
});

test('older history is not clipped at 5000 or 10000 rows', () => {
  const events = Array.from({ length: 20_001 }, (_, i) => row(String(i + 1), String(i + 1)));
  const state = apply(initialFeed, 'latest', events, { oldestID: '1', hasOlder: false });
  assert.equal(state.events.length, events.length);
});

test('revision poll catches old group updates and silent changes across all pages', async () => {
  let s = apply(initialFeed, 'latest', [row('1', '1'), row('2', '2')]);
  const pages = [
    { events: [row('1', '9007199254740993', 7)], revision: '9007199254740993', hasMore: true },
    { events: [], revision: '9007199254740994', silencedIDs: ['2'] },
  ];
  const requests = [];
  const cursor = await pollAnomalies(
    { revision: '9007199254740992' },
    async query => {
      requests.push(anomalyPageURL(query));
      return pages.shift();
    },
    (type, page) => {
      s = updateFeed(s, { type, page });
    },
  );
  assert.deepEqual(requests, [
    '/anomaly/api/anomalies?afterRevision=9007199254740992&limit=500',
    '/anomaly/api/anomalies?afterRevision=9007199254740993&limit=500',
  ]);
  assert.equal(cursor.revision, '9007199254740994');
  assert.equal(s.events.length, 1);
  assert.equal(s.events[0].occurrences, 7);
  assert.equal(s.silent[0].id, '2');
});

test('a late response cannot undo silence, restoration or a newer group', () => {
  let s = apply(initialFeed, 'latest', [row('4', '7')]);
  s = apply(s, 'live', [], { silencedIDs: ['4'], revision: '8' });
  s = apply(s, 'live', [row('4', '7')]);
  assert.deepEqual(s.events, []);
  s = apply(s, 'changes', [row('4', '9', 2)]);
  s = apply(s, 'silent', [row('4', '8')]);
  s = apply(s, 'changes', [], { silencedIDs: ['4'], revision: '8' });
  assert.deepEqual(s.silent, []);
  assert.deepEqual(s.events, [row('4', '9', 2)]);
});

test('fallback polling retains original since cursor across latest refreshes', async () => {
  const requests = [];
  const next = await pollAnomalies(
    { since: '20' },
    async query => {
      requests.push(anomalyPageURL(query));
      return { events: [row('22')], lastID: query.since ? '22' : '902' };
    },
    () => {},
  );
  assert.equal(next.since, '22');
  assert.deepEqual(requests, ['/anomaly/api/anomalies?since=20&limit=500', '/anomaly/api/anomalies?latest=200']);
});

test('ACK is scoped to the binary, policy and actual network flow', () => {
  const e = {
    kind: 'unexpected_binary',
    src_namespace: 'ns',
    src_deployment: 'app',
    src_process: 'tool',
    detail: '/usr/bin/tool',
    policyId: 'a',
  };
  assert.match(evtPattern(e), /^v2:/);
  for (const change of [
    { detail: '/other/tool' },
    { policyId: 'b' },
    { src_process: 'other' },
    { src_container: 'other' },
  ])
    assert.notEqual(evtPattern(e), evtPattern({ ...e, ...change }));
  const flow = { ...e, kind: 'unauthorized_flow', dst_ip: '10.0.0.1', dst_port: 53, protocol: 'tcp' };
  for (const change of [{ dst_ip: '10.0.0.2' }, { dst_port: 54 }, { protocol: 'udp' }])
    assert.notEqual(evtPattern(flow), evtPattern({ ...flow, ...change }));
});

test('network counts and rows include policy_blocked and exclude non-network kinds', () => {
  const rows = networkEvents([
    { kind: 'policy_blocked' },
    { kind: 'unexpected_listen' },
    { kind: 'unexpected_binary' },
    { kind: 'blocked' },
    { action: 'deny' },
  ]);
  assert.equal(rows.length, 4);
  assert.equal(rows.filter(isBlockedEvent).length, 3);
});

test('only stored records may change state, failed and no-op writes reject', async t => {
  for (const e of [{ id: 'digest-app' }, { id: 'topic:3' }, { id: '33', _isHoneypot: true }])
    assert.equal(storedAnomaly(e), false);
  assert.equal(storedAnomaly(row('23')), true);
  const responses = [
    new Response('', { status: 403 }),
    Response.json({ updated: 0 }),
    Response.json({ updated: 1, revision: '30' }),
  ];
  t.mock.method(globalThis, 'fetch', async () => responses.shift());
  await assert.rejects(apiSilenceAnomaly('23'), /403/);
  await assert.rejects(apiUnsilenceAnomaly('23'), /No matching/);
  assert.equal(await apiSilenceAnomaly('23'), '30');
});
