import test from 'node:test';
import assert from 'node:assert/strict';
import { belongsToPod, clearedBy, historyParams, historyRows, podIdentity } from './podEventIdentity.js';
import { fetchHistoryPage, loadAnomalyHistory, mergeHistory } from './forensicHistory.mjs';
import { initialFeed, updateFeed } from '../alerts/anomalyFeed.mjs';

const pod = {
  metadata: { name: 'task', namespace: 'ns', uid: 'current' },
  status: {
    podIP: '10.0.0.1',
    containerStatuses: [
      { containerID: 'containerd://main', lastState: { terminated: { containerID: 'cri-o://previous' } } },
      { containerID: 'containerd://side' },
    ],
    initContainerStatuses: [{ containerID: 'docker://init' }],
    ephemeralContainerStatuses: [{ containerID: 'containerd://debug' }],
  },
};
const identity = podIdentity(pod);
test('all containers are queried and UID-less sidecars do not become terminated pods', () => {
  const q = historyParams('ns', 'task', identity);
  assert.equal(q.get('container_ids'), 'debug,init,main,previous,side');
  assert.equal(q.get('pod_uid'), 'current');
  assert.equal(q.get('pod_ip'), '10.0.0.1');
  const runtime = [
    { pod: 'task', container_id: 'side' },
    { pod: 'task', pod_uid: 'old', container_id: 'old-container' },
    { pod: 'task', container_id: 'old-container' },
  ];
  const rows = historyRows([pod], runtime, [{ pod: 'task', containerId: 'debug' }]);
  assert.equal(rows.length, 2);
  assert.deepEqual(rows[0].events, [runtime[0]]);
  assert.equal(rows[0].anomalies.length, 1);
  assert.deepEqual(rows[1].events, runtime.slice(1));
  assert.equal(rows[1].uid, 'old');
});

test('same-name replacement cannot enter history with a different container or UID', () => {
  const old = { uid: '', ids: ['old-container'], ip: '10.0.0.1' };
  const current = { podUID: 'current', containerId: 'main', podIP: '10.0.0.1' };
  assert.equal(belongsToPod(current, old), false);
  assert.equal(belongsToPod({ podUID: 'old', containerId: 'main' }, identity), false);
  assert.equal(belongsToPod({ containerId: 'side' }, identity), true);
  assert.equal(belongsToPod({ podIP: '10.0.0.1' }, identity), true);
  assert.equal(belongsToPod(current, podIdentity(null)), false);
  assert.equal(belongsToPod(current, { uid: '', ids: [], ip: '10.0.0.2' }), false);
});

test('group revisions and overlapping history never inflate counts or consume extra rows', () => {
  assert.equal(
    mergeHistory(
      [],
      [
        { _rid: 4, id: 1 },
        { _rid: 5, id: 1 },
      ],
    ).length,
    2,
  );
  const first = { _rid: 1, forensicGroup: 'fg5:a', repeatCount: 1 };
  const repeated = { ...first, _rid: 999, repeatCount: 3 };
  let rows = mergeHistory([], [first, { _rid: 2, event_id: 'other' }]);
  rows = mergeHistory(rows, [repeated, first, repeated]);
  assert.equal(rows.length, 2);
  assert.equal(rows[0], repeated);
  assert.equal(mergeHistory(rows, [first]), rows);
  assert.equal(mergeHistory(rows, [{ ...repeated, _rid: 1000, podUID: 'current' }])[0].podUID, 'current');
  assert.equal(
    mergeHistory(
      rows,
      Array.from({ length: 50001 }, (_, i) => ({ _rid: i + 101 })),
    ).length,
    50003,
  );
});

test('hidden, restored and changed anomalies below a stable first ID reconcile on refresh', async () => {
  let tail = [{ id: '1' }];
  const top = Array.from({ length: 200 }, (_, i) => ({ id: String(201 - i) }));
  const read = async url => {
    const params = new URL(url, 'https://example.test').searchParams;
    assert.equal(params.get('pod_uid'), 'current');
    return Response.json({ events: params.has('before') ? tail : top });
  };
  const query = historyParams('ns', 'task', identity);
  const refresh = () => loadAnomalyHistory(read, query, new AbortController().signal);
  assert.equal((await refresh()).length, 201);
  tail = [];
  assert.equal((await refresh()).length, 200);
  tail = [{ id: '1', occurrences: 4 }];
  assert.equal((await refresh()).at(-1).occurrences, 4);
  await assert.rejects(
    loadAnomalyHistory(async () => Response.json({ events: top }), query, new AbortController().signal),
    /cursor/,
  );
});

test('unavailable API is not an empty page, deadline cancels stuck readers', async () => {
  const { signal } = new AbortController();
  await assert.rejects(
    fetchHistoryPage(async () => new Response(null, { status: 503 }), '/history', signal),
    /503/,
  );
  const request = (url, options) =>
    new Promise((resolve, reject) => {
      const timer = setTimeout(() => resolve(Response.json({ events: [] })), 200);
      options.signal.addEventListener('abort', () => {
        clearTimeout(timer);
        reject(options.signal.reason);
      });
    });
  await assert.rejects(fetchHistoryPage(request, '/history', signal, 5), { name: 'TimeoutError' });
  assert.deepEqual((await fetchHistoryPage(async () => Response.json({ events: [] }), '/history', signal)).events, []);
});

test('pre-clear responses cannot repopulate history, even after the initial pages are already cleared', () => {
  const cutoff = { ...identity, pod: 'task', ns: 'ns', at: Date.parse('2026-01-01T10:00:00Z') };
  const old = { id: '8', src_pod_uid: 'current', src_namespace: 'ns', src_pod: 'task', ts: '2026-01-01T09:00:00Z' };
  const next = { ...old, id: '9', last_seen: '2026-01-01T10:00:01Z' };
  const other = { ...old, id: '10', src_pod_uid: 'other' };
  assert.equal(clearedBy({ ...old, src_pod_uid: '', containerId: 'side' }, cutoff), true);
  assert.equal(clearedBy({ ...old, src_pod_uid: '', podIP: identity.ip }, cutoff), false);
  const state = updateFeed({ ...initialFeed, events: [old, other] }, { type: 'clearPod', cutoff });
  assert.deepEqual(state.events, [other]);
  const replay = updateFeed(state, { type: 'live', page: { events: [old, next] } });
  assert.deepEqual(replay.events, [other, next]);
});
