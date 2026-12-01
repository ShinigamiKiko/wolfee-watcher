import { test } from 'node:test';
import assert from 'node:assert/strict';
import { anomaliesForPod } from './podEventIdentity.js';

test('uses source IP for events lacking a pod UID even when the pod has a UID', () => {
  const byPod = new Map([
    ['postgres-0\0uid-a', [{ id: 1 }]],
    [`postgres-0\0${'10.244.0.119'}`, [{ id: 2 }]],
  ]);
  assert.deepEqual(
    anomaliesForPod(byPod, 'postgres-0', 'uid-a', '10.244.0.119').map(e => e.id),
    [1, 2],
  );
});

test('does not assign events explicitly attributed to a different UID', () => {
  const byPod = new Map([['postgres-0\0uid-old', [{ id: 1 }]]]);
  assert.deepEqual(anomaliesForPod(byPod, 'postgres-0', 'uid-new', '10.244.0.119'), []);
});
