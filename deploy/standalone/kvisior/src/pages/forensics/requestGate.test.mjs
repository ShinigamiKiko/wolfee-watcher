import test from 'node:test';
import assert from 'node:assert/strict';
import { createRequestGate } from './requestGate.mjs';

test('switching pods aborts the previous request', () => {
  const gate = createRequestGate();
  const first = gate.next();
  const second = gate.next();
  assert.equal(first.signal.aborted, true);
  assert.equal(second.signal.aborted, false);
});

test('late response is not accepted after a newer request', () => {
  const gate = createRequestGate();
  const first = gate.next();
  gate.next();
  assert.equal(gate.isCurrent(first), false);
});

test('unmount cancels the active request', () => {
  const gate = createRequestGate();
  const current = gate.next();
  gate.cancel();
  assert.equal(current.signal.aborted, true);
  assert.equal(gate.isCurrent(current), false);
});
