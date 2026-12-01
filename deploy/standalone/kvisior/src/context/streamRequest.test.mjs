import test from 'node:test';
import assert from 'node:assert/strict';
import { createStreamRequest, rememberStreamCursor } from './streamRequest.mjs';

test('Forensics opens a sensor-only event stream', () => {
  const request = createStreamRequest('/forensics', { full: '41', sensor: '8' });
  const url = new URL(request.url, 'http://local');
  assert.equal(request.mode, 'sensor');
  assert.equal(url.pathname, '/v1/stream');
  assert.equal(url.searchParams.get('types'), 'sensor_snapshot');
  assert.equal(url.searchParams.get('latest'), '1');
  assert.equal(url.searchParams.get('since'), '8');
});

test('sensor replay does not advance the full journal cursor', () => {
  const initial = { full: '41', sensor: '8' };
  const next = rememberStreamCursor(initial, 'sensor', '9');
  assert.deepEqual(next, { full: '41', sensor: '9' });
  const full = createStreamRequest('/dashboard', next);
  const url = new URL(full.url, 'http://local');
  assert.equal(full.mode, 'full');
  assert.equal(url.searchParams.get('since'), '41');
  assert.equal(url.searchParams.has('types'), false);
});
