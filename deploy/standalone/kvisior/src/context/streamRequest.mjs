export function createStreamRequest(pathname, cursors) {
  const mode = pathname === '/forensics' ? 'sensor' : 'full';
  const params = new URLSearchParams({ snapshot: 'ref' });
  const cursor = cursors[mode] || '';
  if (cursor) params.set('since', cursor);
  if (mode === 'sensor') {
    params.set('types', 'sensor_snapshot');
    params.set('latest', '1');
  }
  const query = params.toString();
  return { mode, url: `/v1/stream${query ? `?${query}` : ''}` };
}

export function rememberStreamCursor(cursors, mode, cursor) {
  return { ...cursors, [mode]: cursor };
}
