function watchKey(event) {
  const ts = event.ts;
  const ms = typeof ts === 'number' ? (ts < 1e12 ? ts * 1000 : ts) : Date.parse(ts);
  const container = event.containerId || event.container_id;
  if (!event.syscall || !container || !Number.isFinite(ms)) return null;
  const execution = event.syscall === 'execve' || event.syscall === 'execveat';
  const addr = event.args?.addr || event.args?.address || event.args?.sockaddr;
  const peer =
    event.syscall === 'connect'
      ? [addr?.sin_addr ?? addr?.sin6_addr, String(addr?.sin_port ?? addr?.sin6_port ?? event.args?.port ?? '')]
      : [];
  return JSON.stringify([
    Math.floor(ms / 300000),
    event.syscall,
    event.cmdline || event.execpath || '',
    event.process || '',
    container,
    ...peer,
    ...(execution
      ? [event.execpath || event.binary || '', event.args?.argv, event.uid, event.source?.returnValue]
      : []),
  ]);
}

function deliveryID(event) {
  return event.event_id || event.eventId || (typeof event.id === 'string' && event.id) || JSON.stringify(event);
}

// A watch ring can overlap committed history. Its count is a partial view of the same group.
export function mergeWatchGroups(history, watched) {
  const rows = [...history];
  const saved = new Map();
  const receipts = new Map();
  const savedIDs = new Set(history.map(deliveryID));
  for (let i = 0; i < history.length; i++) {
    if (/^fg[45]:/.test(history[i].forensicGroup)) saved.set(watchKey(history[i]), i);
  }
  for (const event of watched) {
    const key = watchKey(event);
    const id = deliveryID(event);
    if (!key || event.forensicGroup) {
      if (!savedIDs.has(id) || event.forensicGroup) rows.push(event);
      savedIDs.add(id);
      continue;
    }
    if (!saved.has(key) && savedIDs.has(id)) continue;
    let ids = receipts.get(key);
    if (!ids) {
      ids = new Set();
      receipts.set(key, ids);
    }
    if (ids.has(id)) continue;
    ids.add(id);
    if (!saved.has(key)) {
      saved.set(key, rows.length);
      rows.push(event);
    }
    const index = saved.get(key);
    if (ids.size > (rows[index].repeatCount || 1)) rows[index] = { ...rows[index], repeatCount: ids.size };
  }
  return rows;
}
