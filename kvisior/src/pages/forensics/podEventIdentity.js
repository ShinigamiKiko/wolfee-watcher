export function containerIDs(pod) {
  const status = pod?.status || {};
  const containers = [
    ...(status.containerStatuses || []),
    ...(status.initContainerStatuses || []),
    ...(status.ephemeralContainerStatuses || []),
  ];
  return [
    ...new Set(
      [
        ...(pod?._containerIDs || []),
        pod?._containerID,
        ...containers.flatMap(c => [c.containerID, c.lastState?.terminated?.containerID]),
      ]
        .filter(Boolean)
        .map(id => id.replace(/^[\w.-]+:\/\//, '')),
    ),
  ].sort();
}

export function podIdentity(pod) {
  return {
    uid: pod?.metadata?.uid || pod?.uid || '',
    ids: containerIDs(pod),
    ip: pod?.status?.podIP || pod?.status?.podIPs?.[0]?.ip || '',
  };
}

export function historyParams(ns, pod, { uid, ids, ip }) {
  const q = new URLSearchParams({ ns, pod });
  if (uid) q.set('pod_uid', uid);
  if (ids.length) {
    q.set('container_id', ids[0]);
    q.set('container_ids', ids.join(','));
  }
  if (ip) q.set('pod_ip', ip);
  return q;
}

// Explicit ownership beats fallback metadata, even if an IP or pod name has been reused.
export function belongsToPod(event, { uid, ids, ip }) {
  if (!uid && !ids.length) return Boolean(ip && (event.podIP || event.pod_ip) === ip);
  const owner = event.podUID || event.pod_uid;
  if (uid && owner) return owner === uid;
  const container = event.containerId || event.container_id;
  if (container && (uid || ids.length)) return ids.includes(container);
  if (owner && ids.length) return false;
  return Boolean(ip && (event.podIP || event.pod_ip) === ip);
}

// Clear uses stronger ownership than read. A recycled IP cannot remove rows.
export function clearedBy(event, cutoff) {
  if ((event.namespace || event.src_namespace) !== cutoff.ns || (event.pod || event.src_pod) !== cutoff.pod)
    return false;
  const uid = event.podUID || event.pod_uid || event.src_pod_uid;
  const id = event.containerId || event.container_id || event.src_container_id;
  if (uid ? uid !== cutoff.uid : !id || !cutoff.ids.includes(id)) return false;
  const time = event.last_seen || event.ts;
  const ts = typeof time === 'number' ? (time < 1e12 ? time * 1000 : time) : Date.parse(time);
  return !Number.isFinite(ts) || ts <= cutoff.at;
}

// Resolve owners before joining container-only and IP-only rows. In particular,
// a sidecar without a UID is not a separate terminated instance of a live pod.
export function historyRows(live, runtime, anomalies) {
  const rows = [];
  const byUID = new Map(),
    byContainer = new Map(),
    byIP = new Map();
  const key = (name, id) => name + '\0' + id;
  function index(row) {
    if (row.uid) byUID.set(key(row.name, row.uid), row);
    for (const id of row.ids) byContainer.set(key(row.name, id), row);
    if (row.ip && !byIP.has(key(row.name, row.ip))) byIP.set(key(row.name, row.ip), row);
  }
  function add(name, identity, pod) {
    const row = { name, ...identity, pod, events: [], anomalies: [] };
    rows.push(row);
    index(row);
    return row;
  }
  for (const p of live) add(p.metadata?.name || p.name, podIdentity(p), p);
  const items = [
    ...runtime.map(data => ({ data, uid: data.pod_uid, id: data.container_id, ip: data.pod_ip, type: 'events' })),
    ...anomalies.map(data => ({ data, uid: data.podUID, id: data.containerId, ip: data.podIP, type: 'anomalies' })),
  ];
  const priority = e => (e.uid ? 0 : e.id ? 1 : 2);
  for (const { data, uid, id, ip, type } of items.sort((a, b) => priority(a) - priority(b))) {
    const name = data.pod;
    if (!name) continue;
    const owner = uid ? byUID : id ? byContainer : byIP;
    const idKey = key(name, uid || id || ip || '');
    let row = owner.get(idKey);
    if (!row) {
      row = add(name, { uid: uid || '', ids: [], ip: ip || '' });
      owner.set(idKey, row);
    }
    if (id && !row.ids.includes(id)) row.ids.push(id);
    if (!row.ip && ip) row.ip = ip;
    index(row);
    row[type].push(data);
  }
  return rows;
}

// Events without a pod UID are indexed by source IP; never substitute an IP
// for a different, explicitly reported UID.
export function anomaliesForPod(byPod, name, podUID, podIP) {
  return [
    ...(podUID ? byPod.get(name + '\0' + podUID) || [] : []),
    ...(podIP && podIP !== podUID ? byPod.get(name + '\0' + podIP) || [] : []),
    ...(!podUID && !podIP ? byPod.get(name + '\0') || [] : []),
  ];
}
