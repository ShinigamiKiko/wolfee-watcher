export function anomalyKey(event) {
  return event._groupKey ?? String(event.id ?? event.ts);
}

function compareKeys(a, b) {
  // Stored IDs are decimal strings and can exceed Number.MAX_SAFE_INTEGER.
  return a.length - b.length || (a < b ? -1 : a > b ? 1 : 0);
}

// Older hubs stored individual events. The group's identity must survive
// a different representative, while actions still target the member's real ID.
function legacyKey(e) {
  return JSON.stringify([
    Math.floor(Date.parse(e.ts) / 3600000),
    e.cluster_id,
    e.policyId,
    e.kind,
    e.src_namespace,
    e.src_deployment,
    e.src_pod_uid,
    e.src_node,
    e.src_pod,
    e.src_container_id,
    e.src_container,
    e.src_parent,
    e.src_process,
    e.src_cmdline,
    e.syscall,
    e.detail,
    e.dst_ip,
    e.protocol,
  ]);
}

const groupedKinds = new Set([
  'unexpected_binary',
  'unexpected_listen',
  'sensitive_file_open',
  'sensitive_file_read',
  'sensitive_file_permission',
  'container_recon',
]);

function collectGroups(events) {
  const groups = new Map();
  const rows = [];
  for (const e of events) {
    if (e.occurrences || !groupedKinds.has(e.kind)) {
      rows.push(e);
      continue;
    }
    const key = legacyKey(e);
    if (!groups.has(key)) groups.set(key, []);
    groups.get(key).push(e);
  }
  for (const [key, members] of groups) {
    members.sort((a, b) => Date.parse(a.ts) - Date.parse(b.ts) || compareKeys(anomalyKey(a), anomalyKey(b)));
    rows.push({
      ...members[0],
      _groupKey: key,
      occurrences: members.length,
      ...(members[0].read_result && { read_bytes: members.reduce((sum, e) => sum + (e.read_bytes || 0), 0) }),
      last_seen: members.at(-1).ts,
      members,
    });
  }
  return rows;
}

// The feed tracks recent activity for eviction. Keep presentation order
// separate: a late occurrence can even move the server's first timestamp back.
export function anomalyView(events, previous = new Map()) {
  const rows = collectGroups(events);
  const order = new Map();
  for (const row of rows) {
    const key = anomalyKey(row);
    order.set(key, previous.get(key) ?? (Date.parse(row.ts) || 0));
  }
  rows.sort((a, b) => {
    const left = anomalyKey(a);
    const right = anomalyKey(b);
    return order.get(right) - order.get(left) || compareKeys(right, left);
  });
  return { rows, order };
}

export function groupAnomalies(events) {
  return anomalyView(events).rows;
}

export function anomalySelection(rows, key) {
  if (key != null) {
    for (const row of rows) {
      if (anomalyKey(row) === key) return { row, detail: row };
      const member = row.members?.find(e => anomalyKey(e) === key);
      if (member) return { row, detail: member };
    }
  }
  return {};
}
