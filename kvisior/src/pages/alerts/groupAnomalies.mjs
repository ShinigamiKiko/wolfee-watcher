// Historical rows predate detector-side grouping. Keep the members available
// so silence/delete still acts on the exact row the operator selected.
export function groupAnomalies(events) {
  const groups = new Map();
  const result = [];
  for (const e of events) {
    if (e.occurrences || !['unexpected_binary', 'unexpected_listen'].includes(e.kind)) {
      result.push(e);
      continue;
    }
    const key = JSON.stringify([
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
    const g = groups.get(key);
    if (!g) {
      const group = { ...e, occurrences: 1, last_seen: e.ts, members: [e] };
      groups.set(key, group);
      result.push(group);
    } else {
      g.occurrences++;
      g.members.push(e);
      if (Date.parse(e.ts) < Date.parse(g.ts)) g.ts = e.ts;
      if (Date.parse(e.ts) > Date.parse(g.last_seen)) g.last_seen = e.ts;
    }
  }
  return result.sort((a, b) => Date.parse(b.last_seen || b.ts) - Date.parse(a.last_seen || a.ts));
}
