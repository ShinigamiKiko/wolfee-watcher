import { NETWORK_KINDS } from '../alerts/alertsConstants';

export function anomalyToForensic(a) {
  const isNet = NETWORK_KINDS.has(a.kind);
  const dst = a.dst_ip ? `${a.dst_ip}${a.dst_port ? ':' + a.dst_port : ''}` : (a.dst_service || '');
  const cmdline = isNet
    ? `${a.kind} → ${dst || '?'}${a.protocol ? ' ' + a.protocol : ''}`
    : (a.detail || [a.syscall, dst && `→ ${dst}`].filter(Boolean).join(' ') || a.kind);
  return {
    id: `fanomaly-${a.id}`,
    ts: a.ts,
    namespace: a.src_namespace,
    pod: a.src_pod,
    process: a.src_process,
    node: a.src_node,
    container: a.src_container,
    syscall: isNet ? 'network' : (a.syscall || a.kind),
    cmdline,
    _anomaly: true,
    args: {
      kind: a.kind,
      ...(dst ? { dst } : {}),
      ...(a.detail ? { detail: a.detail } : {}),
      ...(a.baseline_state ? { baseline: a.baseline_state } : {}),
    },
  };
}
