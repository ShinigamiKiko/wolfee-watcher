// Events without a pod UID are indexed by source IP; never substitute an IP
// for a different, explicitly reported UID.
export function anomaliesForPod(byPod, name, podUID, podIP) {
  return [
    ...(podUID ? byPod.get(`${name}\0${podUID}`) || [] : []),
    ...(podIP && podIP !== podUID ? byPod.get(`${name}\0${podIP}`) || [] : []),
    ...(!podUID && !podIP ? byPod.get(`${name}\0`) || [] : []),
  ];
}
