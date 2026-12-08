export async function loadWatchedEvents({ fetchImpl = fetch, ns, pod, signal }) {
  const params = new URLSearchParams({ ns, pod });
  const response = await fetchImpl(`/v1/pod-syscall-events?${params}`, {
    credentials: 'same-origin',
    signal,
  });
  if (!response.ok) throw new Error('watched events unavailable');
  const data = await response.json();
  return (data.events || []).map(event => typeof event === 'string' ? JSON.parse(event) : event);
}

export function mergeRuntimeEvents(events) {
  const rows = [];
  const byKey = new Map();
  for (const event of events) {
    const key = event.forensicGroup || event.id;
    if (key && byKey.has(key)) {
      const index = byKey.get(key);
      if ((event.repeatCount || 1) > (rows[index].repeatCount || 1)) rows[index] = event;
    } else {
      if (key) byKey.set(key, rows.length);
      rows.push(event);
    }
  }
  return rows;
}
