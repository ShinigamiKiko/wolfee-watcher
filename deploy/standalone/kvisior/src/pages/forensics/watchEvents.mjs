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
