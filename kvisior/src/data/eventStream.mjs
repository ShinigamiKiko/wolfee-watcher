// Keep the URL (including cluster) fixed for the lifetime of a subscription.
// An immediate EOF after a successful HTTP handshake is still a failure.
export function subscribeEvents(url, { onOpen, onMessage, onError }) {
  let stopped = false,
    source,
    retry,
    stable;
  let failures = 0,
    skipReplay = false;
  function connect() {
    if (stopped) return;
    let next = url;
    if (skipReplay) {
      const parsed = new URL(url, window.location.href);
      parsed.searchParams.set('replay', 'none');
      next = parsed.href;
    }
    const es = new EventSource(next);
    source = es;
    const disconnect = event => {
      if (stopped || source !== es) return;
      clearTimeout(stable);
      source = undefined;
      es.close();
      if (event.type === 'resync') skipReplay = true;
      const delay = Math.min(30000, 2000 * 2 ** Math.min(failures, 4));
      failures++;
      retry = setTimeout(connect, delay + Math.floor(Math.random() * 500));
      onError?.(failures);
    };
    es.onopen = () => {
      if (stopped || source !== es) return;
      stable = setTimeout(() => {
        failures = 0;
        skipReplay = false;
      }, 25000);
      onOpen?.(failures !== 0);
    };
    es.addEventListener('resync', disconnect);
    es.onerror = disconnect;
    es.onmessage = event => {
      if (!stopped && source === es) onMessage(event);
    };
  }
  connect();
  return () => {
    stopped = true;
    clearTimeout(stable);
    clearTimeout(retry);
    source?.close();
  };
}
