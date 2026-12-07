// Responses are held in memory for the current authenticated shell and cluster.
let session;

export function startPageReads(urls, options = {}, loadModules = []) {
  const controller = new AbortController();
  const entries = new Map();
  const expiryTimers = new Set();
  const state = { entries, cluster: new Headers(options.headers).get('X-Cluster-ID') };
  session = state;

  async function warm(url) {
    const request = new AbortController();
    const abort = () => request.abort();
    controller.signal.addEventListener('abort', abort, { once: true });
    const deadline = setTimeout(abort, 10000);
    const entry = {};
    entries.set(url, entry);
    try {
      entry.promise = (async () => {
        const response = await fetch(url, { credentials: 'same-origin', ...options, signal: request.signal });
        const cacheControl = response.headers.get('cache-control') || '';
        if (!response.ok || response.redirected || /(?:^|,)\s*no-store\b/i.test(cacheControl)) {
          throw new Error(String(response.status));
        }
        const body = await response.arrayBuffer();
        return new Response(response.status === 204 ? null : body, {
          status: response.status,
          headers: response.headers,
        });
      })();
      await entry.promise;
      if (!controller.signal.aborted && entries.get(url) === entry) {
        entry.expiresAt = Date.now() + 30000;
        const expiry = setTimeout(() => {
          if (entries.get(url) === entry) entries.delete(url);
          expiryTimers.delete(expiry);
        }, 30000);
        expiryTimers.add(expiry);
      }
    } catch {
      entries.delete(url);
    } finally {
      clearTimeout(deadline);
      controller.signal.removeEventListener('abort', abort);
    }
  }

  async function worker(jobs) {
    while (!controller.signal.aborted && jobs.length) {
      try {
        await jobs.shift()();
      } catch {
        /* Foreground navigation can retry. */
      }
    }
  }
  const queue = [...new Set(urls)].map(url => () => warm(url));
  const timer = setTimeout(() => {
    void worker(queue);
    void worker(queue);
    void worker([...loadModules]);
  }, 100);
  return () => {
    clearTimeout(timer);
    controller.abort();
    for (const expiry of expiryTimers) clearTimeout(expiry);
    expiryTimers.clear();
    entries.clear();
    if (session === state) session = undefined;
  };
}

export async function pageFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    const current = session;
    current?.entries.clear();
    try {
      return await fetch(url, options);
    } finally {
      current?.entries.clear();
    }
  }

  const headers = new Headers(options.headers);
  const sameHeaders = [...headers.keys()].every(
    name => name === 'x-cluster-id' || (name === 'content-type' && headers.get(name) === 'application/json'),
  );
  if (
    method === 'GET' &&
    sameHeaders &&
    session?.cluster === headers.get('X-Cluster-ID') &&
    (!options.credentials || options.credentials === 'same-origin') &&
    !options.signal &&
    options.cache !== 'no-store'
  ) {
    const entry = session.entries.get(url);
    session.entries.delete(url);
    if (entry && (!entry.expiresAt || Date.now() < entry.expiresAt)) {
      try {
        const result = await entry.promise;
        if (!options.signal?.aborted) return result;
      } catch {
        /* Retry using the caller's own signal. */
      }
    }
  }
  return fetch(url, options);
}
