// Each authenticated shell owns its requests, including their cluster headers.
let session;
const ttl = 30_000;

export function startPageReads(urls, options = {}, loadModules = []) {
  const controller = new AbortController();
  const entries = new Map();
  const allowed = new Set(urls);

  function read(url) {
    const current = entries.get(url);
    if (current && Date.now() < current.expires) return current.promise;
    const entry = { expires: Infinity };
    entries.set(url, entry);
    entry.promise = (async () => {
      const request = new AbortController();
      const abort = () => request.abort();
      controller.signal.addEventListener('abort', abort, { once: true });
      const deadline = setTimeout(abort, 10000);
      try {
        const response = await fetch(url, { credentials: 'same-origin', ...options, signal: request.signal });
        const body =
          response.status === 204 || response.status === 205 || response.status === 304
            ? null
            : await response.arrayBuffer();
        const headers = response.headers;
        if (!response.ok || response.redirected || /(?:^|,)\s*no-store\b/i.test(headers.get('cache-control') || '')) {
          if (entries.get(url) === entry) entries.delete(url);
        }
        entry.expires = Date.now() + ttl;
        return () => new Response(body, { status: response.status, statusText: response.statusText, headers });
      } catch (error) {
        if (entries.get(url) === entry) entries.delete(url);
        throw error;
      } finally {
        clearTimeout(deadline);
        controller.signal.removeEventListener('abort', abort);
      }
    })();
    return entry.promise;
  }

  const state = { allowed, entries, read, cluster: new Headers(options.headers).get('X-Cluster-ID') };
  session = state;
  async function worker(queue) {
    while (!controller.signal.aborted && queue.length) {
      try {
        await queue.shift()();
      } catch {
        /* Retry on navigation. */
      }
    }
  }
  async function warm() {
    const queue = [...allowed].map(url => () => read(url));
    await Promise.all([worker(queue), worker(queue)]);
    if (!controller.signal.aborted) timer = setTimeout(warm, ttl);
  }
  let timer = setTimeout(() => {
    void warm();
    void worker([...loadModules]);
  }, 100);
  return () => {
    clearTimeout(timer);
    controller.abort();
    entries.clear();
    if (session === state) session = undefined;
  };
}

export async function pageFetch(url, options = {}) {
  const method = (options.method || 'GET').toUpperCase();
  const state = session;
  if (method !== 'GET' && method !== 'HEAD') {
    state?.entries.clear();
    try {
      return await fetch(url, options);
    } finally {
      state?.entries.clear();
    }
  }

  const headers = new Headers(options.headers);
  const sameHeaders = [...headers.keys()].every(
    name => name === 'x-cluster-id' || (name === 'content-type' && headers.get(name) === 'application/json'),
  );
  if (
    method === 'GET' &&
    state?.allowed.has(url) &&
    sameHeaders &&
    state.cluster === headers.get('X-Cluster-ID') &&
    (!options.credentials || options.credentials === 'same-origin') &&
    !options.cache
  ) {
    const signal = options.signal;
    if (signal?.aborted) throw signal.reason;
    let abort;
    const pending = state.read(url);
    let response;
    try {
      response = signal
        ? await Promise.race([
            pending,
            new Promise((_, reject) => {
              abort = () => reject(signal.reason);
              signal.addEventListener('abort', abort, { once: true });
            }),
          ])
        : await pending;
    } finally {
      if (abort) signal.removeEventListener('abort', abort);
    }
    if (state !== session) throw new DOMException('Session changed', 'AbortError');
    return response();
  }
  return fetch(url, options);
}
