// Each authenticated shell owns its selected cluster's cache.
export function createOverviewCache(load) {
  let snapshot = { data: null, error: false };
  let pending;
  let revision = 0;
  const listeners = new Set();
  function publish(next) {
    snapshot = next;
    listeners.forEach(fn => fn());
  }
  function refresh() {
    if (pending) return pending;
    const token = revision;
    pending = Promise.resolve()
      .then(load)
      .then(data => {
        if (revision === token) publish({ data, error: false });
      })
      .catch(() => {
        if (revision === token) publish({ ...snapshot, error: true });
      })
      .finally(() => {
        if (revision === token) pending = undefined;
      });
    return pending;
  }
  return {
    refresh,
    getSnapshot: () => snapshot,
    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    invalidate() {
      revision++;
      pending = undefined;
      publish({ data: null, error: false });
      return refresh();
    },
    stop() {
      revision++;
      pending = undefined;
    },
  };
}
