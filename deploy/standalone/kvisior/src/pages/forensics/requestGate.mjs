export function createRequestGate() {
  let active = null;
  return {
    next() {
      if (active) active.abort();
      active = new AbortController();
      return { signal: active.signal, owner: active };
    },
    isCurrent(request) {
      return !request.signal.aborted && request.owner === active;
    },
    cancel() {
      if (active) active.abort();
      active = null;
    },
  };
}
