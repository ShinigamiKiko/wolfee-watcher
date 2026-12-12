import { createContext, useContext, useEffect, useMemo, useSyncExternalStore } from 'react';
import { apiFetch } from '../../data/cluster';
import { createOverviewCache } from './overviewCache.mjs';

const Context = createContext(null);
export function ForensicOverviewProvider({ children }) {
  const cache = useMemo(
    () =>
      createOverviewCache(async () => {
        const result = await apiFetch('/v1/forensic-summary', {
          signal: AbortSignal.timeout(23000),
          cache: 'no-store',
        });
        if (!result.ok) throw new Error('Forensic history unavailable');
        return result.json();
      }),
    [],
  );
  useEffect(() => {
    cache.refresh();
    const timer = setInterval(() => {
      if (!document.hidden) cache.refresh();
    }, 30_000);
    const visible = () => {
      if (!document.hidden) cache.refresh();
    };
    document.addEventListener('visibilitychange', visible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', visible);
      cache.stop();
    };
  }, [cache]);
  return <Context.Provider value={cache}>{children}</Context.Provider>;
}
export function useForensicOverview() {
  const cache = useContext(Context);
  return { ...useSyncExternalStore(cache.subscribe, cache.getSnapshot), reload: cache.invalidate };
}
