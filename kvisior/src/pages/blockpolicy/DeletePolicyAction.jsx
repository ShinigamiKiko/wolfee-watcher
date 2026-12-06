import { useEffect, useState } from 'react';
import { request, root, send } from './model';

export function DeletePolicyAction({ policy, cluster, onChange, onNotice, busy }) {
  const { name, uid, resourceVersion } = policy.metadata;
  const path = root + '/managed/' + encodeURIComponent(name);
  const [allowed, setAllowed] = useState(false),
    [pending, setPending] = useState(false);
  useEffect(() => {
    const abort = new AbortController();
    setAllowed(false);
    request(path, { signal: abort.signal })
      .then(r => {
        if (!abort.signal.aborted) setAllowed(r.canDelete === true);
      })
      .catch(() => {});
    return () => abort.abort();
  }, [path, uid, resourceVersion]);
  async function remove() {
    if (
      !window.confirm(
        `Delete policy "${name}" from cluster "${cluster}"? Its admission checks will stop and its managed binding will be removed.`,
      )
    )
      return;
    setPending(true);
    try {
      await send(path, 'DELETE', { uid, resourceVersion });
      onNotice(`Deletion requested for "${name}".`);
    } catch (e) {
      onNotice(e.message);
    } finally {
      setPending(false);
      onChange();
    }
  }
  return allowed && uid && resourceVersion ? (
    <button className="bp-delete" disabled={pending || busy} onClick={remove}>
      {pending ? 'Deleting…' : 'Delete policy'}
    </button>
  ) : null;
}
