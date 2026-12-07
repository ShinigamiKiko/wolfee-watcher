import { useState } from 'react';
import { root, send } from './model';

export function DeletePolicyAction({ policy, cluster, onChange, onNotice, busy }) {
  const { name, uid, resourceVersion } = policy.metadata;
  const path = root + '/managed/' + encodeURIComponent(name);
  const [pending, setPending] = useState(false);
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
  return uid && resourceVersion ? (
    <button className="bp-delete" disabled={pending || busy} onClick={remove}>
      {pending ? 'Deleting…' : 'Delete policy'}
    </button>
  ) : null;
}
