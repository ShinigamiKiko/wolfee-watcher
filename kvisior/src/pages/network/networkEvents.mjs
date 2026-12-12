import { NETWORK_KINDS } from '../alerts/alertsConstants.js';

export function isBlockedEvent(event) {
  return event.kind === 'blocked' || event.kind === 'policy_blocked' || event.action === 'deny';
}

export function networkEvents(events) {
  return events.filter(
    event =>
      NETWORK_KINDS.has(event.kind) ||
      event.dst_ip ||
      event.kind === 'raw_socket' ||
      event.kind === 'connect' ||
      isBlockedEvent(event),
  );
}
