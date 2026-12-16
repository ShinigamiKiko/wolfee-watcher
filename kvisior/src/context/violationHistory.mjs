export const HISTORY_CAP = 20_000;

export async function readViolationHistory(type, request) {
  const base = '/v1/violations?type=' + type;
  const first = await request(base + '&latest=1&limit=' + HISTORY_CAP);
  if (first.latest === true) return first.violations ?? [];
  // Older servers cap an unsupported limit at 200 and return oldest first.
  // Continue by id while retaining only the most recent window.
  let rows = first.violations ?? [];
  let page = rows,
    since = 0,
    limit = 200;
  while (page.length >= limit) {
    const next = Number(page.at(-1)?.id);
    if (!Number.isSafeInteger(next) || next <= since) break;
    since = next;
    limit = 1000;
    page = (await request(base + '&limit=' + limit + '&since=' + since)).violations ?? [];
    rows = rows.concat(page).slice(-HISTORY_CAP);
  }
  return rows;
}

// Match runtimepolicy.EventTime for Unix seconds and legacy timestamp fields.
function eventTime(value) {
  if (typeof value === 'number') return new Date(value < 1e12 ? value * 1000 : value).toJSON();
  return typeof value === 'string' && Number.isFinite(Date.parse(value)) ? value : null;
}

// History supplies the original detection time separately from the latest event.
// For a new SSE-only finding the event itself is the first observation.
export function normalizeRuntimeViolation(row) {
  const event = row.data ?? row.event;
  const raw = event && typeof event === 'object' ? event : {};
  const name = row.ruleName ?? row.rule;
  const ts = row.lastSeen || eventTime(raw.ts) || eventTime(raw.timestamp) || row.ts;
  const firstSeen = row.ts || ts;
  return {
    ...raw,
    ts,
    _firstSeenMs: firstSeen ? Date.parse(firstSeen) : null,
    sev: (row.sev || 'medium').toUpperCase(),
    _matchedRule: { id: row.ruleId, name, sev: row.sev },
    _ruleId: row.ruleId,
    _ruleName: name,
    _fp: row.fingerprint || '',
  };
}

export function normalizeAuditViolation(row) {
  const raw = row.data && typeof row.data === 'object' ? row.data : row;
  const policy = row.ruleName ?? row.policy;
  const timestamp = row.lastSeen || raw.timestamp || row.ts;
  return {
    _eventId: raw.eventId ?? raw.id,
    policy,
    ruleId: row.ruleId,
    sev: (row.sev || 'HIGH').toUpperCase(),
    kind: raw.kind,
    check: raw.check,
    resource: raw.resource,
    webhookType: raw.webhookType,
    ns: row.ns || raw.namespace,
    name: row.pod || raw.name,
    user: raw.user,
    serviceAccount: raw.serviceAccount,
    timestamp,
    _firstSeenMs: row.ts || timestamp ? Date.parse(row.ts || timestamp) : null,
    uid: raw.uid,
    resourceVersion: raw.resourceVersion,
    source: raw.source,
    groups: raw.groups,
    sourceIPs: raw.sourceIPs,
    userAgent: raw.userAgent,
    commands: raw.commands,
    container: raw.container,
    ports: raw.ports,
    ...(row.hits != null && { hits: row.hits }),
    _matchedRule: { id: row.ruleId, name: policy, sev: row.sev },
    _ruleId: row.ruleId,
    _ruleName: policy,
    _fp: row.fingerprint || '',
  };
}

export function violationKey(row) {
  // Deploy suppression can cover different kinds with the same workload name.
  if (row._policyId && row.kind) return JSON.stringify([row._fp, row.kind]);
  const event = row._eventId ?? row.id ?? row.timestamp ?? row.ts;
  return row._fp || (event == null ? row : String(event) + '/' + (row._ruleId || ''));
}

// A legacy evaluator timestamps every poll. Keep the first observation only
// while the finding remains present, and always take the new payload.
export function postureRows(findings, previous = new Map()) {
  const firstSeen = new Map();
  const rows = findings.map(row => {
    const key = violationKey(row);
    const time = previous.get(key) ?? row._detectedAt ?? 0;
    firstSeen.set(key, time);
    return { ...row, _firstSeenMs: time };
  });
  return { rows, firstSeen };
}

// The history window tracks recent activity. Its order can change on every hit,
// so the table also needs a stable tie-breaker for simultaneous detections.
export function compareViolations(a, b) {
  return a._firstSeenMs - b._firstSeenMs || String(violationKey(a)).localeCompare(String(violationKey(b)));
}

function mergeLive(existing, row) {
  const updated = { ...existing, ...row };
  if (existing._firstSeenMs != null) updated._firstSeenMs = existing._firstSeenMs;
  return updated;
}

export function appendViolation(previous, row) {
  const key = violationKey(row);
  const index = previous.findIndex(item => violationKey(item) === key);
  if (index < 0) return [...previous, row].slice(-HISTORY_CAP);
  if (!row._arrival) return previous;
  const result = previous.slice();
  const [existing] = result.splice(index, 1);
  result.push(mergeLive(existing, row));
  return result;
}

// History is authoritative up to the start of the request. Live notifications
// racing it must win even when the response fills the whole history window.
export function reconcileHistory(history, previous, since) {
  const merged = new Map(history.map(row => [violationKey(row), row]));
  for (const row of previous) {
    if (!(row._arrival > since)) continue;
    const key = violationKey(row);
    const existing = merged.get(key);
    merged.delete(key);
    merged.set(key, existing ? mergeLive(existing, row) : row);
  }
  return [...merged.values()].slice(-HISTORY_CAP);
}

export function honeypotIdentity(data) {
  return (
    data.id ||
    JSON.stringify([data.namespace, data.honeypotName, data.timestamp, data.src_ip, data.src_port, data.action])
  );
}
