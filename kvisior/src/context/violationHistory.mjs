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

function identity(row) {
  const event = row._eventId ?? row.id ?? row.timestamp ?? row.ts;
  return row._fp || (event == null ? row : String(event) + '/' + (row._ruleId || ''));
}

export function appendViolation(previous, row) {
  const key = identity(row);
  const index = previous.findIndex(item => identity(item) === key);
  if (index < 0) return [...previous, row].slice(-HISTORY_CAP);
  if (!row._arrival) return previous;
  const result = previous.slice();
  const [existing] = result.splice(index, 1);
  result.push({ ...existing, ...row });
  return result;
}

// History is authoritative up to the start of the request. Live notifications
// racing it must win even when the response fills the whole history window.
export function reconcileHistory(history, previous, since) {
  const merged = new Map(history.map(row => [identity(row), row]));
  for (const row of previous) {
    if (!(row._arrival > since)) continue;
    const key = identity(row);
    const existing = merged.get(key);
    merged.delete(key);
    merged.set(key, existing ? { ...existing, ...row } : row);
  }
  return [...merged.values()].slice(-HISTORY_CAP);
}

export function honeypotIdentity(data) {
  return (
    data.id ||
    JSON.stringify([data.namespace, data.honeypotName, data.timestamp, data.src_ip, data.src_port, data.action])
  );
}
