export function mergeAuditWindow(incoming, previous, size) {
  const events = new Map();
  for (const row of previous) events.set(row.uid || row.key, row);
  for (const row of incoming) events.set(row.uid || row.key, row);
  return [...events.values()].sort((a, b) => b.ts - a.ts).slice(0, size);
}
