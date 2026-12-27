export function watchNotice({ replaying, partial, missing = [], limited = [] }) {
  const hints = [];
  if (replaying) hints.push('Restoring watched events from Kafka…');
  if (missing.length) hints.push(`Some older events could not be restored for ${missing.join(', ')}.`);
  if (limited.length) hints.push(`The Watch buffer kept only recent events for ${limited.join(', ')}.`);
  if (!hints.length && partial) hints.push('Some older Watch events are unavailable.');
  return hints.join(' ');
}

// A PUT replaces all three families. Serialize writes so a slower request
// cannot overwrite newer clicks. Only confirmed settings drive history reads.
export function watchSelection(initial, save, report) {
  let confirmed = initial;
  let desired = initial;
  let saving = false;
  let closed = false;

  async function flush() {
    saving = true;
    while (!closed && desired !== confirmed) {
      const sent = desired;
      try {
        await save(sent);
        confirmed = sent;
      } catch {
        if (desired !== sent) continue;
        desired = confirmed;
        if (!closed) report(confirmed, confirmed, false, true);
        saving = false;
        return;
      }
    }
    saving = false;
    if (!closed) report(desired, confirmed, false, false);
  }

  return {
    toggle(name, family, limit) {
      if (closed || !family.has(name)) return;
      if (desired.includes(name)) desired = desired.filter(item => item !== name);
      else {
        if (desired.filter(item => family.has(item)).length >= limit) return;
        desired = [...desired, name];
      }
      report(desired, confirmed, true, false);
      if (!saving) void flush();
    },
    close() {
      closed = true;
    },
  };
}
