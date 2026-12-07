function mode(action) {
  switch (typeof action === 'string' && action.toLowerCase()) {
    case 'enforce':
      return 'Deny';
    case 'audit':
      return 'Audit';
    default:
      return 'Unknown';
  }
}

export function kyvernoMode(spec) {
  const modes = new Set();
  for (const rule of spec.rules) {
    const checks = rule.validate ? [rule.validate] : rule.verifyImages;
    if (!Array.isArray(checks) || !checks.length) {
      modes.add(checks ? 'Unknown' : 'Observe');
      continue;
    }
    for (const check of checks) {
      modes.add(mode(check?.failureAction || spec.validationFailureAction || 'Audit'));
      const overrides = check?.failureActionOverrides ?? spec.validationFailureActionOverrides;
      if (Array.isArray(overrides)) {
        for (const override of overrides) modes.add(mode(override?.action));
      }
    }
  }
  return { mode: modes.size > 1 ? 'Mixed' : [...modes][0] || 'Observe', blocking: modes.has('Deny') };
}
