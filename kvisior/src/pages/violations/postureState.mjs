export function postureState(response) {
  if (response?.disabled) return { disabled: true, findings: [] };
  if (response?.unavailable && !response.stale) return { legacy: true, findings: [] };
  if (!response || !Array.isArray(response.findings)) {
    return { message: 'Could not refresh the assessment. Retrying shortly.', findings: [] };
  }
  const time = Date.parse(response.evaluatedAt);
  if (!Number.isFinite(time)) return { message: 'Not evaluated yet. Waiting for the first assessment.', findings: [] };
  if (response.stale) {
    return { message: 'Assessment is stale. Last evaluated ' + new Date(time).toLocaleString() + '.', findings: [] };
  }
  return { findings: response.findings };
}
