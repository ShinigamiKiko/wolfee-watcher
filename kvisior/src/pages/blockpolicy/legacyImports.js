export function clearLegacyImports() {
  try {
    for (const key of Object.keys(localStorage)) {
      if (key.startsWith('wolfee.blockpolicy.imports.')) localStorage.removeItem(key);
    }
  } catch {
    /* Browser storage can be disabled. */
  }
}
