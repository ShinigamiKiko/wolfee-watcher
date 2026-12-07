import assert from 'node:assert/strict';
import test from 'node:test';
import { kyvernoMode } from './kyvernoMode.js';

test('reports enforcement in defaults, rules and scoped overrides', () => {
  const validate = (action, override) => ({
    validate: { failureAction: action, failureActionOverrides: [{ action: override }] },
  });
  for (const [action, override] of [
    ['Audit', 'enforce'],
    ['ENFORCE', 'audit'],
  ]) {
    assert.deepEqual(kyvernoMode({ rules: [validate(action, override)] }), { mode: 'Mixed', blocking: true });
  }
  assert.deepEqual(kyvernoMode({ rules: [validate('Audit', 'Audit')] }), { mode: 'Audit', blocking: false });
  assert.deepEqual(
    kyvernoMode({
      rules: [{ verifyImages: [{}] }, { generate: {} }],
      validationFailureActionOverrides: [{ action: 'Enforce' }],
    }),
    { mode: 'Mixed', blocking: true },
  );
  assert.deepEqual(kyvernoMode({ rules: [validate('Audit', undefined)] }), { mode: 'Mixed', blocking: false });
});
