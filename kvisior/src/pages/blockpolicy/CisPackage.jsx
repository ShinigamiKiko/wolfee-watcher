import { useState } from 'react';
import { rules, cisKeys } from './model';
export function CisPackage({ checked, onChange }) {
  const [open, setOpen] = useState(false);
  return (
    <section className="bp-pack">
      <div className="bp-pack-head">
        <div>
          <strong>CIS Rules</strong>
          <small>CIS Kubernetes 1.10 · 12 Pod checks on configured values</small>
        </div>
        {onChange && (
          <input
            type="checkbox"
            className="bp-switch"
            role="switch"
            aria-label="Enable CIS Rules"
            checked={checked}
            onChange={e => onChange(e.target.checked)}
          />
        )}
        <button
          type="button"
          aria-expanded={open}
          aria-label="Show rules in the CIS package"
          onClick={() => setOpen(!open)}
        >
          …
        </button>
      </div>
      {open && (
        <ul>
          {cisKeys.map(k => (
            <li key={k}>
              <code>{rules[k].cis}</code> {rules[k].name}
              <small>
                {rules[k].field} → {rules[k].blocked}
              </small>
              {rules[k].meaning}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
