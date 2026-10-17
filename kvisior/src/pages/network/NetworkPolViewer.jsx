import { useState } from 'react';
import { toYaml, cleanObj } from './policyModel';
import { Icon } from '../../components/Icon';

export function PolViewer({ pol }) {
  const [yamlOpen, setYamlOpen] = useState(false);

  if (!pol)
    return (
      <div className="rn-netpol-empty">
        <Icon name="hexagon" size={28} className="t-muted" />
        <span>Select a policy to inspect</span>
      </div>
    );

  const meta = pol.metadata || {};
  const spec = pol.spec || {};
  const sel = spec.podSelector?.matchLabels || {};
  const types = spec.policyTypes || [];
  const egress = spec.egress || [];
  const ingress = spec.ingress || [];
  const cleaned = cleanObj(pol);
  const normalized = {
    apiVersion: 'networking.k8s.io/v1',
    kind: 'NetworkPolicy',
    ...cleaned,
  };
  const yaml = toYaml(normalized).trimStart();

  return (
    <div className="rn-policy-view">
      <div className="rn-policy-view-hdr">
        <span className="rn-policy-name">{meta.name}</span>
        {types.map(t => (
          <span key={t} className={`rn-pol-tag rn-pol-tag--${t.toLowerCase()}`}>
            {t}
          </span>
        ))}
        <span className="grow" />
        <span className="t-xs t-muted">{meta.namespace}</span>
      </div>

      <div className="rn-policy-body">
        <div className="rn-pol-section">
          <div className="rn-pol-section-title">Metadata</div>
          <div className="rn-kv">
            <span>Name</span>
            <span>{meta.name}</span>
          </div>
          <div className="rn-kv">
            <span>Namespace</span>
            <span>{meta.namespace}</span>
          </div>
          <div className="rn-kv">
            <span>Policy types</span>
            <span className="row row--tight">
              {types.map(t => (
                <span key={t} className={`rn-pol-tag rn-pol-tag--${t.toLowerCase()}`}>
                  {t}
                </span>
              ))}
            </span>
          </div>
        </div>

        <div className="rn-pol-section">
          <div className="rn-pol-section-title">Pod Selector</div>
          <div className="rn-ep-card">
            <div className="rn-ep-icon rn-ep-icon--src">
              <Icon name="hexagon" />
            </div>
            <div className="grow">
              <div className="rn-kv">
                <span>Namespace</span>
                <span>{meta.namespace}</span>
              </div>
              {Object.entries(sel).length > 0 ? (
                Object.entries(sel).map(([k, v]) => (
                  <div key={k} className="rn-kv">
                    <span>Label</span>
                    <span className="t-accent">
                      {k}={v}
                    </span>
                  </div>
                ))
              ) : (
                <div className="rn-kv">
                  <span>Selector</span>
                  <span className="t-muted">{'{}'} (all pods)</span>
                </div>
              )}
            </div>
          </div>
        </div>

        {(egress.length > 0 || ingress.length > 0) && (
          <div className="rn-pol-section">
            <div className="rn-pol-section-title">Rules</div>
            {egress.map((r, i) => (
              <div key={`e${i}`} className="rn-rule-block rn-rule-block--egress">
                <span className="rn-dir-badge rn-dir-badge--e">Egress</span>
                {r.to?.map((to, j) => (
                  <span key={j} className="rn-rb rn-rb--ip">
                    {to.ipBlock?.cidr || (to.podSelector ? JSON.stringify(to.podSelector?.matchLabels || {}) : '—')}
                  </span>
                ))}
                {r.ports?.map((p, j) => (
                  <span key={j} className="rn-rb rn-rb--port">
                    {p.port}/{p.protocol || 'TCP'}
                  </span>
                ))}
              </div>
            ))}
            {ingress.map((r, i) => (
              <div key={`i${i}`} className="rn-rule-block rn-rule-block--ingress">
                <span className="rn-dir-badge rn-dir-badge--i">Ingress</span>
                {r.from?.map((fr, j) => (
                  <span key={j} className="rn-rb rn-rb--ip">
                    {fr.ipBlock?.cidr || (fr.podSelector ? JSON.stringify(fr.podSelector?.matchLabels || {}) : '—')}
                  </span>
                ))}
                {r.ports?.map((p, j) => (
                  <span key={j} className="rn-rb rn-rb--port">
                    {p.port}/{p.protocol || 'TCP'}
                  </span>
                ))}
              </div>
            ))}
          </div>
        )}

        <div className="rn-pol-section">
          <button className={`rn-yaml-toggle${yamlOpen ? ' open' : ''}`} onClick={() => setYamlOpen(o => !o)}>
            <Icon name="code" />
            {yamlOpen ? 'Hide YAML' : 'Show YAML'}
            <span className="grow" />
            <span className="t-2xs t-muted">networking.k8s.io/v1</span>
          </button>
          {yamlOpen && <pre className="rn-yaml-box">{yaml}</pre>}
        </div>
      </div>

      <div className="rn-policy-actions">
        <button type="button" className="btn btn-outline btn-sm" onClick={() => navigator.clipboard?.writeText(yaml)}>
          <Icon name="copy" /> Copy YAML
        </button>
      </div>
    </div>
  );
}
