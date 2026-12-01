import { STATUS_COLOR } from './constants';
import { Icon } from '../../components/Icon';

function DetailModal({ item, type, onClose }) {
  if (!item) return null;
  return (
    <div className="au-overlay" onClick={onClose}>
      <div className="au-modal" onClick={e => e.stopPropagation()}>
        <div className="au-modal__hdr">
          <div className="au-modal__hdr-left">
            {type === 'bench' && (
              <>
                <code className="au-modal__id">{item.number}</code>
                <span className="t-xs t-strong" style={{ color: STATUS_COLOR[item.status] }}>
                  {item.status}
                </span>
              </>
            )}
            {type === 'hunter' && item.id && (
              <>
                <code className="au-modal__id">{item.id}</code>
                {item.severity && <span className={`sev sev-${item.severity}`}>{item.severity}</span>}
              </>
            )}
          </div>
          <button className="au-modal__x" onClick={onClose}>
            <Icon name="x" />
          </button>
        </div>

        <div className="au-modal__title">{type === 'bench' ? item.desc : item.vulnerability}</div>

        <div className="au-modal__body">
          {type === 'bench' && (
            <>
              {item.actual && (
                <F label="Actual value">
                  <pre>{item.actual}</pre>
                </F>
              )}
              {item.expected && (
                <F label="Expected">
                  <pre>{item.expected}</pre>
                </F>
              )}
              {item.reason && (
                <F label="Reason">
                  <p>{item.reason}</p>
                </F>
              )}
              {item.remediation && (
                <F
                  label={
                    <>
                      <Icon name="wrench" /> Remediation
                    </>
                  }
                  hl
                >
                  <p>{item.remediation}</p>
                </F>
              )}
            </>
          )}
          {type === 'hunter' && (
            <>
              {item.category && (
                <F label="Category">
                  <code>{item.category}</code>
                </F>
              )}
              {item.hunter && (
                <F label="Hunter module">
                  <code>{item.hunter}</code>
                </F>
              )}
              {item.location && (
                <F label="Location">
                  <code>{item.location}</code>
                </F>
              )}
              {item.mitre && (
                <F label="MITRE ATT&CK">
                  <code>{item.mitre}</code>
                </F>
              )}
              {(item.avd_description || item.description) && (
                <F
                  label={
                    <>
                      <Icon name="book" /> {item.avd_description ? 'Description (AVD)' : 'Description'}
                    </>
                  }
                >
                  <p>{item.avd_description || item.description}</p>
                </F>
              )}
              {item.avd_impact && (
                <F
                  label={
                    <>
                      <Icon name="zap" /> Impact
                    </>
                  }
                >
                  <p>{item.avd_impact}</p>
                </F>
              )}
              {item.evidence && (
                <F label="Evidence">
                  <pre>{item.evidence}</pre>
                </F>
              )}
              {item.avd_remediation && (
                <F
                  label={
                    <>
                      <Icon name="wrench" /> Remediation (AVD)
                    </>
                  }
                  hl
                >
                  <p>{item.avd_remediation}</p>
                </F>
              )}
              {item.avd_link && (
                <F label="AVD Reference">
                  <a href={item.avd_link} target="_blank" rel="noreferrer">
                    {item.avd_link}
                  </a>
                </F>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function F({ label, hl, children }) {
  return (
    <div className={`au-field${hl ? ' au-field--hl' : ''}`}>
      <div className="au-field__label">{label}</div>
      {children}
    </div>
  );
}

export { DetailModal, F };
