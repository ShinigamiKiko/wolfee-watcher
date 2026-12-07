import { useCallback, useEffect, useRef, useState } from 'react';
import { useClusters } from '../../../context/ClusterContext';
import { Icon } from '../../../components/Icon';
import { TerminalDialog } from './TerminalDialog';
import './terminal.scss';

const path = '/v1/forensics/terminal';

export function PodTerminal({ namespace, pod, uid, preferred }) {
  const { current } = useClusters();
  const scope = new URLSearchParams({ cluster: current, ns: namespace, pod, uid }).toString();
  return <Launcher key={scope} scope={scope} pod={pod} preferred={preferred} />;
}

function Launcher({ scope, pod, preferred }) {
  const launcher = useRef(null);
  const picker = useRef(null);
  const request = useRef(null);
  const serial = useRef(0);
  const [sessions, setSessions] = useState([]);
  const [focused, setFocused] = useState(null);
  const [access, setAccess] = useState(null);
  const [name, setName] = useState('');
  const [message, setMessage] = useState('');

  useEffect(() => {
    function leavePage() {
      request.current?.abort();
      picker.current?.close();
      setSessions([]);
      setFocused(null);
    }
    window.addEventListener('pagehide', leavePage);
    return () => {
      request.current?.abort();
      window.removeEventListener('pagehide', leavePage);
    };
  }, []);

  const choices = access?.containers || [];
  const selected = choices.find(c => c.name === name);
  const existing = selected && sessions.find(s => !s.ended && s.containerId === selected.id && s.name === name);
  const markEnded = useCallback(id => {
    setSessions(items => items.map(s => (s.id === id ? { ...s, ended: true } : s)));
  }, []);

  async function choose() {
    request.current?.abort();
    const abort = new AbortController();
    request.current = abort;
    setMessage('');
    setName('');
    setAccess(null);
    picker.current.showModal();
    try {
      const response = await fetch(path + '/access?' + scope, {
        credentials: 'same-origin',
        cache: 'no-store',
        signal: abort.signal,
      });
      if (!response.ok) throw Error();
      const data = await response.json();
      if (abort.signal.aborted) return;
      setAccess(data);
      const live = data.containers || [];
      setName(data.allowed ? (live.find(c => c.name === preferred) || live[0])?.name || '' : '');
      if (!data.allowed) setMessage('Terminal access has not been granted for this user and namespace.');
    } catch {
      if (!abort.signal.aborted) {
        setAccess({ allowed: false });
        setMessage('Could not read the running containers. Close and reopen to retry.');
      }
    }
  }

  function start() {
    if (!selected || !access?.allowed) return;
    picker.current.close();
    if (existing) {
      setFocused(existing.id);
      return;
    }
    const target = new URLSearchParams(scope);
    target.set('container', name);
    target.set('containerId', selected.id);
    const session = { id: ++serial.current, name, containerId: selected.id, target };
    setSessions(items => [...items.filter(s => !s.ended || s.name !== name), session]);
    setFocused(session.id);
  }

  function close(id) {
    setSessions(items => items.filter(s => s.id !== id));
    setFocused(null);
    launcher.current?.focus();
  }

  return (
    <>
      <button ref={launcher} className="fns-btn fns-term-launch" onClick={choose}>
        <span aria-hidden="true">›_</span> Terminal
      </button>
      {sessions.map(s => (
        <TerminalDialog
          key={s.id}
          session={s}
          visible={focused === s.id}
          onChoose={choose}
          onClose={close}
          onEnd={markEnded}
        />
      ))}
      {sessions
        .filter(s => s.id !== focused)
        .map(s => (
          <button key={s.id} className="fns-btn" onClick={() => setFocused(s.id)}>
            {s.ended ? 'View output for' : 'Resume'} {s.name}
          </button>
        ))}
      <dialog
        onClose={() => {
          if (!picker.current?.open) request.current?.abort();
        }}
        ref={picker}
        className="fns-term-picker"
        aria-label="Open terminal"
      >
        <header>
          <div>
            <h2>Open terminal</h2>
            <code>{pod}</code>
          </div>
          <button className="fns-btn" aria-label="Close setup" onClick={() => picker.current.close()}>
            <Icon name="x" />
          </button>
        </header>
        <fieldset>
          <legend>Container</legend>
          {choices.map(c => (
            <label key={c.id}>
              <input
                type="radio"
                name="terminal-container"
                checked={name === c.name}
                onChange={() => setName(c.name)}
              />
              <span>
                <strong>{c.name}</strong>
                <small>{c.image}</small>
              </span>
            </label>
          ))}
        </fieldset>
        {(!access || (!choices.length && access.allowed)) && (
          <p role="status">{access ? 'This pod has no running containers.' : 'Loading running containers…'}</p>
        )}
        {message && <p role="alert">{message}</p>}
        <footer>
          <button className="fns-btn" onClick={() => picker.current.close()}>
            Cancel
          </button>
          <button className="fns-btn fns-term-launch" disabled={!selected || !access?.allowed} onClick={start}>
            {existing ? 'Resume terminal' : 'Start terminal'}
          </button>
        </footer>
      </dialog>
    </>
  );
}
