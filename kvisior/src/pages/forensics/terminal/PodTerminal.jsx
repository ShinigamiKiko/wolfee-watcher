import { useEffect, useRef, useState } from 'react';
import { useClusters } from '../../../context/ClusterContext';
import { Icon } from '../../../components/Icon';
import './terminal.scss';

const path = '/v1/forensics/terminal';

export function PodTerminal({ namespace, pod, uid, preferred }) {
  const { current } = useClusters();
  const scope = new URLSearchParams({ cluster: current, ns: namespace, pod, uid }).toString();
  return <Launcher key={scope} scope={scope} pod={pod} preferred={preferred} />;
}

function Launcher({ scope, pod, preferred }) {
  const dialog = useRef(null);
  const sessions = useRef(new Map());
  const request = useRef(null);
  const [access, setAccess] = useState(null);
  const [name, setName] = useState('');
  const [message, setMessage] = useState('');
  const [openNames, setOpenNames] = useState([]);
  useEffect(() => {
    const active = sessions.current;
    function cleanup() {
      for (const session of [...active.values()]) {
        session.stop();
        session.win.close();
      }
      active.clear();
    }
    window.addEventListener('pagehide', cleanup);
    return () => {
      request.current?.abort();
      window.removeEventListener('pagehide', cleanup);
      cleanup();
    };
  }, [scope]);
  const choices = access?.containers || [];
  async function choose() {
    request.current?.abort();
    const abort = new AbortController();
    request.current = abort;
    setMessage('');
    setName('');
    setAccess(null);
    dialog.current.showModal();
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
  async function start() {
    const c = choices.find(item => item.name === name);
    if (!c) return;
    const active = sessions.current,
      old = active.get(name);
    if (old && !old.win.closed) {
      old.win.focus();
      dialog.current.close();
      return;
    }
    const win = window.open('about:blank', '_blank', 'popup=yes,width=880,height=550,resizable=yes');
    if (!win) {
      setMessage('Allow pop-ups for this site and try again.');
      return;
    }
    win.opener = null;
    win.document.title = 'Connecting · ' + c.name;
    win.document.body.textContent = 'Connecting to ' + c.name + '…';
    const session = {
      win,
      stop: () => {
        if (!win.closed) win.close();
        finish();
      },
    };
    function finish() {
      if (active.get(c.name) === session) {
        active.delete(c.name);
        setOpenNames([...active.keys()]);
      }
    }
    active.set(c.name, session);
    setOpenNames([...active.keys()]);
    dialog.current.close();
    try {
      const { attach } = await import('./window');
      if (win.closed || active.get(c.name) !== session) {
        finish();
        return;
      }
      const q = new URLSearchParams(scope);
      q.set('container', c.name);
      q.set('containerId', c.id);
      session.stop = attach(win, q, finish);
    } catch {
      if (!win.closed) win.document.body.textContent = 'Terminal could not start. Close this window and try again.';
      finish();
    }
  }
  return (
    <>
      <button className="fns-btn fns-term-launch" onClick={choose}>
        <span aria-hidden="true">›_</span> Terminal
      </button>
      {openNames.map(n => (
        <button key={n} className="fns-btn" onClick={() => sessions.current.get(n)?.stop()}>
          Disconnect {n}
        </button>
      ))}
      <dialog
        onClose={() => request.current?.abort()}
        ref={dialog}
        className="fns-term-picker"
        aria-label="Open terminal"
      >
        <header>
          <div>
            <h2>Open terminal</h2>
            <code>{pod}</code>
          </div>
          <button className="fns-btn" aria-label="Close setup" onClick={() => dialog.current.close()}>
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
        <p>
          {choices.length
            ? 'Start opens a separate window. Kubernetes checks Bash and sh for the selected container.'
            : !access
              ? 'Loading running containers…'
              : access.allowed
                ? 'This pod has no running containers.'
                : ''}
        </p>
        {message && <p role="alert">{message}</p>}
        <footer>
          <button className="fns-btn" onClick={() => dialog.current.close()}>
            Cancel
          </button>
          <button className="fns-btn fns-term-launch" disabled={!name} onClick={start}>
            {openNames.includes(name) ? 'Focus terminal' : 'Start terminal'}
          </button>
        </footer>
      </dialog>
    </>
  );
}
