import { useEffect, useLayoutEffect, useRef, useState } from 'react';
import { Icon } from '../../../components/Icon';

export function TerminalDialog({ session, visible, onChoose, onClose, onEnd }) {
  const { id, target } = session;
  const dialog = useRef(null);
  const screen = useRef(null);
  const connection = useRef(null);
  const [status, setStatus] = useState('Connecting…');

  useLayoutEffect(() => {
    const element = dialog.current;
    if (visible) {
      element.showModal();
      connection.current?.focus();
    } else {
      element.close();
    }
    return () => element.close();
  }, [visible]);

  useEffect(() => {
    let disposed = false;
    function dispose() {
      disposed = true;
      connection.current?.dispose();
      connection.current = null;
    }
    window.addEventListener('pagehide', dispose);
    import('./window')
      .then(({ attach }) => {
        if (disposed) return;
        connection.current = attach(screen.current, target, setStatus, () => onEnd(id));
      })
      .catch(() => {
        if (disposed) return;
        setStatus('Terminal could not start.');
        onEnd(id);
      });
    return () => {
      window.removeEventListener('pagehide', dispose);
      dispose();
    };
  }, [id, target, onEnd]);

  function close() {
    connection.current?.dispose();
    dialog.current.close();
    onClose(id);
  }

  return (
    <dialog
      ref={dialog}
      className="fns-term-session"
      aria-label={'Container terminal · ' + session.name}
      onCancel={e => {
        e.preventDefault();
        close();
      }}
    >
      <header>
        <h2>Container terminal</h2>
        <button className="fns-btn" aria-label="Close terminal" onClick={close}>
          <Icon name="x" />
        </button>
      </header>
      <div className="fns-term-context">
        {['cluster', 'ns', 'pod', 'container'].map(k => target.get(k)).join(' / ')}
      </div>
      <div ref={screen} className="fns-term-screen" />
      <footer>
        <span role="status">{status}</span>
        <button className="fns-btn" onClick={onChoose}>
          Containers
        </button>
        <button className="fns-btn" onClick={close}>
          {session.ended ? 'Close' : 'Disconnect'}
        </button>
      </footer>
    </dialog>
  );
}
