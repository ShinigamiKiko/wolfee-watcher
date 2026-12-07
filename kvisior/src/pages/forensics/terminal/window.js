import { Terminal } from '@xterm/xterm';
import { FitAddon } from '@xterm/addon-fit';
import terminalCSS from '@xterm/xterm/css/xterm.css?inline';
import windowCSS from './window.css?inline';

export function attach(win, target, onEnd) {
  const doc = win.document;
  const node = (tag, text) => {
    const e = doc.createElement(tag);
    if (text) e.textContent = text;
    return e;
  };
  const style = node('style', terminalCSS + '\n' + windowCSS);
  doc.head.append(style);
  doc.documentElement.lang = 'en';
  doc.title = target.get('container') + ' · Container terminal';
  const header = node('header'),
    title = node('h1', 'Container terminal'),
    state = node('span', 'Connecting…');
  state.setAttribute('role', 'status');
  header.append(title, state);
  const context = node('p', ['cluster', 'ns', 'pod', 'container'].map(k => target.get(k)).join(' / '));
  const screen = node('main'),
    footer = node('footer'),
    disconnect = node('button', 'Disconnect'),
    close = node('button', 'Close window');
  footer.append(disconnect, close);
  doc.body.replaceChildren(header, context, screen, footer);
  const term = new Terminal({
    cursorBlink: true,
    scrollback: 1000,
    allowProposedApi: false,
    fontSize: 14,
    fontFamily: 'Consolas, monospace',
    theme: { background: '#0f131a', foreground: '#e6e9ef', cursor: '#8bbaff' },
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  term.open(screen);
  // Container output is untrusted. Do not process clipboard or hyperlink escapes.
  term.parser.registerOscHandler(52, () => true);
  term.parser.registerOscHandler(8, () => true);
  const socket = new WebSocket(
    'wss://' + location.host + '/v1/forensics/terminal/stream?' + target.toString(),
    'wolfee.terminal.v1',
  );
  socket.binaryType = 'arraybuffer';
  const encoder = new TextEncoder();
  let pendingOutput = 0;
  let ended = false,
    ready = false;
  function end(reason = 'Disconnected') {
    if (ended) return;
    ended = true;
    ready = false;
    socket.close();
    observer.disconnect();
    term.options.disableStdin = true;
    state.textContent = reason;
    disconnect.disabled = true;
    onEnd();
  }
  function size() {
    if (ended || !screen.clientWidth || !screen.clientHeight) return;
    fit.fit();
    if (socket.readyState === WebSocket.OPEN)
      socket.send(JSON.stringify({ Width: Math.min(500, term.cols), Height: Math.min(200, term.rows) }));
  }
  const observer = new win.ResizeObserver(size);
  observer.observe(screen);
  const send = bytes => {
    if (!ready || socket.readyState !== WebSocket.OPEN) return;
    if (bytes.length > 64 * 1024 || socket.bufferedAmount > 128 * 1024) {
      end('Input buffer limit reached');
      return;
    }
    for (let i = 0; i < bytes.length; i += 8192) socket.send(bytes.subarray(i, i + 8192));
  };
  term.onData(data => send(encoder.encode(data)));
  term.onBinary(data => send(Uint8Array.from(data, c => c.charCodeAt(0))));
  socket.onopen = () => {
    state.textContent = 'Checking shells…';
    size();
  };
  socket.onmessage = event => {
    if (ended) return;
    if (event.data instanceof ArrayBuffer) {
      const bytes = new Uint8Array(event.data);
      if (pendingOutput + bytes.length > 256 * 1024) {
        end('Display buffer full. Session disconnected.');
        return;
      }
      pendingOutput += bytes.length;
      term.write(bytes, () => {
        pendingOutput -= bytes.length;
      });
      return;
    }
    try {
      const msg = JSON.parse(event.data);
      if (msg.type === 'shell') {
        state.textContent = 'Connected · ' + msg.message;
        ready = true;
        term.focus();
      } else if (msg.type === 'error' || msg.type === 'closed') {
        end(msg.message);
      } else end('Unexpected terminal response');
    } catch {
      end('Invalid terminal response');
    }
  };
  socket.onerror = () => end('Connection failed. Check access and cluster availability.');
  socket.onclose = () => end('Disconnected');
  disconnect.onclick = () => end();
  close.onclick = () => {
    end();
    win.close();
  };
  win.addEventListener(
    'pagehide',
    () => {
      end();
      term.dispose();
    },
    { once: true },
  );
  size();
  return () => end();
}
