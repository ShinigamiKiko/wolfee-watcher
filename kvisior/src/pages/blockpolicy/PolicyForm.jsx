import { useEffect, useRef, useState } from 'react';
import { CisPackage } from './CisPackage';
import { compileImages } from './imagePatterns';
import { groups, rules, readImports, root, send } from './model';
export function PolicyForm({ kind, onClose, onCreated, onImport }) {
  const dialog = useRef(null);
  const [name, setName] = useState(''),
    [scope, setScope] = useState('All'),
    [ns, setNs] = useState(''),
    [mode, setMode] = useState('Deny'),
    [selected, setSelected] = useState([]),
    [cis, setCis] = useState(false),
    [alerts, setAlerts] = useState(true);
  const [format, setFormat] = useState('mask'),
    [masks, setMasks] = useState(''),
    [regex, setRegex] = useState(''),
    [probe, setProbe] = useState(''),
    [text, setText] = useState(''),
    [err, setErr] = useState(''),
    [busy, setBusy] = useState(false);
  useEffect(() => {
    const d = dialog.current;
    d.showModal();
    return () => d.close();
  }, []);
  const only = selected.includes('onlyimage'),
    raw = format === 'mask' ? masks : regex;
  let compiled = null,
    imageError = '';
  if (only) {
    try {
      compiled = compileImages(format, raw);
    } catch (e) {
      imageError = e.message;
    }
  }
  const toggle = k => setSelected(prev => (prev.includes(k) ? prev.filter(v => v !== k) : [...prev, k]));
  async function submit(e) {
    e.preventDefault();
    setErr('');
    setBusy(true);
    try {
      if (kind === 'import') {
        onImport(readImports(text));
        return;
      }
      if (!selected.length && !cis) throw Error('Выберите хотя бы один запрет или включите пакет CIS Rules.');
      if (only && !compiled) throw Error(imageError);
      const result = await send(root, 'POST', {
        name: name.trim(),
        namespace: scope === 'All' ? '*' : ns.trim(),
        mode,
        rules: selected,
        cis,
        alerts,
        ...(only ? { images: compiled.images } : {}),
      });
      onCreated(result.policy.metadata.name);
    } catch (e) {
      setErr(e.message);
    } finally {
      setBusy(false);
    }
  }
  const title = kind === 'import' ? 'Импорт Kyverno' : 'Создать политику';
  return (
    <dialog
      ref={dialog}
      onCancel={e => {
        e.preventDefault();
        if (!busy) onClose();
      }}
      aria-label={title}
    >
      <form onSubmit={submit}>
        <header>
          <h2>{title}</h2>
          <button type="button" disabled={busy} onClick={onClose} aria-label="Закрыть">
            ×
          </button>
        </header>
        <div className="bp-fields">
          {kind === 'import' ? (
            <>
              <p>Загрузите YAML или вставьте Policy / ClusterPolicy для чтения в этой вкладке.</p>
              <input
                type="file"
                aria-label="Загрузить YAML"
                accept=".yaml,.yml,.json"
                onChange={async e => {
                  const f = e.target.files[0];
                  if (!f) return;
                  try {
                    if (f.size > 262144) throw Error('Максимальный размер файла — 256 КиБ.');
                    setText(await f.text());
                    setErr('');
                  } catch (e) {
                    setErr(e.message);
                  }
                }}
              />
              <label>
                Манифест
                <textarea required value={text} onChange={e => setText(e.target.value)} />
              </label>
            </>
          ) : (
            <>
              <small>ValidatingAdmissionPolicy</small>
              <label>
                Имя политики
                <input
                  required
                  maxLength={63}
                  pattern="[a-z0-9]([a-z0-9\-]*[a-z0-9])?"
                  placeholder="restrict-pod-access"
                  value={name}
                  onChange={e => setName(e.target.value)}
                />
              </label>
              <div className="bp-pair">
                <fieldset>
                  <legend>Область</legend>
                  <div className="bp-segment">
                    {['All', 'NS'].map(v => (
                      <label key={v}>
                        <input type="radio" name="scope" checked={scope === v} onChange={() => setScope(v)} />
                        {v}
                      </label>
                    ))}
                  </div>
                </fieldset>
                <label>
                  Режим
                  <select value={mode} onChange={e => setMode(e.target.value)}>
                    <option value="Deny">Deny · блокировать</option>
                    <option value="Warn">Warn · предупреждать</option>
                  </select>
                </label>
              </div>
              {scope === 'NS' && (
                <label>
                  Имя namespace
                  <input
                    required
                    maxLength={63}
                    value={ns}
                    onChange={e => setNs(e.target.value)}
                    placeholder="payments"
                  />
                  <small>Можно указать namespace до его создания.</small>
                </label>
              )}
              <fieldset>
                <legend>Что запретить</legend>
                <small>
                  Пропущенные поля разрешены. Правила проверяют значения в Pod после подстановок Kubernetes.
                </small>
                {groups.map(g => (
                  <section key={g.title}>
                    <h4>{g.title}</h4>
                    <div className="bp-choices">
                      {g.keys.map(k => (
                        <div key={k}>
                          <label className="bp-choice">
                            <input
                              type="checkbox"
                              value={k}
                              checked={selected.includes(k)}
                              onChange={() => toggle(k)}
                            />
                            <span>
                              {rules[k].name}
                              <small>
                                <code>{rules[k].field}</code> → <b>{rules[k].blocked}</b>
                              </small>
                            </span>
                          </label>
                          {k === 'onlyimage' && only && (
                            <div className="bp-images">
                              <label>
                                Формат шаблона
                                <select value={format} onChange={e => setFormat(e.target.value)}>
                                  <option value="mask">Маска (*)</option>
                                  <option value="regex">Regex (RE2)</option>
                                </select>
                              </label>
                              <label>
                                {format === 'mask' ? 'Разрешённые маски' : 'Разрешённые Regex'}
                                <textarea
                                  value={raw}
                                  onChange={e => (format === 'mask' ? setMasks : setRegex)(e.target.value)}
                                  maxLength={4096}
                                  placeholder={format === 'mask' ? 'harbor.rabota.ru/*' : 'harbor\\.rabota\\.ru/.+'}
                                />
                                <small>По одному шаблону на строку. Проверяется полное имя образа.</small>
                              </label>
                              <label>
                                Проверить имя образа
                                <input
                                  value={probe}
                                  onChange={e => setProbe(e.target.value)}
                                  placeholder="harbor.rabota.ru/proxy/nginx:1.27"
                                />
                              </label>
                              <small aria-live="polite">
                                {(raw && imageError) ||
                                  (probe &&
                                    compiled &&
                                    (compiled.regex.testExact(probe.trim())
                                      ? 'Совпадает с разрешённым списком'
                                      : 'Вне разрешённого списка'))}
                              </small>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  </section>
                ))}
              </fieldset>
              <CisPackage checked={cis} onChange={setCis} />
              <label className="bp-choice">
                <input type="checkbox" checked={alerts} onChange={e => setAlerts(e.target.checked)} />
                Создавать алерт при срабатывании
              </label>
            </>
          )}
        </div>
        {err && (
          <p className="bp-error" role="alert">
            {err}
          </p>
        )}
        <footer>
          <button type="button" disabled={busy} onClick={onClose}>
            Отмена
          </button>
          <button className="bp-primary" disabled={busy}>
            {busy ? 'Сохранение…' : kind === 'import' ? 'Импортировать' : 'Создать политику'}
          </button>
        </footer>
      </form>
    </dialog>
  );
}
