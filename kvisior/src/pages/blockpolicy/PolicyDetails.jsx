import { useState } from 'react';
import { Icon } from '../../components/Icon';
import { CisPackage } from './CisPackage';
import { rules, download, yaml } from './model';
export function Badge({ mode }) {
  return (
    <span className={'bp-badge ' + (mode === 'Deny' ? 'bp-deny' : ['Warn', 'Audit'].includes(mode) ? 'bp-warn' : '')}>
      {mode}
    </span>
  );
}
function Pairs({ rows, title = 'Значение' }) {
  return (
    <table className="bp-pairs">
      <thead>
        <tr>
          <th>Параметр</th>
          <th>{title}</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(([key, value, note], i) => (
          <tr key={i}>
            <th>
              <code>{key}</code>
              {note && <small>{note}</small>}
            </th>
            <td>
              <code>{value}</code>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}
function patternPairs(v, path = '') {
  if (Array.isArray(v) && v.length === 1 && typeof v[0] === 'object') return patternPairs(v[0], path + '[]');
  if (v && typeof v === 'object' && !Array.isArray(v) && Object.keys(v).length)
    return Object.entries(v).flatMap(([k, val]) =>
      patternPairs(
        val,
        /^[\w-]+$/.test(k) ? [path, k].filter(Boolean).join('.') : path + '[' + JSON.stringify(k) + ']',
      ),
    );
  return [[path || 'pattern', typeof v === 'string' ? v : JSON.stringify(v)]];
}
function KyRules({ doc }) {
  return doc.spec.rules.map(r => {
    const v = r.validate;
    const conditions = v?.deny?.conditions;
    return (
      <section key={r.name}>
        <h4>{v?.message || r.name}</h4>
        {v?.pattern ? (
          <Pairs rows={patternPairs(v.pattern)} title="Требуемый шаблон" />
        ) : v?.anyPattern ? (
          <>
            <small>Должен совпасть хотя бы один шаблон.</small>
            {v.anyPattern.map((p, i) => (
              <Pairs key={i} rows={patternPairs(p)} title={'Шаблон ' + (i + 1)} />
            ))}
          </>
        ) : conditions ? (
          <>
            {(Array.isArray(conditions) ? [['all', conditions]] : Object.entries(conditions))
              .filter(([, xs]) => Array.isArray(xs))
              .map(([g, xs]) => (
                <Pairs
                  key={g}
                  title={g === 'any' ? 'Любое условие' : 'Все условия'}
                  rows={xs.map(c => [
                    typeof c.key === 'string' ? c.key : JSON.stringify(c.key),
                    typeof c.value === 'string' ? c.value : JSON.stringify(c.value),
                    c.operator,
                  ])}
                />
              ))}
          </>
        ) : (
          <p>
            {v
              ? 'Проверка условия'
              : r.mutate
                ? 'Изменение ресурса'
                : r.generate
                  ? 'Создание ресурса'
                  : 'Правило Kyverno'}
          </p>
        )}
        <details>
          <summary>Исходное правило с областью применения</summary>
          <pre>{yaml([r])}</pre>
        </details>
      </section>
    );
  });
}
export function PolicyDetails({ row, isAdmin, onToggle, onActivity, busy }) {
  const [tab, setTab] = useState('overview');
  if (!row) return <aside className="bp-panel bp-empty">Для просмотра выберите политику в реестре.</aside>;
  const { selection: s, docs, source, mode } = row;
  const chosen = (s?.rules || []).filter(k => rules[k] && k !== 'onlyimage' && !(s.cis && rules[k].cis));
  const warnings = docs[0].status?.typeChecking?.expressionWarnings || [];
  return (
    <aside className="bp-panel">
      <div className="bp-detail-head">
        <small>{source === 'ky' ? `Kyverno · ${docs[0].kind}` : 'ValidatingAdmissionPolicy'}</small>
        <h2>{row.name}</h2>
        <p>
          {row.imported
            ? 'Манифест из файла · только чтение'
            : source === 'ky'
              ? 'Политика Kyverno. Доступна только для чтения.'
              : mode === 'Deny'
                ? 'Отклоняет запрос, если нарушен хотя бы один запрет.'
                : mode === 'Warn'
                  ? 'Разрешает запрос и предупреждает о нарушениях.'
                  : mode}
        </p>
      </div>
      <div className="bp-tabs">
        {[
          ['overview', 'Обзор'],
          ['yaml', 'Манифест'],
        ].map(([id, label]) => (
          <button key={id} aria-pressed={tab === id} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
      </div>
      <div className="bp-detail">
        {tab === 'yaml' ? (
          <>
            <button onClick={() => download(row.name, yaml(docs))}>Скачать YAML</button>
            <pre>{yaml(docs)}</pre>
          </>
        ) : (
          <>
            <dl>
              <dt>Режим</dt>
              <dd>
                <Badge mode={mode} />
              </dd>
              <dt>Область</dt>
              <dd>
                <code>{row.scope}</code>
              </dd>
              {s && (
                <>
                  <dt>Ресурс</dt>
                  <dd>Pod · CREATE / UPDATE</dd>
                </>
              )}
            </dl>
            {warnings.map(w => (
              <p className="bp-error" key={w.fieldRef}>
                {w.warning}
              </p>
            ))}
            {source === 'ky' ? (
              <KyRules doc={docs[0]} />
            ) : s ? (
              <>
                {s.images && (
                  <>
                    <h3>Разрешённые образы</h3>
                    <Pairs
                      title={s.images.mode === 'mask' ? 'Разрешённая маска' : 'Regex (RE2)'}
                      rows={[['image', s.images.patterns.join('\n'), rules.onlyimage.meaning]]}
                    />
                  </>
                )}
                {(chosen.length > 0 || s.cis) && (
                  <h3>{mode === 'Warn' ? 'Когда появится предупреждение' : 'Что запрещено'}</h3>
                )}
                {chosen.length > 0 && (
                  <Pairs
                    title={mode === 'Warn' ? 'Значение для предупреждения' : 'Запрещённое значение'}
                    rows={chosen.map(k => [rules[k].field, rules[k].blocked, rules[k].meaning])}
                  />
                )}
                {s.cis && <CisPackage />}
                <label className="bp-notice">
                  <Icon name="alertlog" size={16} />
                  Алерт при срабатывании
                  <input
                    type="checkbox"
                    className="bp-switch"
                    role="switch"
                    disabled={!isAdmin || busy}
                    checked={s.alerts}
                    onChange={() => onToggle(!s.alerts)}
                  />
                </label>
              </>
            ) : (
              <Pairs
                title="Условие допуска (CEL)"
                rows={(docs[0].spec.validations || []).map(v => [v.message || 'Проверка', v.expression])}
              />
            )}
          </>
        )}
      </div>
      {!row.imported && source === 'vap' && (
        <footer>
          <button onClick={() => onActivity(row.name)}>Срабатывания политики</button>
        </footer>
      )}
    </aside>
  );
}
