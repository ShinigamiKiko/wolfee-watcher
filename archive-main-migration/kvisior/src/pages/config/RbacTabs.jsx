import { cx } from '../../components/kit';
import { Icon } from '../../components/Icon';
import { PagedWindow } from '../../components/PagedWindow';
import { KindBadge, EmptyRow, Open, Section } from './TableParts';
import { ageOf } from './k8s';

const SUBJECT_TONE = { ServiceAccount: 't-ok', User: 't-accent', Group: 't-violet' };

export function ServiceAccountsTab({ saRows, q, search, setSearch, sensorOnline, selected, setSelected }) {
  return (
    <Section title={`Service Accounts (${saRows.length})`} search={search} setSearch={setSearch}>
      <PagedWindow
        items={saRows.filter(s => !q || s.name.includes(q) || s.ns.includes(q))}
        storageKey="config.serviceaccounts"
        label="Service accounts"
        noun="accounts"
        resetKey={q}
      >
        {rows => (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Namespace</th>
                <th>Bindings</th>
                <th>Auto-mount Token</th>
                <th aria-label="Open" />
              </tr>
            </thead>
            <tbody>
              {rows.map((s, i) => (
                <tr
                  key={i}
                  className={selected?.title === s.name + '@' + s.ns ? 'selected' : ''}
                  onClick={() =>
                    setSelected({
                      title: s.name,
                      sub: `ServiceAccount · ${s.ns}`,
                      raw: Object.assign({ apiVersion: 'v1', kind: 'ServiceAccount' }, s.raw),
                    })
                  }
                >
                  <td className="td-primary">{s.name}</td>
                  <td className="t-sm">{s.ns}</td>
                  <td className={cx('t-sm', s.bindings > 0 ? 't-accent' : 't-muted')}>{s.bindings}</td>
                  <td className={s.automount ? 't-danger' : 't-ok'}>
                    <span className="ic-label">
                      {s.automount ? (
                        <>
                          <Icon name="alert" /> true
                        </>
                      ) : (
                        <>
                          <Icon name="check" /> false
                        </>
                      )}
                    </span>
                  </td>
                  <Open />
                </tr>
              ))}
              {!saRows.length && <EmptyRow cols={5} msg="No service accounts found" sensorOnline={sensorOnline} />}
            </tbody>
          </table>
        )}
      </PagedWindow>
    </Section>
  );
}

export function RolesTab({ roleRows, q, search, setSearch, sensorOnline, selected, setSelected }) {
  return (
    <Section title={<>RBAC Roles &amp; ClusterRoles ({roleRows.length})</>} search={search} setSearch={setSearch}>
      <PagedWindow
        items={roleRows.filter(r => !q || r.name.includes(q) || r.ns.includes(q))}
        storageKey="config.roles"
        label="Roles"
        noun="roles"
        resetKey={q}
      >
        {rows => (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Namespace</th>
                <th>Rules</th>
                <th>Bindings</th>
                <th>Bound To</th>
                <th>Wildcard</th>
                <th aria-label="Open" />
              </tr>
            </thead>
            <tbody>
              {rows.map((r, i) => (
                <tr
                  key={i}
                  className={selected?.title === r.name ? 'selected' : ''}
                  onClick={() =>
                    setSelected({
                      title: r.name,
                      sub: `${r.kind} · ${r.ns}`,
                      raw: Object.assign({ apiVersion: 'rbac.authorization.k8s.io/v1', kind: r.kind }, r.raw),
                    })
                  }
                >
                  <td className="td-primary">{r.name}</td>
                  <td>
                    <KindBadge kind={r.kind} />
                  </td>
                  <td className="t-sm t-muted">{r.ns}</td>
                  <td className="mono t-sm">{r.rules}</td>
                  <td className={cx('t-sm', r.bindings > 0 ? 't-accent' : 't-muted')}>{r.bindings}</td>
                  <td>
                    {r.subjects.length === 0 ? (
                      <span className="t-muted">—</span>
                    ) : (
                      <span className="row row--tight subjects">
                        {r.subjects.slice(0, 2).map((s, si) => (
                          <span
                            key={si}
                            className={cx('badge clip', SUBJECT_TONE[s.kind])}
                            title={`${s.kind}: ${s.namespace ? s.namespace + '/' : ''}${s.name}`}
                          >
                            {s.name}
                          </span>
                        ))}
                        {r.subjects.length > 2 && <span className="t-2xs t-muted">+{r.subjects.length - 2}</span>}
                      </span>
                    )}
                  </td>
                  <td className={r.hasWildcard ? 't-danger' : 't-ok'}>
                    {r.hasWildcard ? (
                      <span className="ic-label">
                        <Icon name="alert" /> yes
                      </span>
                    ) : (
                      '—'
                    )}
                  </td>
                  <Open />
                </tr>
              ))}
              {!roleRows.length && <EmptyRow cols={8} msg="No roles found" sensorOnline={sensorOnline} />}
            </tbody>
          </table>
        )}
      </PagedWindow>
    </Section>
  );
}

export function SecretsTab({ secrets, SYS_NS, q, search, setSearch, sensorOnline, selected, setSelected }) {
  const visible = secrets.filter(s => !SYS_NS.has(s.namespace));
  return (
    <Section title={`Secrets (${visible.length})`} search={search} setSearch={setSearch}>
      <PagedWindow
        items={visible.filter(s => !q || s.name.includes(q) || s.namespace.includes(q))}
        storageKey="config.secrets"
        label="Secrets"
        noun="secrets"
        resetKey={q}
      >
        {rows => (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Namespace</th>
                <th>Type</th>
                <th>Age</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((s, i) => {
                const age = ageOf(s.created_at);
                return (
                  <tr
                    key={i}
                    className={selected?.title === s.name + '@' + s.namespace ? 'selected' : ''}
                    onClick={() =>
                      setSelected({
                        title: s.name,
                        sub: `Secret · ${s.namespace}`,
                        raw: {
                          apiVersion: 'v1',
                          kind: 'Secret',
                          metadata: {
                            name: s.name,
                            namespace: s.namespace,
                            labels: s.labels,
                            creationTimestamp: s.created_at,
                          },
                          type: s.type,
                          data: '<redacted>',
                        },
                      })
                    }
                  >
                    <td className="td-primary">{s.name}</td>
                    <td className="t-sm">{s.namespace}</td>
                    <td className="t-xs t-muted">{s.type}</td>
                    <td className={cx('t-sm', age.days > 365 ? 't-warning' : 't-muted')}>{age.label}</td>
                  </tr>
                );
              })}
              {!visible.length && <EmptyRow cols={4} msg="No secrets found" sensorOnline={sensorOnline} />}
            </tbody>
          </table>
        )}
      </PagedWindow>
    </Section>
  );
}
