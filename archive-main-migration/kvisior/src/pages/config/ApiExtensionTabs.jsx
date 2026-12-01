import { Tag, cx } from '../../components/kit';
import { PagedWindow } from '../../components/PagedWindow';
import { EmptyRow, Open, Section } from './TableParts';
import { ageOf } from './k8s';

export function CrdsTab({ crds, q, search, setSearch, sensorOnline, selected, setSelected }) {
  const items = crds
    .filter(
      c =>
        !q ||
        c.name?.toLowerCase().includes(q) ||
        c.group?.toLowerCase().includes(q) ||
        c.kind?.toLowerCase().includes(q),
    )
    .sort((a, b) => (a.group || '').localeCompare(b.group || '') || (a.kind || '').localeCompare(b.kind || ''));
  return (
    <Section title={`Custom Resource Definitions (${crds.length})`} search={search} setSearch={setSearch}>
      <PagedWindow items={items} storageKey="config.crds" label="CRDs" noun="CRDs" resetKey={q}>
        {rows => (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Group</th>
                <th>Kind</th>
                <th>Scope</th>
                <th>Versions</th>
                <th>Age</th>
              </tr>
            </thead>
            <tbody>
              {crds.length === 0 ? (
                <EmptyRow cols={6} msg="No CRDs found - sensor may still be loading" sensorOnline={sensorOnline} />
              ) : (
                rows.map((crd, i) => {
                  const scope = crd.scope || '—';
                  return (
                    <tr
                      key={i}
                      className={selected?.title === crd.name ? 'selected' : ''}
                      onClick={() =>
                        setSelected({
                          title: crd.name,
                          sub: `CRD · ${crd.group}`,
                          raw: {
                            apiVersion: 'apiextensions.k8s.io/v1',
                            kind: 'CustomResourceDefinition',
                            metadata: { name: crd.name, creationTimestamp: crd.created_at },
                            spec: {
                              group: crd.group,
                              scope: crd.scope,
                              names: { kind: crd.kind, plural: crd.plural },
                              versions: (crd.versions || []).map(v => ({ name: v })),
                            },
                          },
                        })
                      }
                    >
                      <td className="td-primary mono t-xs">{crd.name}</td>
                      <td className="t-xs t-muted">{crd.group}</td>
                      <td className="t-sm t-strong">{crd.kind}</td>
                      <td>
                        <Tag tone={scope === 'Cluster' ? 'accent' : 'ok'}>{scope}</Tag>
                      </td>
                      <td className="mono t-xs t-muted">{(crd.versions || []).join(', ')}</td>
                      <td className="t-sm t-muted">{ageOf(crd.created_at).label}</td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        )}
      </PagedWindow>
    </Section>
  );
}

export function WebhooksTab({ isMut, items, q, search, setSearch, sensorOnline, selected, setSelected }) {
  const label = isMut ? 'MutatingWebhookConfiguration' : 'ValidatingWebhookConfiguration';
  const all = items.flatMap(cfg => (cfg.webhooks || []).map(wh => ({ cfg, wh })));
  const filtered = all.filter(
    ({ cfg, wh }) => !q || cfg.metadata?.name?.toLowerCase().includes(q) || wh.name?.toLowerCase().includes(q),
  );

  return (
    <Section
      title={`${isMut ? 'Mutating' : 'Validating'} Webhooks`}
      meta={`${items.length} config${items.length !== 1 ? 's' : ''} · ${all.length} webhook${all.length !== 1 ? 's' : ''}`}
      search={search}
      setSearch={setSearch}
    >
      <PagedWindow
        items={filtered}
        storageKey="config.webhooks"
        label="Webhooks"
        noun="webhooks"
        resetKey={`${isMut}|${q}`}
      >
        {rows => (
          <table className="data-table">
            <thead>
              <tr>
                <th>Configuration</th>
                <th>Webhook Name</th>
                <th>Namespace Selector</th>
                <th>Failure Policy</th>
                <th>Rules</th>
                <th aria-label="Open" />
              </tr>
            </thead>
            <tbody>
              {rows.length === 0 ? (
                <EmptyRow
                  cols={6}
                  msg={`No ${isMut ? 'mutating' : 'validating'} webhooks found`}
                  sensorOnline={sensorOnline}
                />
              ) : (
                rows.map(({ cfg, wh }, i) => {
                  const failPol = wh.failurePolicy || '—';
                  const nsSelector = wh.namespaceSelector?.matchLabels
                    ? Object.entries(wh.namespaceSelector.matchLabels)
                        .map(([k, v]) => `${k}=${v}`)
                        .join(', ')
                    : wh.namespaceSelector?.matchExpressions?.length
                      ? `${wh.namespaceSelector.matchExpressions.length} expr`
                      : 'all';
                  return (
                    <tr
                      key={i}
                      className={selected?.title === cfg.metadata?.name + '/' + wh.name ? 'selected' : ''}
                      onClick={() =>
                        setSelected({
                          title: cfg.metadata?.name + '/' + wh.name,
                          sub: `${label} · ${cfg.metadata?.name}`,
                          raw: Object.assign({ apiVersion: 'admissionregistration.k8s.io/v1', kind: label }, cfg),
                        })
                      }
                    >
                      <td className="td-primary mono t-xs">{cfg.metadata?.name}</td>
                      <td className={cx('mono t-xs', isMut ? 't-warning' : 't-accent')}>{wh.name}</td>
                      <td className="mono t-2xs t-muted clip clip--md" title={nsSelector}>
                        {nsSelector}
                      </td>
                      <td>
                        <Tag tone={failPol === 'Fail' ? 'danger' : 'ok'}>{failPol}</Tag>
                      </td>
                      <td className={cx('mono t-sm', (wh.rules || []).length > 0 ? 't-primary' : 't-muted')}>
                        {(wh.rules || []).length}
                      </td>
                      <Open />
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        )}
      </PagedWindow>
    </Section>
  );
}
