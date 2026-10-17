import { cx } from '../../components/kit';
import { PagedWindow } from '../../components/PagedWindow';
import { KindBadge, FilterInput, EmptyRow, Open, Section } from './TableParts';
import { ageOf } from './k8s';

const PHASE_TONE = { Running: 't-ok', Pending: 't-warning', Failed: 't-danger' };

export function WorkloadsTab({ workloadRows, q, search, setSearch, sensorOnline, selected, setSelected }) {
  return (
    <div className="card">
      <div className="card-header">
        <div className="card-title">
          Workloads <span className="card-sub">({workloadRows.length})</span>
        </div>
        <FilterInput value={search} onChange={setSearch} />
      </div>
      <PagedWindow
        items={workloadRows.filter(
          w => !q || w.name.includes(q) || w.ns.includes(q) || w.kind.toLowerCase().includes(q),
        )}
        storageKey="config.workloads"
        label="Workloads"
        noun="workloads"
        resetKey={q}
      >
        {rows => (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Kind</th>
                <th>Namespace</th>
                <th>Images</th>
                <th>Ready</th>
                <th aria-label="Open" />
              </tr>
            </thead>
            <tbody>
              {rows.map((w, i) => (
                <tr
                  key={i}
                  className={selected?.title === w.name ? 'selected' : ''}
                  onClick={() =>
                    setSelected({
                      title: w.name,
                      sub: `${w.kind} · ${w.ns}`,
                      raw: Object.assign({ apiVersion: 'apps/v1', kind: w.kind }, w.raw),
                    })
                  }
                >
                  <td className="td-primary">{w.name}</td>
                  <td>
                    <KindBadge kind={w.kind} />
                  </td>
                  <td className="t-sm">{w.ns}</td>
                  <td className="mono t-xs t-muted clip clip--md">{w.images.join(', ') || '—'}</td>
                  <td className="mono t-sm">{w.ready}</td>
                  <Open />
                </tr>
              ))}
              {!workloadRows.length && <EmptyRow cols={6} msg="No workloads found" sensorOnline={sensorOnline} />}
            </tbody>
          </table>
        )}
      </PagedWindow>
    </div>
  );
}

export function StaticPodsTab({ staticPods, q, search, setSearch, sensorOnline, selected, setSelected }) {
  const items = staticPods.filter(
    p =>
      !q ||
      p.metadata?.name?.toLowerCase().includes(q) ||
      p.metadata?.namespace?.toLowerCase().includes(q) ||
      p.spec?.nodeName?.toLowerCase().includes(q),
  );
  return (
    <Section
      title={<>Static &amp; Unmanaged Pods ({staticPods.length})</>}
      meta="no Deployment / StatefulSet / DaemonSet controller"
      search={search}
      setSearch={setSearch}
    >
      <PagedWindow items={items} storageKey="config.staticpods" label="Static pods" noun="pods" resetKey={q}>
        {rows => (
          <table className="data-table">
            <thead>
              <tr>
                <th>Name</th>
                <th>Namespace</th>
                <th>Node</th>
                <th>Status</th>
                <th>Age</th>
                <th aria-label="Open" />
              </tr>
            </thead>
            <tbody>
              {staticPods.length === 0 ? (
                <EmptyRow cols={6} msg="No static or unmanaged pods found" sensorOnline={sensorOnline} />
              ) : (
                rows.map((p, i) => {
                  const name = p.metadata?.name || '';
                  const ns = p.metadata?.namespace || '';
                  const phase = p.status?.phase || 'Unknown';
                  return (
                    <tr
                      key={i}
                      className={selected?.title === name ? 'selected' : ''}
                      onClick={() => setSelected({ title: name, sub: `Pod · ${ns}`, raw: p })}
                    >
                      <td className="td-primary mono t-xs">{name}</td>
                      <td className="t-sm t-muted">{ns}</td>
                      <td className="mono t-xs t-muted">{p.spec?.nodeName || '—'}</td>
                      <td className={cx('t-xs t-medium', PHASE_TONE[phase] || 't-muted')}>{phase}</td>
                      <td className="t-sm t-muted">{ageOf(p.metadata?.creationTimestamp).label}</td>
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
