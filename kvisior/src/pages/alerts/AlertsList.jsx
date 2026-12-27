import { anomalyKey } from './groupAnomalies.mjs';
import { kindMeta } from './eventFormat';
import { RowActions } from './AlertsUi';
import { fmtDateOnly, fmtClock } from '../../utils/format';
import { Icon } from '../../components/Icon';
import { Pager } from '../../components/Pager';
import { usePaged } from '../../hooks/usePaged';

export function AlertsList({
  visible,
  status,
  groupFilter,
  kindFilter,
  loadOlder,
  loadingOlder,
  selected,
  setSelected,
  ackEvent,
  fpEvent,
  deleteEvent,
}) {
  const { pageItems, pager } = usePaged(visible, 'anomaly', [groupFilter, kindFilter]);
  return (
    <div className="al-stack">
      <div className="al-list dw dw-fill" tabIndex={0} role="region" aria-label="Anomaly events">
        {visible.length === 0 && (
          <div className="al-empty">
            {status === 'connecting'
              ? 'Connecting to anomaly stream…'
              : status === 'error'
                ? 'Cannot refresh anomalies. Retrying…'
                : groupFilter === 'images'
                  ? 'No digest changes in the last hour'
                  : 'No alerts match the current filter'}
          </div>
        )}
        {pageItems.map(ev => {
          const m = kindMeta(ev.kind);
          const active = selected === ev;
          const toggle = () => setSelected(active ? null : ev);

          if (ev._isDigest) {
            return (
              <div
                key={anomalyKey(ev)}
                className={`al-row al-row--danger${active ? ' al-row--sel' : ''}`}
                onClick={toggle}
              >
                <span className="al-time">
                  {fmtDateOnly(ev.ts)}
                  <br />
                  {fmtClock(ev.ts)}
                </span>
                <span className="al-kind-icon mono t-xs t-strong">D</span>
                <div className="al-row-main">
                  <span className="al-event-desc">
                    <span className="al-pod">{ev.src_pod}</span>
                  </span>
                </div>
                <RowActions ev={ev} onAck={ackEvent} onFp={fpEvent} onDelete={deleteEvent} />
              </div>
            );
          }

          if (ev._isHoneypot || ev.kind === 'honeypot_probe') {
            const trap = ev.honeypotName || ev.src_pod || '—';
            const svc = (ev.server || '').replace('_server', '');
            const src = ev.src_ip ? `${ev.src_ip}${ev.src_port ? ':' + ev.src_port : ''}` : '—';
            const tgtIP = ev.dst_ip && ev.dst_ip !== '0.0.0.0' ? ev.dst_ip : '';
            const tgt = tgtIP
              ? `${tgtIP}${ev.dst_port ? ':' + ev.dst_port : ''}`
              : ev.dst_port
                ? `${trap}:${ev.dst_port}`
                : trap;
            return (
              <div
                key={anomalyKey(ev)}
                className={`al-row al-row--${m.color}${active ? ' al-row--sel' : ''}`}
                onClick={toggle}
              >
                <span className="al-time">
                  {fmtDateOnly(ev.ts)}
                  <br />
                  {fmtClock(ev.ts)}
                </span>
                <span className="al-kind-icon">
                  <Icon name={m.icon} />
                </span>
                <div className="al-row-main">
                  <span className="al-event-desc">
                    <span className="al-pod">{src}</span>
                    <span className="al-arrow"> → </span>
                    <span className="al-dest">{tgt}</span>
                  </span>
                  <span className="al-kind-label">
                    {m.label} · {trap}
                    {svc ? ` (${svc})` : ''}
                  </span>
                </div>
                <RowActions ev={ev} onAck={ackEvent} onFp={fpEvent} onDelete={deleteEvent} />
              </div>
            );
          }

          const label = ev.syscall ? `${ev.syscall} · ${m.label}` : m.label;
          const pod = ev.src_pod || `${ev.src_deployment}`;
          const dest = ev.dst_ip ? `${ev.dst_ip}${ev.dst_port ? ':' + ev.dst_port : ''}` : '—';
          return (
            <div
              key={anomalyKey(ev)}
              className={`al-row al-row--${m.color}${active ? ' al-row--sel' : ''}`}
              onClick={toggle}
            >
              <span className="al-time">
                {fmtDateOnly(ev.ts)}
                <br />
                {fmtClock(ev.ts)}
              </span>
              <span className="al-kind-icon">
                <Icon name={m.icon} />
              </span>
              <div className="al-row-main">
                <span className="al-event-desc">
                  <span className="al-pod">{pod}</span>
                  <span className="al-arrow"> → </span>
                  <span className="al-dest" title={ev.file_path}>
                    {ev.file_path || dest}
                  </span>
                  {ev.open_result && <span className="al-proto">{ev.open_result}</span>}
                  {ev.read_result && (
                    <span className="al-proto">
                      {ev.read_result}
                      {ev.read_bytes > 0 && ` · ${ev.read_bytes} B`}
                    </span>
                  )}
                  {ev.protocol && <span className="al-proto">{ev.protocol}</span>}
                </span>
                <span className="al-kind-line">
                  <span className="al-kind-label" title={label}>
                    {label}
                  </span>
                  {ev.occurrences > 1 && <span>{` · ×${ev.occurrences} · last ${fmtClock(ev.last_seen)}`}</span>}
                </span>
              </div>
              {!(ev.members?.length > 1) && (
                <RowActions ev={ev} onAck={ackEvent} onFp={fpEvent} onDelete={deleteEvent} />
              )}
            </div>
          );
        })}
      </div>
      <div className="dw-foot">
        <Pager {...pager} noun="loaded events" />
        {loadOlder && (
          <button type="button" className="btn btn-outline btn-sm" onClick={loadOlder} disabled={loadingOlder}>
            {loadingOlder ? 'Loading…' : 'Load older events'}
          </button>
        )}
      </div>
    </div>
  );
}
