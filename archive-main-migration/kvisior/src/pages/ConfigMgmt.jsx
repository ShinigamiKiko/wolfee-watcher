import { useState, useMemo } from 'react';
import { useBridge } from '../context/BridgeContext';
import { useScanner } from '../context/ScannerContext';
import { useSensor } from '../context/SensorContext';
import { YamlPanel } from './config/YamlPanel';
import { nodeRole, nodeReady, workloadReady, workloadImages, bindingsFor, SYS_NS, SYS_NAMES } from './config/k8s';
import { ClustersTab, NamespacesTab, NodesTab } from './config/ClusterTabs';
import { WorkloadsTab, StaticPodsTab } from './config/WorkloadTabs';
import { ServiceAccountsTab, RolesTab, SecretsTab } from './config/RbacTabs';
import { CrdsTab, WebhooksTab } from './config/ApiExtensionTabs';
import { Icon } from '../components/Icon';
import { Tabs } from '../components/ui';
import { PageHeader } from '../components/kit';
import '../styles/config.scss';

const TABS = [
  'Clusters',
  'Namespaces',
  'Nodes',
  'Deployments',
  'Service Accounts',
  'Roles',
  'Secrets',
  'CRDs',
  'Static Pods',
  'MWH',
  'VWH',
];
const CONTROLLER_KINDS = new Set(['ReplicaSet', 'StatefulSet', 'DaemonSet', 'Job', 'CronJob', 'ReplicationController']);

export function ConfigMgmt() {
  const { nodeStats, events, connected } = useBridge();
  const { clusterImages, agentInfo } = useScanner();
  const {
    sensorOnline,
    lastUpdated,
    nodes,
    pods,
    workloads,
    namespaces,
    serviceAccounts,
    secrets,
    allRoles,
    allBindings,
    crds,
    mutatingWebhooks,
    validatingWebhooks,
  } = useSensor();

  const [tab, setTab] = useState('Clusters');
  const [search, setSearch] = useState('');
  const [selected, setSelected] = useState(null);
  const [nsDrill, setNsDrill] = useState(null);
  const [showSystem, setShowSystem] = useState(false);
  const q = search.toLowerCase();

  const nsRows = useMemo(() => {
    const evCount = {},
      podsByNs = {};
    events.forEach(e => {
      if (e.namespace) evCount[e.namespace] = (evCount[e.namespace] || 0) + 1;
    });
    pods.forEach(p => {
      const ns = p.metadata?.namespace;
      if (ns) {
        if (!podsByNs[ns]) podsByNs[ns] = [];
        podsByNs[ns].push(p);
      }
    });
    return namespaces
      .filter(ns => showSystem || !SYS_NS.has(ns.metadata?.name))
      .map(ns => ({
        name: ns.metadata?.name || '',
        raw: ns,
        events: evCount[ns.metadata?.name] || 0,
        pods: podsByNs[ns.metadata?.name] || [],
      }))
      .sort((a, b) => b.events - a.events);
  }, [namespaces, pods, events, showSystem]);

  const nodeRows = useMemo(
    () =>
      nodes
        .map(n => {
          const name = n.metadata?.name || '',
            info = n.status?.nodeInfo || {},
            cap = n.status?.capacity || {};
          return {
            name,
            role: nodeRole(n),
            st: nodeReady(n),
            info,
            cpu: cap.cpu || '—',
            mem: cap.memory ? (parseInt(cap.memory) / 1048576).toFixed(0) + 'Gi' : '—',
            events: nodeStats?.[name] || 0,
            raw: n,
          };
        })
        .sort((a, b) => b.events - a.events),
    [nodes, nodeStats],
  );

  const workloadRows = useMemo(
    () =>
      workloads
        .filter(w => showSystem || !SYS_NS.has(w.metadata?.namespace))
        .map(w => ({
          name: w.metadata?.name || '',
          ns: w.metadata?.namespace || '',
          kind: w._kind,
          images: workloadImages(w),
          ready: workloadReady(w),
          raw: w,
        }))
        .sort((a, b) => a.ns.localeCompare(b.ns) || a.name.localeCompare(b.name)),
    [workloads, showSystem],
  );

  const saRows = useMemo(
    () =>
      serviceAccounts
        .filter(sa => showSystem || !SYS_NS.has(sa.metadata?.namespace))
        .map(sa => {
          const name = sa.metadata?.name || '',
            ns = sa.metadata?.namespace || '';
          const binds = bindingsFor(name, 'sa', ns, allBindings);
          return { name, ns, automount: sa.automountServiceAccountToken !== false, bindings: binds.length, raw: sa };
        })
        .sort((a, b) => a.ns.localeCompare(b.ns) || a.name.localeCompare(b.name)),
    [serviceAccounts, allBindings, showSystem],
  );

  const roleRows = useMemo(
    () =>
      allRoles
        .filter(r => showSystem || !SYS_NAMES.some(p => r.metadata?.name?.startsWith(p)))
        .map(r => {
          const name = r.metadata?.name || '',
            ns = r.metadata?.namespace || '—';
          const hasWildcard = (r.rules || []).some(
            ru => ru.verbs?.includes('*') || ru.resources?.includes('*') || ru.apiGroups?.includes('*'),
          );
          const binds = bindingsFor(name, 'role', ns, allBindings);
          const subjectSet = new Map();
          binds.forEach(b =>
            (b.subjects || []).forEach(s => {
              const k = `${s.kind}/${s.name}`;
              if (!subjectSet.has(k)) subjectSet.set(k, s);
            }),
          );
          return {
            name,
            ns,
            kind: r._kind,
            rules: r.rules?.length || 0,
            hasWildcard,
            bindings: binds.length,
            subjects: [...subjectSet.values()],
            raw: r,
          };
        })
        .sort((a, b) => (b.hasWildcard ? 1 : 0) - (a.hasWildcard ? 1 : 0) || a.name.localeCompare(b.name)),
    [allRoles, allBindings, showSystem],
  );

  const staticPods = useMemo(
    () =>
      pods
        .filter(p => {
          const owners = p.metadata?.ownerReferences || [];
          return owners.length === 0 || owners.every(o => !CONTROLLER_KINDS.has(o.kind));
        })
        .sort((a, b) => {
          const aS = (a.metadata?.ownerReferences || []).some(o => o.kind === 'Node');
          const bS = (b.metadata?.ownerReferences || []).some(o => o.kind === 'Node');
          if (aS !== bS) return aS ? -1 : 1;
          return (a.metadata?.name || '').localeCompare(b.metadata?.name || '');
        }),
    [pods],
  );

  const switchTab = t => {
    setTab(t);
    setSelected(null);
    setSearch('');
    setNsDrill(null);
  };
  const sharedProps = { q, search, setSearch, sensorOnline, selected, setSelected };

  return (
    <div className="page active flex-page split-page" id="page-configmgmt">
      <div className="split-head">
        <PageHeader
          className="mb-12"
          title="Configuration Management"
          subtitle={
            <span className="row row--wrap">
              Kubernetes object configuration and security posture
              <span className={`status-dot status-${connected ? 'active' : 'warn'}`}>
                {connected ? 'Live data' : 'Bridge offline'}
              </span>
              {sensorOnline && (
                <span className="row row--tight t-xs t-ok">
                  <span className="dot dot--ok" /> sensor online
                </span>
              )}
              {lastUpdated && <span className="t-xs t-muted">· {lastUpdated.toLocaleTimeString()}</span>}
            </span>
          }
          actions={
            <button type="button" className="chip" aria-pressed={showSystem} onClick={() => setShowSystem(s => !s)}>
              <Icon name={showSystem ? 'eye' : 'eye-off'} /> System NS: {showSystem ? 'on' : 'off'}
            </button>
          }
        />
        <Tabs tabs={TABS.map(t => ({ id: t, label: t }))} active={tab} onSwitch={switchTab} />
      </div>

      <div className="split-body">
        <div className="split-main">
          {tab === 'Clusters' && (
            <ClustersTab
              {...sharedProps}
              nodeRows={nodeRows}
              nsRows={nsRows}
              workloadRows={workloadRows}
              clusterImages={clusterImages}
              agentInfo={agentInfo}
              connected={connected}
            />
          )}
          {tab === 'Namespaces' && (
            <NamespacesTab {...sharedProps} nsRows={nsRows} nsDrill={nsDrill} setNsDrill={setNsDrill} />
          )}
          {tab === 'Nodes' && <NodesTab {...sharedProps} nodeRows={nodeRows} pods={pods} />}
          {tab === 'Deployments' && <WorkloadsTab {...sharedProps} workloadRows={workloadRows} />}
          {tab === 'Service Accounts' && <ServiceAccountsTab {...sharedProps} saRows={saRows} />}
          {tab === 'Roles' && <RolesTab {...sharedProps} roleRows={roleRows} />}
          {tab === 'Secrets' && <SecretsTab {...sharedProps} secrets={secrets} SYS_NS={SYS_NS} />}
          {tab === 'CRDs' && <CrdsTab {...sharedProps} crds={crds} />}
          {tab === 'Static Pods' && <StaticPodsTab {...sharedProps} staticPods={staticPods} />}
          {tab === 'MWH' && <WebhooksTab {...sharedProps} isMut={true} items={mutatingWebhooks} />}
          {tab === 'VWH' && <WebhooksTab {...sharedProps} isMut={false} items={validatingWebhooks} />}
        </div>
        <YamlPanel item={selected} onClose={() => setSelected(null)} />
      </div>
    </div>
  );
}
