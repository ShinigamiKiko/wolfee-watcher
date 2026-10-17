import { allNamespaces } from './cluster';
import { appPods, SYS_NS } from '../workloads';

const ISOLATION = [
  {
    id: 'fstec-9.1',
    fstecRef: '9 (PID isolation)',
    class: '5/4',
    cat: 'Isolation',
    title: 'Containers do not use the host PID namespace',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => p.spec?.hostPID === true);
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set hostPID=false in every pod spec. hostPID=true breaks process ID namespace isolation (item 9 of Order No. 118).',
      };
    },
  },
  {
    id: 'fstec-9.2',
    fstecRef: '9 (IPC isolation)',
    class: '5/4',
    cat: 'Isolation',
    title: 'Containers do not use the host IPC namespace',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => p.spec?.hostIPC === true);
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set hostIPC=false. hostIPC=true breaks inter-process communication namespace isolation.',
      };
    },
  },
  {
    id: 'fstec-9.3',
    fstecRef: '9 (network isolation)',
    class: '5/4',
    cat: 'Isolation',
    title: 'Containers do not use the host network namespace',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => p.spec?.hostNetwork === true);
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set hostNetwork=false. hostNetwork=true breaks network namespace isolation.',
      };
    },
  },
  {
    id: 'fstec-9.4',
    fstecRef: '9 (PodSecurityStandards)',
    class: '5/4',
    cat: 'Isolation',
    title: '9 - Workload namespaces carry the pod-security.kubernetes.io/enforce label',
    fn(d) {
      const wlNS = allNamespaces(d).filter(n => n.metadata?.name && !SYS_NS.has(n.metadata.name));
      const bad = wlNS.filter(n => {
        const lvl = n.metadata?.labels?.['pod-security.kubernetes.io/enforce'];
        return lvl !== 'restricted' && lvl !== 'baseline';
      });
      return {
        passing: wlNS.length - bad.length,
        total: Math.max(wlNS.length, 1),
        entities: bad.map(n => `${n.metadata.name} (enforce label missing or privileged)`),
        fix: 'kubectl label namespace <ns> pod-security.kubernetes.io/enforce=restricted. Without the enforce label Pod Security Standards do not isolate pods at admission.',
      };
    },
  },
  {
    id: 'fstec-9.5',
    fstecRef: '9 (network namespace isolation)',
    class: '5/4',
    cat: 'Isolation',
    title: '9 - Every workload namespace has a default-deny NetworkPolicy',
    fn(d) {
      const wlNamesArr = allNamespaces(d)
        .map(n => n.metadata?.name)
        .filter(n => n && !SYS_NS.has(n));
      const policies = d.snap?.network_policies || [];
      const covered = new Set();
      for (const np of policies) {
        const sel = np.spec?.podSelector;
        const empty =
          sel &&
          (!sel.matchLabels || Object.keys(sel.matchLabels).length === 0) &&
          (!sel.matchExpressions || sel.matchExpressions.length === 0);
        const types = np.spec?.policyTypes || [];
        const ingressDenied = types.includes('Ingress') && (!np.spec?.ingress || np.spec.ingress.length === 0);
        if (empty && ingressDenied) covered.add(np.metadata?.namespace);
      }
      const bad = wlNamesArr.filter(ns => !covered.has(ns));
      return {
        passing: wlNamesArr.length - bad.length,
        total: Math.max(wlNamesArr.length, 1),
        entities: bad.map(ns => `${ns} (no default-deny NetworkPolicy)`),
        fix: 'Create a NetworkPolicy with podSelector:{} and policyTypes:[Ingress] and no rules - that is default-deny. Without it every pod in the namespace can talk to every other (violates item 9).',
      };
    },
  },
  {
    id: 'fstec-9.6',
    fstecRef: '9 (runtimeClass)',
    class: '4',
    cat: 'Isolation',
    title: '9 - Critical workloads set runtimeClassName (warning, class 4)',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => !p.spec?.runtimeClassName);
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'For protection class 4 pods should set pod.spec.runtimeClassName (for example the default runc, or gVisor/Kata for stronger isolation). This is a warning, not a failure.',
      };
    },
  },
];

export { ISOLATION };
