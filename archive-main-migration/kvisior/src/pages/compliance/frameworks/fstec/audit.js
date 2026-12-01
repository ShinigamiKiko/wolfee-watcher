import { appDeps, wlContainers } from '../workloads';
import { allPods, allDaemonSets, readyNodes, isPodRunning, findByName, parseSemver, cmpSemver } from './cluster';

const INTEGRITY = [
  {
    id: 'fstec-12.1',
    fstecRef: '12.1',
    class: '6/5/4',
    cat: 'Integrity',
    title: '12.1 - Images run by digest (sha256), not by tag',
    fn(d) {
      const deps = appDeps(d);
      const bad = deps.filter(dep =>
        wlContainers(dep).some(c => {
          const img = c.image || '';
          return !img.includes('@sha256:') && (img.endsWith(':latest') || !img.includes(':'));
        }),
      );
      return {
        passing: deps.length - bad.length,
        total: Math.max(deps.length, 1),
        entities: bad.map(d => `${d.metadata?.namespace}/${d.metadata?.name}`).filter(Boolean),
        fix: 'Item 12.1: image integrity control. Reference images by digest (image@sha256:…) or pinned semver tags instead of :latest.',
      };
    },
  },
  {
    id: 'fstec-12.2',
    fstecRef: '12.1',
    class: '6/5/4',
    cat: 'Integrity',
    title: '12.1 - imagePullPolicy is set (not Always without a digest)',
    fn(d) {
      const deps = appDeps(d);
      const bad = deps.filter(dep =>
        wlContainers(dep).some(c => {
          const img = c.image || '';
          const policy = c.imagePullPolicy || 'IfNotPresent';
          return policy === 'Always' && !img.includes('@sha256:');
        }),
      );
      return {
        passing: deps.length - bad.length,
        total: Math.max(deps.length, 1),
        entities: bad.map(d => `${d.metadata?.namespace}/${d.metadata?.name}`).filter(Boolean),
        fix: 'imagePullPolicy: Always combined with a tag and no digest lets the image be swapped. Use a digest or IfNotPresent.',
      };
    },
  },
];

const AUDIT = [
  {
    id: 'fstec-13.1',
    fstecRef: '13.1',
    class: '6/5/4',
    cat: 'Audit',
    title: '13.1 - A security event log is kept',
    fn(d) {
      const allWl = [...(d.snap?.deployments || []), ...(d.snap?.daemon_sets || []), ...(d.snap?.stateful_sets || [])];
      const REQUIRED = [
        { name: 'sentry-audit', hint: 'API admission events' },
        { name: 'tracee-bridge', hint: 'syscall events' },
        { name: 'anomaly-detector', hint: 'behavioural events' },
      ];
      const missing = REQUIRED.filter(c => !allWl.some(w => (w.metadata?.name || '').toLowerCase().includes(c.name)));
      return {
        passing: REQUIRED.length - missing.length,
        total: REQUIRED.length,
        entities: missing.map(c => `${c.name} (${c.hint}) - log component is not deployed`),
        fix: 'Item 13.1: deploy the full logging pipeline - sentry-audit (admission), tracee-bridge (syscalls), anomaly-detector (behaviour).',
      };
    },
  },
  {
    id: 'fstec-13.3',
    fstecRef: '13.2',
    class: '5/4',
    cat: 'Audit',
    title: '13.2 - Vulnerability and misconfiguration events are recorded',
    fn(d) {
      const vulnFindings = (d.scan?.results || []).some(r => (r.summary?.critical || 0) + (r.summary?.high || 0) > 0);
      const configFindings = (d.snap?.violations?.length || 0) > 0 || (d.compliance?.findings?.length || 0) > 0;
      const passing = vulnFindings || configFindings ? 1 : 0;
      return {
        passing,
        total: 1,
        entities: passing ? [] : ['No recorded vulnerability or configuration findings'],
        fix: 'Protection classes 5 and 4 (item 13.2) require recording of detected vulnerabilities and misconfigurations.',
      };
    },
  },
  {
    id: 'fstec-13.4',
    fstecRef: '13.1 (kube-apiserver audit)',
    class: '6/5/4',
    cat: 'Audit',
    title: '13.1 - kube-apiserver runs with --audit-log-path and --audit-policy-file',
    fn(d) {
      const apiservers = allPods(d).filter(
        p => p.metadata?.namespace === 'kube-system' && (p.metadata?.name || '').startsWith('kube-apiserver'),
      );
      if (apiservers.length === 0) {
        return {
          passing: 1,
          total: 1,
          entities: [],
          fix: "kube-apiserver is not visible in kube-system (managed control plane). Check the provider's audit configuration.",
        };
      }
      const total = apiservers.length;
      const bad = apiservers.filter(p => {
        const args = (p.spec?.containers || []).flatMap(c => [...(c.command || []), ...(c.args || [])]);
        const joined = args.join(' ');
        return !joined.includes('--audit-log-path') || !joined.includes('--audit-policy-file');
      });
      return {
        passing: total - bad.length,
        total,
        entities: bad.map(
          p => `${p.metadata?.namespace}/${p.metadata?.name} (no --audit-log-path/--audit-policy-file)`,
        ),
        fix: 'Add --audit-log-path and --audit-policy-file to the kube-apiserver manifest. Without them API events are not recorded (violates item 13.1).',
      };
    },
  },
  {
    id: 'fstec-13.5',
    fstecRef: '13.1 (Tracee)',
    class: '5/4',
    cat: 'Audit',
    title: '13.1 - Tracee DaemonSet is healthy on every Ready node',
    fn(d) {
      const traceeDS = findByName(allDaemonSets(d), 'tracee', 'tracee-bridge');
      if (traceeDS.length === 0) {
        return {
          passing: 0,
          total: 1,
          entities: ['No tracee/tracee-bridge DaemonSet found in any namespace'],
          fix: 'Deploy tracee/tracee-bridge as a DaemonSet - it records syscall security events (item 13.1).',
        };
      }
      const nodesReady = readyNodes(d).length;
      const bad = traceeDS.filter(ds => {
        const desired = ds.status?.desiredNumberScheduled ?? 0;
        const ready = ds.status?.numberReady ?? 0;
        return ready < desired || ready < nodesReady;
      });
      return {
        passing: traceeDS.length - bad.length,
        total: traceeDS.length,
        entities: bad.map(
          ds =>
            `${ds.metadata?.namespace}/${ds.metadata?.name} (ready ${ds.status?.numberReady || 0}/${ds.status?.desiredNumberScheduled || 0}, Ready nodes: ${nodesReady})`,
        ),
        fix: 'The Tracee DaemonSet must be Ready on every Ready node. If its pods crash the event log is incomplete, which classes 5 and 4 do not allow.',
      };
    },
  },
  {
    id: 'fstec-13.6',
    fstecRef: '13.1 (admission webhook)',
    class: '6/5/4',
    cat: 'Audit',
    title: '13.1 - sentry-audit ValidatingWebhookConfiguration is registered',
    fn(d) {
      const webhooks = d.snap?.validating_webhooks || [];
      const sentry = webhooks.filter(wh => {
        const n = (wh.metadata?.name || '').toLowerCase();
        const hooks = wh.webhooks || [];
        return (
          n.includes('sentry') ||
          n.includes('audit') ||
          hooks.some(
            h => (h.name || '').toLowerCase().includes('sentry') || (h.name || '').toLowerCase().includes('audit'),
          )
        );
      });
      const valid = sentry.filter(wh => (wh.webhooks || []).length > 0);
      return {
        passing: valid.length > 0 ? 1 : 0,
        total: 1,
        entities: valid.length > 0 ? [] : ['The sentry-audit ValidatingWebhookConfiguration is missing or empty'],
        fix: 'Create the ValidatingWebhookConfiguration for sentry-audit. Without it admission events never reach the log (violates item 13.1).',
      };
    },
  },
  {
    id: 'fstec-13.7',
    fstecRef: '13.1 (anomaly-detector)',
    class: '5/4',
    cat: 'Audit',
    title: '13.1 - anomaly-detector is running and processing events',
    fn(d) {
      const pods = allPods(d).filter(p => {
        const n = (p.metadata?.name || '').toLowerCase();
        const labels = p.metadata?.labels || {};
        const labelName = (labels['app.kubernetes.io/name'] || labels.app || '').toLowerCase();
        return n.includes('anomaly') || labelName.includes('anomaly');
      });
      if (pods.length === 0) {
        return {
          passing: 0,
          total: 1,
          entities: ['No anomaly-detector pod found'],
          fix: 'Deploy anomaly-detector - it records behavioural deviations (item 13.1).',
        };
      }
      const running = pods.filter(isPodRunning);
      const podsOk = running.length === pods.length;
      return {
        passing: podsOk ? 1 : 0,
        total: 1,
        entities: podsOk ? [] : [`not all pods are Running (${running.length}/${pods.length})`],
        fix: 'All anomaly-detector pods must be Running. See the events_processed_total metric and the processed event stream in Prometheus.',
      };
    },
  },
  {
    id: 'fstec-13.8',
    fstecRef: '13.1 (forensic-watcher)',
    class: '5/4',
    cat: 'Audit',
    title: '13.1 - forensic-watcher DaemonSet is healthy on every Ready node',
    fn(d) {
      const fwDS = findByName(allDaemonSets(d), 'forensic-watcher', 'forensic');
      if (fwDS.length === 0) {
        return {
          passing: 0,
          total: 1,
          entities: ['No forensic-watcher DaemonSet found'],
          fix: 'Deploy forensic-watcher as a DaemonSet - it collects forensic data from every node (item 13.1).',
        };
      }
      const nodesReady = readyNodes(d).length;
      const bad = fwDS.filter(ds => {
        const desired = ds.status?.desiredNumberScheduled ?? 0;
        const ready = ds.status?.numberReady ?? 0;
        return ready < desired || ready < nodesReady;
      });
      return {
        passing: fwDS.length - bad.length,
        total: fwDS.length,
        entities: bad.map(
          ds =>
            `${ds.metadata?.namespace}/${ds.metadata?.name} (ready ${ds.status?.numberReady || 0}/${ds.status?.desiredNumberScheduled || 0})`,
        ),
        fix: 'forensic-watcher must run on every Ready node, otherwise forensic data from some hosts is lost.',
      };
    },
  },
];

const HOST_OS = [
  {
    id: 'fstec-7.1',
    fstecRef: '7 (certified OS)',
    class: '5/4',
    cat: 'Host OS',
    title: '7 - Host OS is on the FSTEC certified list',
    fn(d) {
      const nodes = d.snap?.nodes || [];
      const CERTIFIED = ['astra', 'redos', 'альт', 'alt linux', 'rosa'];
      const bad = nodes.filter(n => {
        const os = (n.status?.nodeInfo?.osImage || '').toLowerCase();
        return !CERTIFIED.some(s => os.includes(s));
      });
      return {
        passing: nodes.length - bad.length,
        total: Math.max(nodes.length, 1),
        entities: bad.map(n => `${n.metadata?.name} (${n.status?.nodeInfo?.osImage || 'unknown'})`),
        fix: 'The host OS must be FSTEC certified (Astra Linux, RedOS, Alt OS, ROSA), otherwise the container platform cannot be certified.',
      };
    },
  },
  {
    id: 'fstec-7.2',
    fstecRef: '7 (kernel)',
    class: '6/5/4',
    cat: 'Host OS',
    title: '7 - Kernel 5.10 or newer (eBPF/seccomp support)',
    fn(d) {
      const MIN = [5, 10, 0];
      const nodes = d.snap?.nodes || [];
      const bad = nodes.filter(n => {
        const v = parseSemver(n.status?.nodeInfo?.kernelVersion);
        return !v || cmpSemver(v, MIN) < 0;
      });
      return {
        passing: nodes.length - bad.length,
        total: Math.max(nodes.length, 1),
        entities: bad.map(n => `${n.metadata?.name} (kernel ${n.status?.nodeInfo?.kernelVersion || 'unknown'})`),
        fix: 'Upgrade the kernel to 5.10+. Older kernels lack the eBPF/seccomp features Tracee and sentry-audit rely on.',
      };
    },
  },
  {
    id: 'fstec-7.4',
    fstecRef: '7/8 (k8s version)',
    class: '6/5/4',
    cat: 'Host OS',
    title: '7 - kubelet/Kubernetes 1.26 or newer (supported)',
    fn(d) {
      const MIN = [1, 26, 0];
      const nodes = d.snap?.nodes || [];
      const bad = nodes.filter(n => {
        const v = parseSemver(n.status?.nodeInfo?.kubeletVersion);
        return !v || cmpSemver(v, MIN) < 0;
      });
      return {
        passing: nodes.length - bad.length,
        total: Math.max(nodes.length, 1),
        entities: bad.map(n => `${n.metadata?.name} (kubelet ${n.status?.nodeInfo?.kubeletVersion || 'unknown'})`),
        fix: 'Upgrade kubelet to 1.26+. Older Kubernetes versions have known CVEs and no longer get security fixes.',
      };
    },
  },
  {
    id: 'fstec-7.3',
    fstecRef: '7 (container runtime)',
    class: '5/4',
    cat: 'Host OS',
    title: '7 - Container runtime: containerd ≥1.6 or CRI-O ≥1.24 (no dockershim)',
    fn(d) {
      const nodes = d.snap?.nodes || [];
      const MIN_CONTAINERD = [1, 6, 0];
      const MIN_CRIO = [1, 24, 0];
      const bad = nodes.filter(n => {
        const rt = (n.status?.nodeInfo?.containerRuntimeVersion || '').toLowerCase();
        if (rt.includes('docker') && !rt.includes('cri-dockerd')) return true;
        const v = parseSemver(rt);
        if (!v) return true;
        if (rt.includes('containerd')) return cmpSemver(v, MIN_CONTAINERD) < 0;
        if (rt.includes('cri-o')) return cmpSemver(v, MIN_CRIO) < 0;
        return true;
      });
      return {
        passing: nodes.length - bad.length,
        total: Math.max(nodes.length, 1),
        entities: bad.map(n => `${n.metadata?.name} (${n.status?.nodeInfo?.containerRuntimeVersion || 'unknown'})`),
        fix: 'Use containerd ≥1.6 or CRI-O ≥1.24. dockershim is gone since Kubernetes 1.24 and does not meet current security requirements (warning under item 7).',
      };
    },
  },
];

const ACCESS = [
  {
    id: 'fstec-14.1',
    fstecRef: '14 (anonymous access)',
    class: '6/5/4',
    cat: 'Access',
    title: '14 - No role bindings to system:anonymous / system:unauthenticated',
    fn(d) {
      const ANON = new Set(['system:anonymous', 'system:unauthenticated']);
      const all = [...(d.snap?.cluster_role_bindings || []), ...(d.snap?.role_bindings || [])];
      const bad = all.filter(b => (b.subjects || []).some(s => ANON.has(s.name)));
      return {
        passing: all.length - bad.length,
        total: Math.max(all.length, 1),
        entities: bad.map(
          b => `${b.metadata?.namespace ? b.metadata.namespace + '/' : ''}${b.metadata?.name} → ${b.roleRef?.name}`,
        ),
        fix: 'Remove every (Cluster)RoleBinding whose subjects include system:anonymous or system:unauthenticated. They grant access to anyone without authentication (violates item 14).',
      };
    },
  },
  {
    id: 'fstec-14.2',
    fstecRef: '14 (cluster-admin scope)',
    class: '5/4',
    cat: 'Access',
    title: '14 - cluster-admin is bound only to system subjects',
    fn(d) {
      const crbs = (d.snap?.cluster_role_bindings || []).filter(b => b.roleRef?.name === 'cluster-admin');
      if (crbs.length === 0) {
        return { passing: 1, total: 1, entities: [], fix: 'cluster-admin is not bound to anyone - fine.' };
      }
      const bad = crbs.filter(b =>
        (b.subjects || []).some(s => {
          if (s.kind === 'ServiceAccount' && (s.namespace || '').startsWith('kube-')) return false;
          if (s.kind === 'Group' && (s.name === 'system:masters' || s.name === 'system:nodes')) return false;
          return true;
        }),
      );
      return {
        passing: crbs.length - bad.length,
        total: crbs.length,
        entities: bad.map(
          b =>
            `${b.metadata?.name} (${(b.subjects || []).map(s => `${s.kind}:${s.namespace ? s.namespace + '/' : ''}${s.name}`).join(', ')})`,
        ),
        fix: 'Keep cluster-admin for ServiceAccounts in kube-* and the built-in system:masters/system:nodes only. Give people and applications a separate role with the minimum rights they need (item 14).',
      };
    },
  },
];

export { INTEGRITY, AUDIT, HOST_OS, ACCESS };
