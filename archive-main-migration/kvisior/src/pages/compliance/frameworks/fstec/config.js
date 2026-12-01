import { appPods, podContainers } from '../workloads';

const CONFIG = [
  {
    id: 'fstec-11.1',
    fstecRef: '11',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - No privileged containers',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => podContainers(p).some(c => c.securityContext?.privileged === true));
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: "Set securityContext.privileged=false. A privileged container has full access to the host's devices (violates item 11).",
      };
    },
  },
  {
    id: 'fstec-11.2',
    fstecRef: '11 (peripheral devices)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - /dev, /proc and /sys are not mounted from the host',
    fn(d) {
      const pods = appPods(d);
      const DANGEROUS = ['/dev', '/proc', '/sys'];
      const bad = pods.filter(p =>
        (p.spec?.volumes || []).some(v => v.hostPath && DANGEROUS.some(d => v.hostPath.path?.startsWith(d))),
      );
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: "Remove hostPath mounts of /dev/*, /proc/* and /sys/*. They give the container access to the host's peripheral and block devices.",
      };
    },
  },
  {
    id: 'fstec-11.3',
    fstecRef: '11 (hostPath)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - hostPath volumes are kept to a minimum',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => (p.spec?.volumes || []).some(v => v.hostPath));
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'hostPath volumes give a container direct access to the host filesystem. Use emptyDir, a PVC or a ConfigMap instead.',
      };
    },
  },
  {
    id: 'fstec-11.4',
    fstecRef: '11 (resource limits)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - Memory limits are set (resources.limits.memory)',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => podContainers(p).some(c => !c.resources?.limits?.memory));
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: "Set resources.limits.memory on every container. Without a limit a container can exhaust the host's RAM (violates item 11).",
      };
    },
  },
  {
    id: 'fstec-11.5',
    fstecRef: '11 (resource limits)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - CPU limits are set (resources.limits.cpu)',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => podContainers(p).some(c => !c.resources?.limits?.cpu));
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set resources.limits.cpu on every container to bound I/O and compute usage.',
      };
    },
  },
  {
    id: 'fstec-11.6',
    fstecRef: '11 (read-only rootfs)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - Root filesystem is mounted read-only',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => podContainers(p).some(c => c.securityContext?.readOnlyRootFilesystem !== true));
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Item 11 requires readOnlyRootFilesystem=true. Write to an emptyDir or a PVC when the container needs to write.',
      };
    },
  },
  {
    id: 'fstec-11.7',
    fstecRef: '15.3 / 11 (no root)',
    class: '4',
    cat: 'Configuration',
    title: '15.3 - Containers do not run as root (class 4)',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => {
        const spec = p.spec || {};
        if (spec.securityContext?.runAsNonRoot === true) return false;
        if (spec.securityContext?.runAsUser > 0) return false;
        return podContainers(p).some(
          c => c.securityContext?.runAsNonRoot !== true && !(c.securityContext?.runAsUser > 0),
        );
      });
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'For protection class 4 (item 15.3) a container must not run processes with administrator rights. Set runAsNonRoot=true or runAsUser>0.',
      };
    },
  },
  {
    id: 'fstec-11.8',
    fstecRef: '11 (privilege escalation)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - Privilege escalation is disabled',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => podContainers(p).some(c => c.securityContext?.allowPrivilegeEscalation !== false));
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set allowPrivilegeEscalation=false so the container cannot gain extra privileges through setuid.',
      };
    },
  },
  {
    id: 'fstec-11.9',
    fstecRef: '11 (capabilities)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - All Linux capabilities are dropped by default (drop: ALL)',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p =>
        podContainers(p).some(c => {
          const drop = c.securityContext?.capabilities?.drop || [];
          return !drop.some(x => String(x).toUpperCase() === 'ALL');
        }),
      );
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set securityContext.capabilities.drop=["ALL"] and add=[…] only what is needed. Minimal capabilities are an item 11 measure.',
      };
    },
  },
  {
    id: 'fstec-11.10',
    fstecRef: '11 (seccomp)',
    class: '5/4',
    cat: 'Configuration',
    title: '11 - seccompProfile is set (RuntimeDefault at least)',
    fn(d) {
      const pods = appPods(d);
      const ok = type => type === 'RuntimeDefault' || type === 'Localhost';
      const bad = pods.filter(p => {
        const podType = p.spec?.securityContext?.seccompProfile?.type;
        if (ok(podType)) return false;
        return podContainers(p).some(c => !ok(c.securityContext?.seccompProfile?.type));
      });
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set securityContext.seccompProfile.type=RuntimeDefault on the pod or on every container. Without seccomp no syscalls are filtered.',
      };
    },
  },
  {
    id: 'fstec-11.11',
    fstecRef: '11 (shareProcessNamespace)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - shareProcessNamespace is disabled',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => p.spec?.shareProcessNamespace === true);
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: "Remove spec.shareProcessNamespace=true. It lets containers of one pod see each other's processes, which breaks item 11 isolation.",
      };
    },
  },
  {
    id: 'fstec-11.12',
    fstecRef: '11 (SA token)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - automountServiceAccountToken=false on pods that do not call the API',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => {
        if (p.spec?.automountServiceAccountToken === false) return false;
        const sa = p.spec?.serviceAccountName;
        if (sa && sa !== 'default') return false;
        return true;
      });
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Set automountServiceAccountToken=false on pods that never call kube-apiserver, otherwise the ServiceAccount token sits in /var/run/secrets/kubernetes.io.',
      };
    },
  },
  {
    id: 'fstec-11.13',
    fstecRef: '11 (docker.sock)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - /var/run/docker.sock is not mounted from the host',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p =>
        (p.spec?.volumes || []).some(v => {
          const path = v.hostPath?.path || '';
          return path.includes('docker.sock') || path === '/var/run/docker.sock';
        }),
      );
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Remove the hostPath for /var/run/docker.sock. Access to the docker daemon equals root on the host, a direct violation of item 11.',
      };
    },
  },
  {
    id: 'fstec-11.14',
    fstecRef: '11 (CRI socket)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - containerd/CRI-O socket is not mounted from the host',
    fn(d) {
      const SOCKETS = ['containerd.sock', 'crio.sock', 'cri-dockerd.sock', '/run/containerd', '/run/crio'];
      const pods = appPods(d);
      const bad = pods.filter(p =>
        (p.spec?.volumes || []).some(v => {
          const path = v.hostPath?.path || '';
          return SOCKETS.some(s => path.includes(s));
        }),
      );
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Remove hostPath mounts of containerd.sock, crio.sock and cri-dockerd.sock. A container that reaches the runtime socket is root on the host.',
      };
    },
  },
  {
    id: 'fstec-11.15',
    fstecRef: '11 (resources.requests)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - CPU and memory requests are set',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p =>
        podContainers(p).some(c => !c.resources?.requests?.memory || !c.resources?.requests?.cpu),
      );
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: "Set resources.requests.cpu and resources.requests.memory. Without them the scheduler ignores the pod's real needs and its QoS class is BestEffort.",
      };
    },
  },
  {
    id: 'fstec-11.16',
    fstecRef: '11 (mandatory access control)',
    class: '5/4',
    cat: 'Configuration',
    title: '11 - An AppArmor or SELinux profile is set',
    fn(d) {
      const isMacSet = sc => {
        if (!sc) return false;
        if (sc.seLinuxOptions && Object.keys(sc.seLinuxOptions).length > 0) return true;
        const aa = sc.appArmorProfile?.type;
        return aa === 'RuntimeDefault' || aa === 'Localhost';
      };
      const pods = appPods(d);
      const bad = pods.filter(p => {
        if (isMacSet(p.spec?.securityContext)) return false;
        const annotations = p.metadata?.annotations || {};
        return podContainers(p).some(c => {
          if (isMacSet(c.securityContext)) return false;
          const a = annotations[`container.apparmor.security.beta.kubernetes.io/${c.name}`] || '';
          if (a === 'runtime/default' || a.startsWith('localhost/')) return false;
          return true;
        });
      });
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Enable AppArmor (securityContext.appArmorProfile.type=RuntimeDefault or the container.apparmor.security.beta.kubernetes.io/<container>=runtime/default annotation) or seLinuxOptions. Without MAC, software rights rest on DAC alone, which does not satisfy item 11.',
      };
    },
  },
  {
    id: 'fstec-11.17',
    fstecRef: '11 (hostPort)',
    class: '6/5/4',
    cat: 'Configuration',
    title: '11 - hostPort is not used',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p =>
        podContainers(p).some(c => (c.ports || []).some(port => port.hostPort && port.hostPort > 0)),
      );
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: 'Remove ports[].hostPort and use a Service or an Ingress. hostPort breaks network isolation and ties the pod to specific nodes.',
      };
    },
  },
  {
    id: 'fstec-11.18',
    fstecRef: '11 (emptyDir.sizeLimit)',
    class: '5/4',
    cat: 'Configuration',
    title: '11 - Every emptyDir has a sizeLimit',
    fn(d) {
      const pods = appPods(d);
      const bad = pods.filter(p => (p.spec?.volumes || []).some(v => v.emptyDir && !v.emptyDir.sizeLimit));
      return {
        passing: pods.length - bad.length,
        total: Math.max(pods.length, 1),
        entities: bad.map(p => `${p.metadata?.namespace}/${p.metadata?.name}`).filter(Boolean),
        fix: "Set volumes[].emptyDir.sizeLimit. Without it a pod can fill the node's disk and take kubelet down (DoS on the infrastructure layer).",
      };
    },
  },
];

export { CONFIG };
