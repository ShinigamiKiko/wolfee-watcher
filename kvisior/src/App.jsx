import { startPageReads } from './data/pageReads.mjs';
import './styles/main.scss';
import { usePerms } from './context/PermissionsContext';

import { lazy, Suspense, useEffect } from 'react';
import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { ForensicOverviewProvider } from './pages/forensics/OverviewProvider';
import { Topbar } from './components/Topbar';
import { Sidebar } from './components/Sidebar';
import { ToastStack } from './components/Toast';
import { Modal } from './components/Modal';
import { RequireAuth } from './components/RequireAuth';
import { BridgeProvider } from './context/BridgeContext';
import { ScannerProvider } from './context/ScannerContext';
import { SensorProvider } from './context/SensorContext';
import { ClusterProvider, useClusters } from './context/ClusterContext';
import { ClusterBanner } from './components/ClusterPicker';
import { RouteErrorBoundary } from './components/ErrorBoundary';

import { Login } from './pages/Login';

const RELOAD_KEY = 'kvisior.chunk-reload';

const pageModules = [];
const page = (load, name) => {
  pageModules.push(load);
  return lazy(() =>
    load()
      .then(m => {
        try {
          sessionStorage.removeItem(RELOAD_KEY);
        } catch {}
        return { default: m[name] };
      })
      .catch(err => {
        try {
          if (!sessionStorage.getItem(RELOAD_KEY)) {
            sessionStorage.setItem(RELOAD_KEY, '1');
            window.location.reload();
            return new Promise(() => {});
          }
        } catch {}
        throw err;
      }),
  );
};

const Dashboard = page(() => import('./pages/Dashboard'), 'Dashboard');
const Violations = page(() => import('./pages/violations'), 'Violations');
const Compliance = page(() => import('./pages/compliance'), 'Compliance');
const VulnMgmt = page(() => import('./pages/vuln/VulnMgmt'), 'VulnMgmt');
const ConfigMgmt = page(() => import('./pages/ConfigMgmt'), 'ConfigMgmt');
const Risk = page(() => import('./pages/risk'), 'Risk');
const PolicyMgmt = page(() => import('./pages/PolicyMgmt'), 'PolicyMgmt');
const BlockPolicy = page(() => import('./pages/blockpolicy'), 'BlockPolicy');
const SystemHealth = page(() => import('./pages/SystemHealth'), 'SystemHealth');
const NetworkRuntime = page(() => import('./pages/network/NetworkPolicy'), 'NetworkRuntime');
const MyProfile = page(() => import('./pages/MyProfile'), 'MyProfile');
const Audit = page(() => import('./pages/audit'), 'Audit');
const AuditLogs = page(() => import('./pages/auditlogs'), 'AuditLogs');
const AlertLog = page(() => import('./pages/alertlog'), 'AlertLog');
const Alerts = page(() => import('./pages/alerts'), 'Alerts');
const Honeypot = page(() => import('./pages/honeypot'), 'Honeypot');
const SBOM = page(() => import('./pages/sbom'), 'SBOM');
const Forensics = page(() => import('./pages/forensics'), 'Forensics');
const Tracepoints = page(() => import('./pages/tracepoints'), 'Tracepoints');
const Syscalls = page(() => import('./pages/syscalls'), 'Syscalls');
const Lsm = page(() => import('./pages/lsm'), 'Lsm');
const RBAC = page(() => import('./pages/rbac'), 'RBAC');
const Settings = page(() => import('./pages/Settings'), 'Settings');

const initialPageReads = [
  '/api/policies',
  '/api/groups',
  '/api/tokens',
  '/audit/api/audit/current',
  '/api/acks',
  '/honey/api/honeypots',
  '/v1/violations?state=suppressed&limit=1000',
  '/anomaly/api/silents',
  '/anomaly/api/stats',
  '/anomaly/api/anomalies?limit=200',
  '/anomaly/api/anomalies?limit=500',
  '/api/alerts?since=0&limit=200',
  '/v1/posture?type=build',
  '/v1/posture?type=deploy',
  '/v1/forensic-watches',
  '/v1/audit/summary?hours=1&buckets=1',
  '/api/block-policies',
  '/api/block-policies/summary',
  '/audit/runs?tool=bench&limit=50',
  '/audit/runs?tool=hunter&limit=50',
  '/api/audit/rules',
  '/v1/audit/sources',
  '/api/audit/silences',
  '/v1/audit/events?hours=24&limit=200',
  '/anomaly/api/anomalies?since=0&limit=150',
];

function AuthedShell() {
  return (
    <ClusterProvider>
      <ClusteredShell />
    </ClusterProvider>
  );
}

function ClusteredShell() {
  const { me, role } = usePerms();
  const { current } = useClusters();
  useEffect(() => startPageReads(initialPageReads, {
    headers: { 'X-Cluster-ID': current },
  }, pageModules), [current, me?.id, role]);
  return (
    <BridgeProvider key={current}>
      <ForensicOverviewProvider>
        <ScannerProvider>
          <SensorProvider>
            <div className="layout">
              <Sidebar />
              <div className="shell-main">
                <Topbar />
                <ClusterBanner />
                <main className="main">
                  <RouteErrorBoundary>
                    <Suspense fallback={<div className="page-loading">LoadingвЂ¦</div>}>
                      <Routes>
                        <Route path="/" element={<Dashboard />} />
                        <Route path="/violations" element={<Violations />} />
                        <Route path="/compliance" element={<Compliance />} />
                        <Route path="/vulnmgmt" element={<VulnMgmt />} />
                        <Route path="/configmgmt" element={<ConfigMgmt />} />
                        <Route path="/risk" element={<Risk />} />
                        <Route path="/policymgmt" element={<PolicyMgmt />} />
                        <Route path="/block-policy" element={<BlockPolicy />} />
                        <Route path="/syshealth" element={<SystemHealth />} />
                        <Route path="/net-runtime" element={<NetworkRuntime />} />
                        <Route path="/alerts" element={<Alerts />} />
                        <Route path="/audit" element={<Audit />} />
                        <Route path="/auditlogs" element={<AuditLogs />} />
                        <Route path="/alertlog" element={<AlertLog />} />
                        <Route path="/honeypot" element={<Honeypot />} />
                        <Route path="/forensics" element={<Forensics />} />
                        <Route path="/syscalls" element={<Syscalls />} />
                        <Route path="/tracepoints" element={<Tracepoints />} />
                        <Route path="/lsm" element={<Lsm />} />
                        <Route path="/rbac" element={<RBAC />} />
                        <Route path="/sbom" element={<SBOM />} />
                        <Route path="/settings" element={<Settings />} />
                        <Route path="/profile" element={<MyProfile />} />
                        <Route path="*" element={<Navigate to="/" replace />} />
                      </Routes>
                    </Suspense>
                  </RouteErrorBoundary>
                </main>
              </div>
            </div>
            <ToastStack />
            <Modal />
          </SensorProvider>
        </ScannerProvider>
      </ForensicOverviewProvider>
    </BridgeProvider>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          path="*"
          element={
            <RequireAuth>
              <AuthedShell />
            </RequireAuth>
          }
        />
      </Routes>
    </BrowserRouter>
  );
}
