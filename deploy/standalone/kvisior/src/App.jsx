import { startPageReads } from './data/pageReads.mjs';
import './styles/main.scss';
import { usePerms } from './context/PermissionsContext';
import { lazy, Suspense, useEffect } from 'react';

import { BrowserRouter, Routes, Route, Navigate } from 'react-router-dom';
import { Topbar } from './components/Topbar';
import { Sidebar } from './components/Sidebar';
import { ToastStack } from './components/Toast';
import { Modal } from './components/Modal';
import { RequireAuth } from './components/RequireAuth';
import { BridgeProvider } from './context/BridgeContext';
import { ScannerProvider } from './context/ScannerContext';
import { SensorProvider } from './context/SensorContext';

import { Login }         from './pages/Login';
import { startForensicsPrefetch } from './pages/forensics/prefetch.mjs';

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
const SystemHealth = page(() => import('./pages/SystemHealth'), 'SystemHealth');
const NetworkRuntime = page(() => import('./pages/network/NetworkPolicy'), 'NetworkRuntime');
const MyProfile = page(() => import('./pages/MyProfile'), 'MyProfile');
const Audit = page(() => import('./pages/audit'), 'Audit');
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
  '/anomaly/api/stats',
  '/anomaly/api/anomalies?latest=200',
  '/anomaly/api/network-graph',
  '/honey/api/honeypots',
  '/api/policies',
  '/api/acks',
  '/anomaly/api/silents',
  '/audit/api/audit/current',
  '/scanner/results',
];

function AuthedShell() {
  const { me, role } = usePerms();
  useEffect(() => startForensicsPrefetch(), []);
  useEffect(() => startPageReads(initialPageReads, {}, pageModules), [me?.id, role]);

  return (
    <BridgeProvider>
      <ScannerProvider>
        <SensorProvider>
          <Topbar />
          <div className="layout">
            <Sidebar />
            <main className="main">
              <Suspense fallback={<div>Loading…</div>}>
              <Routes>
                <Route path="/"            element={<Dashboard />} />
                <Route path="/violations"  element={<Violations />} />
                <Route path="/compliance"  element={<Compliance />} />
                <Route path="/vulnmgmt"    element={<VulnMgmt />} />
                <Route path="/configmgmt"  element={<ConfigMgmt />} />
                <Route path="/risk"        element={<Risk />} />
                <Route path="/policymgmt"  element={<PolicyMgmt />} />
                <Route path="/syshealth"   element={<SystemHealth />} />
                <Route path="/net-runtime" element={<NetworkRuntime />} />
                <Route path="/alerts"      element={<Alerts />} />
                <Route path="/audit"       element={<Audit />} />
                <Route path="/honeypot"    element={<Honeypot />} />
                <Route path="/forensics"   element={<Forensics />} />
                <Route path="/syscalls"    element={<Syscalls />} />
                <Route path="/tracepoints" element={<Tracepoints />} />
                <Route path="/lsm"         element={<Lsm />} />
                <Route path="/rbac"        element={<RBAC />} />
                <Route path="/sbom"        element={<SBOM />} />
                <Route path="/settings"    element={<Settings />} />
                <Route path="/profile"     element={<MyProfile />} />
                <Route path="*"            element={<Navigate to="/" replace />} />
              </Routes>
              </Suspense>
            </main>
          </div>
          <ToastStack />
          <Modal />
        </SensorProvider>
      </ScannerProvider>
    </BridgeProvider>
  );
}

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route path="*" element={<RequireAuth><AuthedShell /></RequireAuth>} />
      </Routes>
    </BrowserRouter>
  );
}
