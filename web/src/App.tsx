import { useState, useEffect } from 'react';
import { useAresState, useAresActions } from './store/useAresStore';
import { NavRail, type ActiveTab } from './components/layout/NavRail';
import { TopBar } from './components/layout/TopBar';
import { DetailDrawer } from './components/layout/DetailDrawer';
import { Toast } from './components/common/Toast';
import { NetworkView } from './components/views/NetworkView';
import { AlertsView } from './components/views/AlertsView';
import { IncidentsView } from './components/views/IncidentsView';
import { ResponseView } from './components/views/ResponseView';
import { AttackPathsView } from './components/views/AttackPathsView';
import type { Incident, NetworkNode } from './types/ares';

export function App() {
  const state = useAresState();
  const actions = useAresActions();

  const [activeTab, setActiveTab] = useState<ActiveTab>('network');
  const [selectedIncident, setSelectedIncident] = useState<Incident | null>(null);
  const [selectedNode, setSelectedNode] = useState<NetworkNode | null>(null);

  // Synchronize system dark/light theme on mount
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', state.theme);
  }, [state.theme]);

  // Telemetry counts
  const pendingApprovalsCount = state.responseActions.filter((a) => a.pending).length;
  const openCriticalIncidentsCount = state.incidents.filter((i) => i.open && i.level === 'CRITICAL').length;
  const highRiskAssetsCount = state.assetRisks.filter((a) => a.score >= 70).length;

  const handleOpenIncident = (incident: Incident) => {
    setSelectedNode(null);
    setSelectedIncident(incident);
  };

  const handleOpenNode = (node: NetworkNode) => {
    setSelectedIncident(null);
    setSelectedNode(node);
  };

  const handleCloseDrawer = () => {
    setSelectedIncident(null);
    setSelectedNode(null);
  };

  const toggleTheme = () => {
    const nextTheme = state.theme === 'dark' ? 'light' : 'dark';
    actions.setTheme(nextTheme);
  };

  return (
    <div
      style={{
        display: 'flex',
        width: '100vw',
        height: '100vh',
        overflow: 'hidden',
        backgroundColor: 'var(--bg-app)'
      }}
    >
      {/* 1. Left Nav Rail (Transforms to bottom bar on mobile < 760px) */}
      <NavRail
        activeTab={activeTab}
        onSelectTab={(tab) => {
          setActiveTab(tab);
          if (tab === 'alerts') {
            actions.markAlertsSeen();
          }
        }}
        pendingApprovalsCount={pendingApprovalsCount}
        openCriticalIncidentsCount={openCriticalIncidentsCount}
      />

      {/* 2. Main Application Workspace */}
      <div
        style={{
          flex: 1,
          display: 'flex',
          flexDirection: 'column',
          height: '100%',
          overflow: 'hidden',
          position: 'relative'
        }}
      >
        {/* Top Operational Telemetry Bar */}
        <TopBar
          activeTab={activeTab}
          onNavigate={(tab) => setActiveTab(tab)}
          alertsCount={state.alertsSeen}
          incidentsCount={state.incidentsSeen}
          highRiskAssetsCount={highRiskAssetsCount}
          pendingApprovalsCount={pendingApprovalsCount}
          lastUpdated={state.lastUpdated}
          connectionState={state.connectionState}
          theme={state.theme}
          onToggleTheme={toggleTheme}
          onSimulateAlert={actions.simulateIncomingAlert}
        />

        {/* Dynamic Viewport (No page-level scroll; tables scroll inside themselves) */}
        <main
          role="main"
          style={{
            flex: 1,
            height: 'calc(100% - var(--topbar-height))',
            overflow: 'hidden',
            position: 'relative'
          }}
        >
          {activeTab === 'network' && (
            <NetworkView
              nodes={state.nodes}
              externalAddresses={state.externalAddresses}
              physicalLinks={state.physicalLinks}
              attackEdges={state.attackEdges}
              onSelectNode={handleOpenNode}
            />
          )}

          {activeTab === 'alerts' && (
            <AlertsView alerts={state.alerts} onMarkSeen={actions.markAlertsSeen} />
          )}

          {activeTab === 'incidents' && (
            <IncidentsView
              incidents={state.incidents}
              assetRisks={state.assetRisks}
              selectedIncidentId={selectedIncident?.id || null}
              onSelectIncident={handleOpenIncident}
            />
          )}

          {activeTab === 'response' && (
            <ResponseView
              actions={state.responseActions}
              auditRecords={state.auditRecords}
              onApprove={actions.approveAction}
              onReject={actions.rejectAction}
            />
          )}

          {activeTab === 'attack-paths' && (
            <AttackPathsView
              attackEdges={state.attackEdges}
              incidents={state.incidents}
              alerts={state.alerts}
            />
          )}
        </main>
      </div>

      {/* 3. Slide-Over Inspector Drawer */}
      <DetailDrawer
        incident={selectedIncident}
        node={selectedNode}
        alerts={state.alerts}
        responseActions={state.responseActions}
        attackEdges={state.attackEdges}
        onClose={handleCloseDrawer}
        onRollback={actions.rollbackIncident}
        onMarkFalsePositive={actions.markFalsePositive}
        onExportReport={actions.exportReport}
        onApproveAction={actions.approveAction}
      />

      {/* 4. Non-intrusive Feedback Toast */}
      {actions.toast && (
        <Toast
          message={actions.toast.message}
          success={actions.toast.success}
          onDismiss={actions.clearToast}
        />
      )}
    </div>
  );
}

export default App;
