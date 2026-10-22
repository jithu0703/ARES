import React from 'react';
import { Sun, Moon, Radio, Zap } from 'lucide-react';
import type { ActiveTab } from './NavRail';

interface TopBarProps {
  activeTab: ActiveTab;
  onNavigate: (tab: ActiveTab) => void;
  alertsCount: number;
  incidentsCount: number;
  highRiskAssetsCount: number;
  pendingApprovalsCount: number;
  lastUpdated: number;
  connectionState: 'live' | 'reconnecting';
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onSimulateAlert: () => void;
}

export const TopBar: React.FC<TopBarProps> = ({
  activeTab,
  onNavigate,
  alertsCount,
  incidentsCount,
  highRiskAssetsCount,
  pendingApprovalsCount,
  lastUpdated,
  connectionState,
  theme,
  onToggleTheme,
  onSimulateAlert
}) => {
  const getTabTitle = (tab: ActiveTab): string => {
    switch (tab) {
      case 'network':
        return 'Network topology';
      case 'alerts':
        return 'Alerts feed';
      case 'incidents':
        return 'Incidents & asset risk';
      case 'response':
        return 'Response & audit';
      case 'attack-paths':
        return 'Attack paths timeline';
    }
  };

  const formattedTime = new Date(lastUpdated).toLocaleTimeString([], {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit'
  });

  return (
    <header
      role="banner"
      style={{
        height: 'var(--topbar-height)',
        backgroundColor: 'var(--bg-panel)',
        borderBottom: '1px solid var(--line)',
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        padding: '0 var(--space-4)',
        gap: 'var(--space-4)',
        flexShrink: 0,
        zIndex: 10
      }}
    >
      {/* Left: View title */}
      <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
        <h1
          style={{
            fontSize: 'var(--font-md)',
            fontWeight: 500,
            color: 'var(--text)',
            margin: 0
          }}
        >
          {getTabTitle(activeTab)}
        </h1>
      </div>

      {/* Right: Operational Sentence, Figures, Status & Theme */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 'var(--space-4)',
          overflow: 'hidden'
        }}
      >
        {/* Actionable state sentence (Clickable -> goes to Response) */}
        {pendingApprovalsCount > 0 ? (
          <button
            onClick={() => onNavigate('response')}
            className="btn-ghost"
            style={{
              height: '28px',
              padding: '0 var(--space-2)',
              fontSize: 'var(--font-xs)',
              color: 'var(--sev-medium)',
              backgroundColor: 'var(--sev-medium-tint)',
              borderRadius: 'var(--radius-control)',
              cursor: 'pointer',
              whiteSpace: 'nowrap'
            }}
            title="Click to view pending responses"
          >
            {pendingApprovalsCount} {pendingApprovalsCount === 1 ? 'action waiting for approval' : 'actions waiting for approval'}
          </button>
        ) : (
          <span
            style={{
              fontSize: 'var(--font-xs)',
              color: 'var(--text-muted)',
              whiteSpace: 'nowrap'
            }}
          >
            All actions executed
          </span>
        )}

        {/* Key figures strip */}
        <div
          className="telemetry-strip"
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 'var(--space-3)',
            fontSize: 'var(--font-xs)',
            color: 'var(--text-muted)',
            borderLeft: '1px solid var(--line)',
            paddingLeft: 'var(--space-3)'
          }}
        >
          <span>
            Alerts <span className="mono" style={{ color: 'var(--text)' }}>{alertsCount}</span>
          </span>
          <span>
            Incidents <span className="mono" style={{ color: 'var(--text)' }}>{incidentsCount}</span>
          </span>
          <span>
            High-risk assets <span className="mono" style={{ color: 'var(--text)' }}>{highRiskAssetsCount}</span>
          </span>
        </div>

        {/* Live status heartbeat and updated time */}
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            gap: 'var(--space-2)',
            fontSize: 'var(--font-xs)',
            color: 'var(--text-muted)',
            borderLeft: '1px solid var(--line)',
            paddingLeft: 'var(--space-3)'
          }}
        >
          <span
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
              color: connectionState === 'live' ? 'var(--sev-low)' : 'var(--sev-medium)'
            }}
          >
            <Radio size={12} />
            <span style={{ textTransform: 'capitalize' }}>{connectionState}</span>
          </span>
          <span className="mono">Updated {formattedTime}</span>
        </div>

        {/* Simulation trigger */}
        <button
          onClick={onSimulateAlert}
          className="btn-secondary"
          style={{
            height: '28px',
            fontSize: 'var(--font-xs)',
            padding: '0 var(--space-2)'
          }}
          title="Simulate an incoming intrusion alert"
        >
          <Zap size={13} />
          <span>Simulate</span>
        </button>

        {/* Theme toggle */}
        <button
          onClick={onToggleTheme}
          className="btn-ghost"
          style={{
            height: '28px',
            width: '28px',
            padding: 0
          }}
          aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
          title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
        >
          {theme === 'dark' ? <Sun size={15} /> : <Moon size={15} />}
        </button>
      </div>

      <style>{`
        @media (max-width: 900px) {
          .telemetry-strip {
            display: none !important;
          }
        }
      `}</style>
    </header>
  );
};
