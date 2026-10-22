import React from 'react';
import { Network, Bell, ShieldAlert, CheckSquare, GitFork } from 'lucide-react';

export type ActiveTab = 'network' | 'alerts' | 'incidents' | 'response' | 'attack-paths';

interface NavRailProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  pendingApprovalsCount: number;
  openCriticalIncidentsCount: number;
}

export const NavRail: React.FC<NavRailProps> = ({
  activeTab,
  onSelectTab,
  pendingApprovalsCount,
  openCriticalIncidentsCount
}) => {
  const navItems = [
    {
      id: 'network' as ActiveTab,
      label: 'Network',
      icon: Network
    },
    {
      id: 'alerts' as ActiveTab,
      label: 'Alerts',
      icon: Bell
      // Alerts gets NO badge per specification
    },
    {
      id: 'incidents' as ActiveTab,
      label: 'Incidents',
      icon: ShieldAlert,
      badge: openCriticalIncidentsCount > 0 ? openCriticalIncidentsCount : undefined,
      badgeColor: 'var(--sev-critical)',
      badgeBg: 'var(--sev-critical-tint)'
    },
    {
      id: 'response' as ActiveTab,
      label: 'Response',
      icon: CheckSquare,
      badge: pendingApprovalsCount > 0 ? pendingApprovalsCount : undefined,
      badgeColor: 'var(--sev-medium)',
      badgeBg: 'var(--sev-medium-tint)'
    },
    {
      id: 'attack-paths' as ActiveTab,
      label: 'Attack paths',
      icon: GitFork
    }
  ];

  return (
    <>
      {/* Desktop Left Rail */}
      <nav
        className="nav-rail-desktop"
        aria-label="Main navigation"
        style={{
          width: 'var(--rail-width)',
          height: '100%',
          backgroundColor: 'var(--bg-app)',
          borderRight: '1px solid var(--line)',
          display: 'flex',
          flexDirection: 'column',
          flexShrink: 0
        }}
      >
        {/* Brand Wordmark */}
        <div
          style={{
            height: 'var(--topbar-height)',
            display: 'flex',
            alignItems: 'center',
            padding: '0 var(--space-4)',
            borderBottom: '1px solid var(--line)'
          }}
        >
          <span
            style={{
              fontSize: 'var(--font-md)',
              fontWeight: 500,
              letterSpacing: '0.04em',
              color: 'var(--brand-red)',
              marginRight: 'var(--space-2)'
            }}
          >
            ARES
          </span>
          <span
            style={{
              fontSize: 'var(--font-xs)',
              color: 'var(--text-muted)',
              whiteSpace: 'nowrap'
            }}
          >
            Security console
          </span>
        </div>

        {/* Navigation Items */}
        <div
          style={{
            display: 'flex',
            flexDirection: 'column',
            gap: '2px',
            padding: 'var(--space-2)'
          }}
        >
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;

            return (
              <button
                key={item.id}
                onClick={() => onSelectTab(item.id)}
                aria-current={isActive ? 'page' : undefined}
                style={{
                  width: '100%',
                  height: '36px',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'flex-start',
                  padding: '0 var(--space-3)',
                  backgroundColor: isActive ? 'var(--accent-subtle)' : 'transparent',
                  color: isActive ? 'var(--accent)' : 'var(--text)',
                  border: 'none',
                  borderRadius: 'var(--radius-control)',
                  fontSize: 'var(--font-sm)',
                  fontWeight: isActive ? 500 : 400,
                  cursor: 'pointer',
                  textAlign: 'left'
                }}
              >
                <Icon size={16} style={{ marginRight: 'var(--space-3)', flexShrink: 0 }} />
                <span style={{ flex: 1 }}>{item.label}</span>
                {item.badge !== undefined && (
                  <span
                    style={{
                      fontSize: 'var(--font-xs)',
                      fontWeight: 500,
                      padding: '1px 6px',
                      borderRadius: 'var(--radius-control)',
                      color: item.badgeColor,
                      backgroundColor: item.badgeBg,
                      fontFamily: 'var(--font-mono)'
                    }}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </nav>

      {/* Mobile Bottom Tab Bar (shown below 760px via CSS) */}
      <nav
        className="nav-bar-mobile"
        aria-label="Mobile navigation"
        style={{
          display: 'none', // Controlled by media query
          position: 'fixed',
          bottom: 0,
          left: 0,
          right: 0,
          height: '48px',
          backgroundColor: 'var(--bg-panel)',
          borderTop: '1px solid var(--line)',
          zIndex: 100,
          justifyContent: 'space-around',
          alignItems: 'center'
        }}
      >
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeTab === item.id;

          return (
            <button
              key={item.id}
              onClick={() => onSelectTab(item.id)}
              aria-current={isActive ? 'page' : undefined}
              style={{
                flex: 1,
                height: '100%',
                display: 'flex',
                flexDirection: 'column',
                alignItems: 'center',
                justifyContent: 'center',
                gap: '2px',
                padding: '4px',
                border: 'none',
                background: isActive ? 'var(--bg-raised)' : 'transparent',
                color: isActive ? 'var(--accent)' : 'var(--text-muted)',
                fontSize: '10px'
              }}
            >
              <div style={{ position: 'relative' }}>
                <Icon size={16} />
                {item.badge !== undefined && (
                  <span
                    style={{
                      position: 'absolute',
                      top: '-4px',
                      right: '-8px',
                      fontSize: '9px',
                      padding: '0 4px',
                      borderRadius: 'var(--radius-control)',
                      color: item.badgeColor,
                      backgroundColor: item.badgeBg
                    }}
                  >
                    {item.badge}
                  </span>
                )}
              </div>
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      <style>{`
        @media (max-width: 760px) {
          .nav-rail-desktop {
            display: none !important;
          }
          .nav-bar-mobile {
            display: flex !important;
          }
        }
      `}</style>
    </>
  );
};
