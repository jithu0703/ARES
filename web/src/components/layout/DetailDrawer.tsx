import React, { useEffect, useState } from 'react';
import { X, ShieldAlert, RotateCcw, AlertTriangle, FileDown, CheckCircle } from 'lucide-react';
import type { Incident, NetworkNode, Alert, ResponseAction } from '../../types/ares';
import { Badge, getStageCssVar } from '../common/Badge';
import { AttackPathSwimlane } from '../swimlane/AttackPathSwimlane';
import { formatActionVerb } from '../../store/aresStore';

interface DetailDrawerProps {
  incident: Incident | null;
  node: NetworkNode | null;
  alerts: Alert[];
  responseActions: ResponseAction[];
  attackEdges: any[];
  onClose: () => void;
  onRollback: (incidentId: string) => void;
  onMarkFalsePositive: (incidentId: string, note?: string) => void;
  onExportReport: (incidentId: string) => void;
  onApproveAction: (recordId: string) => void;
}

export const DetailDrawer: React.FC<DetailDrawerProps> = ({
  incident,
  node,
  alerts,
  responseActions,
  attackEdges,
  onClose,
  onRollback,
  onMarkFalsePositive,
  onExportReport,
  onApproveAction
}) => {
  const [showFpPrompt, setShowFpPrompt] = useState(false);
  const [fpNote, setFpNote] = useState('');

  // Close on Escape key
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [onClose]);

  if (!incident && !node) return null;

  const relevantAlerts = incident
    ? alerts.filter((a) => incident.correlatedAlertIds.includes(a.id))
    : node
    ? alerts.filter((a) => a.entities.host === node.hostname || a.entities.dstIp === node.ip)
    : [];

  const relevantActions = incident
    ? responseActions.filter((a) => a.incidentId === incident.id)
    : node
    ? responseActions.filter((a) => a.target.includes(node.hostname) || a.target.includes(node.id))
    : [];

  const relevantEdges = incident
    ? attackEdges.filter((e) => e.incidentId === incident.id)
    : node
    ? attackEdges.filter((e) => e.from.includes(node.id) || e.to.includes(node.id))
    : [];

  return (
    <>
      {/* Backdrop */}
      <div
        role="presentation"
        onClick={onClose}
        style={{
          position: 'fixed',
          inset: 0,
          backgroundColor: 'rgba(0, 0, 0, 0.45)',
          zIndex: 80,
          backdropFilter: 'none'
        }}
      />

      {/* Drawer Container */}
      <aside
        aria-label="Details panel"
        className="slide-over-drawer"
        style={{
          position: 'fixed',
          top: 0,
          right: 0,
          bottom: 0,
          width: 'var(--drawer-width)',
          maxWidth: '100vw',
          backgroundColor: 'var(--bg-panel)',
          borderLeft: '1px solid var(--line)',
          boxShadow: 'var(--shadow-drawer)',
          zIndex: 90,
          display: 'flex',
          flexDirection: 'column',
          overflow: 'hidden'
        }}
      >
        {/* Drawer Header */}
        <div
          style={{
            height: 'var(--topbar-height)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            padding: '0 var(--space-4)',
            borderBottom: '1px solid var(--line)',
            backgroundColor: 'var(--bg-raised)',
            flexShrink: 0
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <ShieldAlert size={16} color="var(--accent)" />
            <span style={{ fontSize: 'var(--font-md)', fontWeight: 500, color: 'var(--text)' }}>
              {incident ? `Incident ${incident.id}` : `Node ${node?.hostname}`}
            </span>
          </div>
          <button
            onClick={onClose}
            className="btn-ghost"
            style={{ padding: 'var(--space-1)', width: '28px', height: '28px' }}
            aria-label="Close details drawer"
          >
            <X size={16} />
          </button>
        </div>

        {/* Drawer Scrollable Body */}
        <div
          style={{
            flex: 1,
            overflowY: 'auto',
            padding: 'var(--space-4)',
            display: 'flex',
            flexDirection: 'column',
            gap: 'var(--space-5)'
          }}
        >
          {incident && (
            <>
              {/* Status and Risk Section */}
              <div
                style={{
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 'var(--space-3)',
                  paddingBottom: 'var(--space-4)',
                  borderBottom: '1px solid var(--line)'
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
                    <Badge label={incident.level} variant="severity" severity={incident.level} />
                    <Badge
                      label={formatFinalStatus(incident.finalStatus)}
                      variant="status"
                      status={incident.finalStatus}
                    />
                  </div>
                  <div style={{ fontSize: 'var(--font-sm)', color: 'var(--text-muted)' }}>
                    Target: <span className="mono" style={{ color: 'var(--text)' }}>{incident.target}</span>
                  </div>
                </div>

                {/* Thin risk bar */}
                <div>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      fontSize: 'var(--font-xs)',
                      marginBottom: '4px'
                    }}
                  >
                    <span style={{ color: 'var(--text-muted)' }}>Risk exposure</span>
                    <span className="mono" style={{ color: 'var(--text)', fontWeight: 500 }}>
                      {incident.riskScore.toFixed(1)} / 100
                    </span>
                  </div>
                  <div
                    style={{
                      height: '4px',
                      backgroundColor: 'var(--bg-raised)',
                      borderRadius: '2px',
                      overflow: 'hidden'
                    }}
                  >
                    <div
                      style={{
                        height: '100%',
                        width: `${Math.min(100, incident.riskScore)}%`,
                        backgroundColor:
                          incident.level === 'CRITICAL'
                            ? 'var(--sev-critical)'
                            : incident.level === 'HIGH'
                            ? 'var(--sev-high)'
                            : incident.level === 'MEDIUM'
                            ? 'var(--sev-medium)'
                            : 'var(--sev-low)'
                      }}
                    />
                  </div>
                </div>

                <p style={{ fontSize: 'var(--font-sm)', color: 'var(--text)' }}>
                  {incident.summary}
                </p>
              </div>

              {/* Kill-Chain Horizontal Stepper */}
              <div>
                <h3
                  style={{
                    fontSize: 'var(--font-xs)',
                    fontWeight: 500,
                    color: 'var(--text-muted)',
                    marginBottom: 'var(--space-2)'
                  }}
                >
                  Kill-chain stages
                </h3>
                <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-1)' }}>
                  {incident.stages.map((stg) => (
                    <span
                      key={stg}
                      style={{
                        display: 'inline-flex',
                        alignItems: 'center',
                        gap: '4px',
                        padding: '2px 8px',
                        borderRadius: 'var(--radius-control)',
                        backgroundColor: 'var(--bg-raised)',
                        fontSize: 'var(--font-xs)',
                        borderLeft: `3px solid var(${getStageCssVar(stg)})`,
                        color: 'var(--text)'
                      }}
                    >
                      {stg.toLowerCase().replace('_', ' ')}
                    </span>
                  ))}
                </div>
              </div>

              {/* Compact Attack Path Swimlane */}
              <div>
                <h3
                  style={{
                    fontSize: 'var(--font-xs)',
                    fontWeight: 500,
                    color: 'var(--text-muted)',
                    marginBottom: 'var(--space-2)'
                  }}
                >
                  Attack progression timeline
                </h3>
                <AttackPathSwimlane edges={relevantEdges} alerts={relevantAlerts} compact={true} />
              </div>

              {/* Autonomous Response Actions */}
              <div>
                <h3
                  style={{
                    fontSize: 'var(--font-xs)',
                    fontWeight: 500,
                    color: 'var(--text-muted)',
                    marginBottom: 'var(--space-2)'
                  }}
                >
                  Response actions taken
                </h3>
                {relevantActions.length === 0 ? (
                  <p style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
                    No automated responses triggered for this incident.
                  </p>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
                    {relevantActions.map((act) => (
                      <div
                        key={act.recordId}
                        style={{
                          backgroundColor: 'var(--bg-raised)',
                          border: '1px solid var(--line)',
                          borderRadius: 'var(--radius-control)',
                          padding: 'var(--space-2) var(--space-3)',
                          display: 'flex',
                          flexDirection: 'column',
                          gap: '4px'
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                          <span style={{ fontSize: 'var(--font-sm)', fontWeight: 500 }}>
                            {formatActionVerb(act.type)} on <span className="mono">{act.target}</span>
                          </span>
                          <Badge label={act.status.toLowerCase().replace('_', ' ')} variant="status" status={act.status} />
                        </div>
                        <p style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)', margin: 0 }}>
                          {act.detail}
                        </p>
                        {act.pending && (
                          <div style={{ marginTop: 'var(--space-1)' }}>
                            <button
                              onClick={() => onApproveAction(act.recordId)}
                              className="btn-primary"
                              style={{ height: '26px', fontSize: 'var(--font-xs)' }}
                            >
                              <CheckCircle size={13} />
                              <span>Run {formatActionVerb(act.type)}</span>
                            </button>
                          </div>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Correlated Alerts List */}
              <div>
                <h3
                  style={{
                    fontSize: 'var(--font-xs)',
                    fontWeight: 500,
                    color: 'var(--text-muted)',
                    marginBottom: 'var(--space-2)'
                  }}
                >
                  Correlated alerts ({relevantAlerts.length})
                </h3>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-2)' }}>
                  {relevantAlerts.map((alt) => (
                    <div
                      key={alt.id}
                      style={{
                        padding: 'var(--space-2) var(--space-3)',
                        backgroundColor: 'var(--bg-app)',
                        border: '1px solid var(--line)',
                        borderRadius: 'var(--radius-control)',
                        fontSize: 'var(--font-xs)',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: '2px'
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span className="mono" style={{ fontWeight: 500, color: 'var(--text)' }}>
                          {alt.ruleId}
                        </span>
                        <Badge label={alt.severity} variant="severity" severity={alt.severity} />
                      </div>
                      <span style={{ color: 'var(--text-muted)' }}>{alt.description}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Action Buttons: Rollback, Mark False Positive, Export */}
              <div
                style={{
                  borderTop: '1px solid var(--line)',
                  paddingTop: 'var(--space-4)',
                  display: 'flex',
                  flexDirection: 'column',
                  gap: 'var(--space-3)'
                }}
              >
                {showFpPrompt ? (
                  <div
                    style={{
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 'var(--space-2)',
                      padding: 'var(--space-3)',
                      backgroundColor: 'var(--bg-raised)',
                      borderRadius: 'var(--radius-control)',
                      border: '1px solid var(--line)'
                    }}
                  >
                    <label style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
                      Note for false positive suppression (optional):
                    </label>
                    <input
                      type="text"
                      placeholder="e.g. Authorized security vulnerability assessment"
                      value={fpNote}
                      onChange={(e) => setFpNote(e.target.value)}
                    />
                    <div style={{ display: 'flex', gap: 'var(--space-2)', justifyContent: 'flex-end' }}>
                      <button onClick={() => setShowFpPrompt(false)} className="btn-secondary" style={{ height: '28px' }}>
                        Cancel
                      </button>
                      <button
                        onClick={() => {
                          onMarkFalsePositive(incident.id, fpNote);
                          setShowFpPrompt(false);
                          setFpNote('');
                        }}
                        className="btn-danger"
                        style={{ height: '28px' }}
                      >
                        Confirm false positive
                      </button>
                    </div>
                  </div>
                ) : (
                  <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-2)' }}>
                    <button
                      onClick={() => onRollback(incident.id)}
                      className="btn-secondary"
                      title="Undo all responses and cancel pending actions"
                    >
                      <RotateCcw size={14} />
                      <span>Roll back response</span>
                    </button>
                    <button
                      onClick={() => setShowFpPrompt(true)}
                      className="btn-secondary"
                      title="Silence future alerts and undo actions"
                    >
                      <AlertTriangle size={14} />
                      <span>Mark false positive</span>
                    </button>
                    <button
                      onClick={() => onExportReport(incident.id)}
                      className="btn-secondary"
                      title="Compile incident into Markdown and HTML report"
                    >
                      <FileDown size={14} />
                      <span>Export report</span>
                    </button>
                  </div>
                )}
              </div>
            </>
          )}

          {/* Node details if opened from Network topology */}
          {node && !incident && (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <span className="mono" style={{ fontSize: 'var(--font-md)', fontWeight: 500 }}>
                  {node.hostname}
                </span>
                <Badge label={node.health} variant="severity" severity={node.health} />
              </div>

              <div
                style={{
                  display: 'grid',
                  gridTemplateColumns: '1fr 1fr',
                  gap: 'var(--space-2)',
                  fontSize: 'var(--font-sm)',
                  backgroundColor: 'var(--bg-raised)',
                  padding: 'var(--space-3)',
                  borderRadius: 'var(--radius-control)',
                  border: '1px solid var(--line)'
                }}
              >
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: 'var(--font-xs)', display: 'block' }}>
                    Type
                  </span>
                  <span>{node.type.toLowerCase().replace('_', ' ')}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: 'var(--font-xs)', display: 'block' }}>
                    Segment
                  </span>
                  <span>{node.segment.toLowerCase().replace('_', ' ')}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: 'var(--font-xs)', display: 'block' }}>
                    IP address
                  </span>
                  <span className="mono">{node.ip}</span>
                </div>
                <div>
                  <span style={{ color: 'var(--text-muted)', fontSize: 'var(--font-xs)', display: 'block' }}>
                    Risk score
                  </span>
                  <span className="mono">{node.riskScore.toFixed(1)}</span>
                </div>
              </div>

              {node.isolated && (
                <div
                  style={{
                    padding: 'var(--space-2) var(--space-3)',
                    backgroundColor: 'var(--sev-critical-tint)',
                    border: '1px solid var(--sev-critical)',
                    borderRadius: 'var(--radius-control)',
                    color: 'var(--sev-critical)',
                    fontSize: 'var(--font-xs)',
                    fontWeight: 500
                  }}
                >
                  Host is currently network isolated by autonomous response.
                </div>
              )}

              {/* Active attack steps involving this node */}
              <div>
                <h4 style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)', marginBottom: 'var(--space-2)' }}>
                  Attack steps involving node
                </h4>
                {relevantEdges.length === 0 ? (
                  <p style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
                    No attack paths currently pass through this node.
                  </p>
                ) : (
                  <AttackPathSwimlane edges={relevantEdges} compact={true} />
                )}
              </div>
            </div>
          )}
        </div>
      </aside>

      <style>{`
        @media (max-width: 760px) {
          .slide-over-drawer {
            width: 100vw !important;
            border-left: none !important;
          }
        }
      `}</style>
    </>
  );
};

function formatFinalStatus(status: string): string {
  switch (status) {
    case 'FALSE_POSITIVE':
      return 'False positive';
    case 'ATTENTION_REQUIRED':
      return 'Attention required';
    case 'AWAITING_APPROVAL':
      return 'Waiting for approval';
    case 'CONTAINED':
      return 'Contained';
    case 'ROLLED_BACK':
      return 'Rolled back';
    case 'OPEN':
      return 'Open';
    case 'CLOSED':
      return 'Closed';
    default:
      return status.toLowerCase();
  }
}
