import React, { useState } from 'react';
import { CheckCircle2, XCircle } from 'lucide-react';
import type { ResponseAction, AuditRecord } from '../../types/ares';
import { Badge } from '../common/Badge';
import { Modal } from '../common/Modal';
import { formatActionVerb } from '../../store/aresStore';

interface ResponseViewProps {
  actions: ResponseAction[];
  auditRecords: AuditRecord[];
  onApprove: (recordId: string) => void;
  onReject: (recordId: string) => void;
}

export const ResponseView: React.FC<ResponseViewProps> = ({
  actions,
  auditRecords,
  onApprove,
  onReject
}) => {
  const pendingActions = actions.filter((a) => a.pending);

  const [confirmModal, setConfirmModal] = useState<{
    action: ResponseAction;
    type: 'approve' | 'reject';
  } | null>(null);

  const handleConfirmExecute = () => {
    if (!confirmModal) return;
    if (confirmModal.type === 'approve') {
      onApprove(confirmModal.action.recordId);
    } else {
      onReject(confirmModal.action.recordId);
    }
    setConfirmModal(null);
  };

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        width: '100%',
        height: '100%',
        backgroundColor: 'var(--bg-app)',
        overflowY: 'auto'
      }}
    >
      {/* 1. Waiting for Approval Section */}
      <section
        style={{
          padding: 'var(--space-4)',
          borderBottom: '1px solid var(--line)',
          backgroundColor: 'var(--bg-panel)'
        }}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            marginBottom: 'var(--space-3)'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <h2 style={{ fontSize: 'var(--font-sm)', fontWeight: 500, color: 'var(--text)' }}>
              Waiting for approval ({pendingActions.length})
            </h2>
            {pendingActions.length > 0 && (
              <span
                style={{
                  fontSize: 'var(--font-xs)',
                  color: 'var(--sev-medium)',
                  backgroundColor: 'var(--sev-medium-tint)',
                  padding: '1px 6px',
                  borderRadius: 'var(--radius-control)',
                  fontWeight: 500
                }}
              >
                Requires human sign-off
              </span>
            )}
          </div>
          <span style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
            High-criticality assets held per governance policy
          </span>
        </div>

        {pendingActions.length === 0 ? (
          <div
            style={{
              padding: 'var(--space-4)',
              backgroundColor: 'var(--bg-app)',
              border: '1px solid var(--line)',
              borderRadius: 'var(--radius-control)',
              color: 'var(--text-muted)',
              fontSize: 'var(--font-sm)',
              textAlign: 'center'
            }}
          >
            No actions waiting for approval. Autonomous policy actions are executing automatically.
          </div>
        ) : (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: 'repeat(auto-fit, minmax(360px, 1fr))',
              gap: 'var(--space-3)'
            }}
          >
            {pendingActions.map((act) => {
              const verb = formatActionVerb(act.type);
              const timeStr = new Date(act.timestamp).toLocaleTimeString([], {
                hour: '2-digit',
                minute: '2-digit'
              });

              return (
                <div
                  key={act.recordId}
                  style={{
                    backgroundColor: 'var(--bg-app)',
                    border: '1px solid var(--line)',
                    borderLeft: '3px solid var(--sev-medium)',
                    borderRadius: 'var(--radius-control)',
                    padding: 'var(--space-3)',
                    display: 'flex',
                    flexDirection: 'column',
                    justifyContent: 'space-between',
                    gap: 'var(--space-3)'
                  }}
                >
                  <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                      <span style={{ fontSize: 'var(--font-sm)', fontWeight: 500, color: 'var(--text)' }}>
                        {verb} on <span className="mono">{act.target}</span>
                      </span>
                      <span className="mono" style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
                        {timeStr}
                      </span>
                    </div>

                    <div style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
                      Incident: <span className="mono" style={{ color: 'var(--text)' }}>{act.incidentId}</span>
                      {act.policyId && <span> ({act.policyId})</span>}
                    </div>

                    <p style={{ fontSize: 'var(--font-xs)', color: 'var(--text)', margin: '4px 0 0 0' }}>
                      {act.detail}
                    </p>
                  </div>

                  <div style={{ display: 'flex', gap: 'var(--space-2)', justifyContent: 'flex-end' }}>
                    <button
                      onClick={() => setConfirmModal({ action: act, type: 'reject' })}
                      className="btn-secondary"
                      style={{ height: '30px', fontSize: 'var(--font-xs)' }}
                    >
                      <XCircle size={14} />
                      <span>Reject</span>
                    </button>
                    <button
                      onClick={() => setConfirmModal({ action: act, type: 'approve' })}
                      className="btn-primary"
                      style={{ height: '30px', fontSize: 'var(--font-xs)' }}
                    >
                      <CheckCircle2 size={14} />
                      <span>Approve</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* 2. Full Response Actions Table */}
      <section
        style={{
          flex: '1 1 50%',
          minHeight: '260px',
          display: 'flex',
          flexDirection: 'column',
          borderBottom: '1px solid var(--line)'
        }}
      >
        <div
          style={{
            padding: 'var(--space-2) var(--space-4)',
            backgroundColor: 'var(--bg-panel)',
            borderBottom: '1px solid var(--line)'
          }}
        >
          <h2 style={{ fontSize: 'var(--font-sm)', fontWeight: 500, color: 'var(--text)' }}>
            All response actions ({actions.length})
          </h2>
        </div>

        <div className="table-container" style={{ flex: 1 }}>
          <table className="data-table" aria-label="Response actions history">
            <thead>
              <tr>
                <th style={{ width: '80px' }}>Time</th>
                <th style={{ width: '150px' }}>Incident</th>
                <th style={{ width: '160px' }}>Action</th>
                <th style={{ width: '180px' }}>Target</th>
                <th style={{ width: '130px' }}>Status</th>
                <th>Policy detail</th>
              </tr>
            </thead>
            <tbody>
              {actions.map((act) => {
                const timeStr = new Date(act.timestamp).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit'
                });

                return (
                  <tr key={act.recordId} tabIndex={0}>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {timeStr}
                    </td>
                    <td className="mono">{act.incidentId}</td>
                    <td style={{ fontWeight: 500 }}>{formatActionVerb(act.type)}</td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {act.target}
                    </td>
                    <td>
                      <Badge
                        label={act.status.toLowerCase().replace('_', ' ')}
                        variant="status"
                        status={act.status}
                      />
                    </td>
                    <td style={{ color: 'var(--text-muted)' }}>{act.detail}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* 3. Audit Trail (Read-only) */}
      <section
        style={{
          flex: '1 1 50%',
          minHeight: '240px',
          display: 'flex',
          flexDirection: 'column'
        }}
      >
        <div
          style={{
            padding: 'var(--space-2) var(--space-4)',
            backgroundColor: 'var(--bg-panel)',
            borderBottom: '1px solid var(--line)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between'
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
            <h2 style={{ fontSize: 'var(--font-sm)', fontWeight: 500, color: 'var(--text)' }}>
              Audit trail ({auditRecords.length})
            </h2>
            <span
              style={{
                fontSize: 'var(--font-xs)',
                color: 'var(--text-muted)',
                backgroundColor: 'var(--bg-raised)',
                padding: '1px 6px',
                borderRadius: 'var(--radius-control)'
              }}
            >
              read-only
            </span>
          </div>
          <span style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
            Immutable chronological record of autonomous enforcement
          </span>
        </div>

        <div className="table-container" style={{ flex: 1 }}>
          <table className="data-table" aria-label="Immutable audit trail">
            <thead>
              <tr>
                <th style={{ width: '80px' }}>Time</th>
                <th style={{ width: '150px' }}>Incident</th>
                <th style={{ width: '160px' }}>Action</th>
                <th style={{ width: '180px' }}>Target</th>
                <th style={{ width: '130px' }}>Status</th>
                <th>Audit record description</th>
              </tr>
            </thead>
            <tbody>
              {auditRecords.map((aud) => {
                const timeStr = new Date(aud.timestamp).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit'
                });

                return (
                  <tr key={aud.id} tabIndex={0}>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {timeStr}
                    </td>
                    <td className="mono">{aud.incidentId}</td>
                    <td style={{ fontWeight: 500 }}>{formatActionVerb(aud.type)}</td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {aud.target}
                    </td>
                    <td>
                      <Badge
                        label={aud.status.toLowerCase().replace('_', ' ')}
                        variant="status"
                        status={aud.status}
                      />
                    </td>
                    <td style={{ color: 'var(--text)' }}>{aud.detail}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>

      {/* Confirmation Modal */}
      {confirmModal && (
        <Modal
          isOpen={true}
          title={
            confirmModal.type === 'approve'
              ? `Confirm ${formatActionVerb(confirmModal.action.type)}`
              : `Confirm rejection`
          }
          onClose={() => setConfirmModal(null)}
          actions={
            <>
              <button onClick={() => setConfirmModal(null)} className="btn-secondary">
                Cancel
              </button>
              <button
                onClick={handleConfirmExecute}
                className={confirmModal.type === 'approve' ? 'btn-primary' : 'btn-danger'}
              >
                {confirmModal.type === 'approve'
                  ? `Run ${formatActionVerb(confirmModal.action.type)}`
                  : 'Confirm rejection'}
              </button>
            </>
          }
        >
          <div style={{ display: 'flex', flexDirection: 'column', gap: 'var(--space-3)' }}>
            <p style={{ margin: 0 }}>
              Are you sure you want to {confirmModal.type === 'approve' ? 'run' : 'reject'}{' '}
              <strong>{formatActionVerb(confirmModal.action.type)}</strong> on{' '}
              <strong className="mono">{confirmModal.action.target}</strong>?
            </p>

            <div
              style={{
                padding: 'var(--space-3)',
                backgroundColor: 'var(--bg-raised)',
                borderRadius: 'var(--radius-control)',
                fontSize: 'var(--font-xs)',
                color: 'var(--text-muted)',
                display: 'flex',
                flexDirection: 'column',
                gap: '4px'
              }}
            >
              <div>
                Incident: <span className="mono" style={{ color: 'var(--text)' }}>{confirmModal.action.incidentId}</span>
              </div>
              <div>Detail: {confirmModal.action.detail}</div>
            </div>

            <p style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)', margin: 0 }}>
              {confirmModal.type === 'approve'
                ? 'Execution will immediately take effect on the network topology and host environment.'
                : 'Rejection declines the proposal and prevents automatic re-triggering.'}
            </p>
          </div>
        </Modal>
      )}
    </div>
  );
};
