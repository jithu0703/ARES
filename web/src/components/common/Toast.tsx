import React from 'react';
import { CheckCircle2, AlertCircle, X } from 'lucide-react';

interface ToastProps {
  message: string;
  success: boolean;
  onDismiss: () => void;
}

export const Toast: React.FC<ToastProps> = ({ message, success, onDismiss }) => {
  return (
    <div
      role="status"
      aria-live="polite"
      style={{
        position: 'fixed',
        top: 'calc(var(--topbar-height) + var(--space-2))',
        right: 'var(--space-4)',
        zIndex: 500,
        display: 'flex',
        alignItems: 'center',
        gap: 'var(--space-2)',
        backgroundColor: 'var(--bg-raised)',
        border: '1px solid var(--line)',
        borderLeft: `3px solid ${success ? 'var(--sev-low)' : 'var(--sev-critical)'}`,
        borderRadius: 'var(--radius-control)',
        padding: 'var(--space-2) var(--space-3)',
        fontSize: 'var(--font-sm)',
        color: 'var(--text)',
        maxWidth: '420px',
        pointerEvents: 'auto'
      }}
    >
      {success ? (
        <CheckCircle2 size={16} color="var(--sev-low)" style={{ flexShrink: 0 }} />
      ) : (
        <AlertCircle size={16} color="var(--sev-critical)" style={{ flexShrink: 0 }} />
      )}
      <span style={{ flex: 1 }}>{message}</span>
      <button
        onClick={onDismiss}
        className="btn-ghost"
        style={{ padding: '2px', height: 'auto', width: 'auto' }}
        aria-label="Dismiss notification"
      >
        <X size={14} />
      </button>
    </div>
  );
};
