import React from 'react';
import type { Severity, RiskLevel, FinalStatus, ResponseStatus, AttackStage } from '../../types/ares';

interface BadgeProps {
  label: string;
  variant?: 'severity' | 'status' | 'stage' | 'default';
  severity?: Severity | RiskLevel | 'NORMAL';
  status?: FinalStatus | ResponseStatus;
  stage?: AttackStage;
  className?: string;
}

export const Badge: React.FC<BadgeProps> = ({
  label,
  variant = 'default',
  severity,
  status,
  stage,
  className = ''
}) => {
  let style: React.CSSProperties = {
    display: 'inline-flex',
    alignItems: 'center',
    gap: '6px',
    padding: '2px 8px',
    borderRadius: 'var(--radius-control)',
    fontSize: 'var(--font-xs)',
    lineHeight: 'var(--lh-xs)',
    fontWeight: 500,
    whiteSpace: 'nowrap'
  };

  let dotColor = 'var(--text-muted)';
  let bg = 'var(--bg-raised)';
  let color = 'var(--text)';

  if (variant === 'severity' && severity) {
    switch (severity) {
      case 'NORMAL':
        dotColor = 'var(--sev-normal)';
        bg = 'var(--sev-normal-tint)';
        color = 'var(--sev-normal)';
        break;
      case 'LOW':
        dotColor = 'var(--sev-low)';
        bg = 'var(--sev-low-tint)';
        color = 'var(--sev-low)';
        break;
      case 'MEDIUM':
        dotColor = 'var(--sev-medium)';
        bg = 'var(--sev-medium-tint)';
        color = 'var(--sev-medium)';
        break;
      case 'HIGH':
        dotColor = 'var(--sev-high)';
        bg = 'var(--sev-high-tint)';
        color = 'var(--sev-high)';
        break;
      case 'CRITICAL':
        dotColor = 'var(--sev-critical)';
        bg = 'var(--sev-critical-tint)';
        color = 'var(--sev-critical)';
        break;
    }
  } else if (variant === 'status' && status) {
    if (status === 'EXECUTED' || status === 'CONTAINED') {
      dotColor = 'var(--sev-low)';
      bg = 'var(--sev-low-tint)';
      color = 'var(--sev-low)';
    } else if (status === 'PENDING_APPROVAL' || status === 'AWAITING_APPROVAL') {
      dotColor = 'var(--sev-medium)';
      bg = 'var(--sev-medium-tint)';
      color = 'var(--sev-medium)';
    } else if (status === 'FAILED' || status === 'ROLLBACK_FAILED' || status === 'ATTENTION_REQUIRED') {
      dotColor = 'var(--sev-critical)';
      bg = 'var(--sev-critical-tint)';
      color = 'var(--sev-critical)';
    } else {
      dotColor = 'var(--text-muted)';
      bg = 'var(--bg-raised)';
      color = 'var(--text-muted)';
    }
  } else if (variant === 'stage' && stage) {
    const stageColorVar = getStageCssVar(stage);
    dotColor = `var(${stageColorVar})`;
    bg = 'var(--bg-raised)';
    color = 'var(--text)';
  }

  style.backgroundColor = bg;
  style.color = color;

  return (
    <span style={style} className={className}>
      <span
        aria-hidden="true"
        style={{
          width: '6px',
          height: '6px',
          borderRadius: '50%',
          backgroundColor: dotColor,
          flexShrink: 0
        }}
      />
      {label}
    </span>
  );
};

export function getStageCssVar(stage: AttackStage): string {
  switch (stage) {
    case 'RECONNAISSANCE':
      return '--stage-recon';
    case 'CREDENTIAL_ACCESS':
      return '--stage-cred';
    case 'INITIAL_ACCESS':
      return '--stage-init';
    case 'EXECUTION':
      return '--stage-exec';
    case 'PERSISTENCE':
      return '--stage-persist';
    case 'DEFENSE_EVASION':
      return '--stage-evasion';
    case 'LATERAL_MOVEMENT':
      return '--stage-lateral';
    case 'EXFILTRATION':
      return '--stage-exfil';
    default:
      return '--stage-unknown';
  }
}
