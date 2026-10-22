import type { AresState, Alert, ResponseAction, AuditRecord } from '../types/ares';
import { getInitialState } from './mockData';

export type StoreListener = (state: AresState) => void;

export interface ActionResult {
  success: boolean;
  message: string;
}

export class AresStore {
  private state: AresState;
  private listeners: Set<StoreListener> = new Set();

  constructor(initialState?: AresState) {
    this.state = initialState || getInitialState();
  }

  public getState(): AresState {
    return this.state;
  }

  public subscribe(listener: StoreListener): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  private emit(): void {
    this.state = {
      ...this.state,
      lastUpdated: Date.now()
    };
    for (const listener of this.listeners) {
      listener(this.state);
    }
  }

  public setTheme(theme: 'dark' | 'light'): void {
    this.state = { ...this.state, theme };
    document.documentElement.setAttribute('data-theme', theme);
    this.emit();
  }

  public approveAction(recordId: string): ActionResult {
    const action = this.state.responseActions.find((a) => a.recordId === recordId);
    if (!action) {
      return { success: false, message: `Action ${recordId} not found` };
    }
    if (!action.pending) {
      return { success: false, message: `Action ${recordId} is not awaiting approval` };
    }

    const updatedActions: ResponseAction[] = this.state.responseActions.map((a) =>
      a.recordId === recordId
        ? { ...a, status: 'EXECUTED', pending: false, detail: 'Approved by human operator' }
        : a
    );

    // Apply environmental side-effects
    let updatedNodes = [...this.state.nodes];
    let updatedExternals = [...this.state.externalAddresses];

    if (action.type === 'ISOLATE_HOST') {
      updatedNodes = updatedNodes.map((n) =>
        action.target.includes(n.hostname) || action.target.includes(n.id)
          ? { ...n, isolated: true }
          : n
      );
    } else if (action.type === 'BLOCK_IP') {
      updatedExternals = updatedExternals.map((x) =>
        action.target.includes(x.address)
          ? { ...x, blocked: true }
          : x
      );
    }

    // New audit record
    const auditEntry: AuditRecord = {
      id: `AUD-${Date.now().toString().slice(-4)}`,
      recordId: action.recordId,
      incidentId: action.incidentId,
      type: action.type,
      target: action.target,
      status: 'EXECUTED',
      detail: `Approved and executed on ${action.target} for incident ${action.incidentId}`,
      timestamp: Date.now()
    };

    this.state = {
      ...this.state,
      nodes: updatedNodes,
      externalAddresses: updatedExternals,
      responseActions: updatedActions,
      auditRecords: [auditEntry, ...this.state.auditRecords]
    };

    this.emit();

    const humanAction = formatActionVerb(action.type);
    return {
      success: true,
      message: `Approved ${humanAction} on ${action.target}`
    };
  }

  public rejectAction(recordId: string): ActionResult {
    const action = this.state.responseActions.find((a) => a.recordId === recordId);
    if (!action) {
      return { success: false, message: `Action ${recordId} not found` };
    }
    if (!action.pending) {
      return { success: false, message: `Action ${recordId} is not awaiting approval` };
    }

    const updatedActions: ResponseAction[] = this.state.responseActions.map((a) =>
      a.recordId === recordId
        ? { ...a, status: 'REJECTED', pending: false, detail: 'Rejected by human operator' }
        : a
    );

    const auditEntry: AuditRecord = {
      id: `AUD-${Date.now().toString().slice(-4)}`,
      recordId: action.recordId,
      incidentId: action.incidentId,
      type: action.type,
      target: action.target,
      status: 'REJECTED',
      detail: `Operator rejected proposal on ${action.target} for incident ${action.incidentId}`,
      timestamp: Date.now()
    };

    this.state = {
      ...this.state,
      responseActions: updatedActions,
      auditRecords: [auditEntry, ...this.state.auditRecords]
    };

    this.emit();

    const humanAction = formatActionVerb(action.type);
    return {
      success: true,
      message: `Rejected ${humanAction} on ${action.target}`
    };
  }

  public rollbackIncident(incidentId: string): ActionResult {
    const incident = this.state.incidents.find((i) => i.id === incidentId);
    if (!incident) {
      return { success: false, message: `Incident ${incidentId} not found` };
    }

    const updatedActions: ResponseAction[] = this.state.responseActions.map((a) =>
      a.incidentId === incidentId
        ? { ...a, status: 'ROLLED_BACK', pending: false, detail: 'Rolled back by operator' }
        : a
    );

    // Un-isolate nodes if isolated
    const updatedNodes = this.state.nodes.map((n) =>
      n.incidentIds.includes(incidentId)
        ? { ...n, isolated: false }
        : n
    );

    const updatedIncidents = this.state.incidents.map((inc) =>
      inc.id === incidentId
        ? { ...inc, finalStatus: 'ROLLED_BACK' as const, open: false }
        : inc
    );

    const auditEntry: AuditRecord = {
      id: `AUD-${Date.now().toString().slice(-4)}`,
      recordId: `REV-${incidentId}`,
      incidentId,
      type: 'ISOLATE_HOST',
      target: incident.target,
      status: 'ROLLED_BACK',
      detail: `All autonomous response actions for incident ${incidentId} were rolled back`,
      timestamp: Date.now()
    };

    this.state = {
      ...this.state,
      nodes: updatedNodes,
      incidents: updatedIncidents,
      responseActions: updatedActions,
      auditRecords: [auditEntry, ...this.state.auditRecords]
    };

    this.emit();

    return {
      success: true,
      message: `Rolled back responses for incident ${incidentId}`
    };
  }

  public markFalsePositive(incidentId: string, note?: string): ActionResult {
    const incident = this.state.incidents.find((i) => i.id === incidentId);
    if (!incident) {
      return { success: false, message: `Incident ${incidentId} not found` };
    }

    const updatedActions: ResponseAction[] = this.state.responseActions.map((a) =>
      a.incidentId === incidentId
        ? { ...a, status: 'ROLLED_BACK', pending: false, detail: 'Suppressed due to false positive' }
        : a
    );

    const updatedNodes = this.state.nodes.map((n) =>
      n.incidentIds.includes(incidentId)
        ? { ...n, isolated: false }
        : n
    );

    const updatedIncidents = this.state.incidents.map((inc) =>
      inc.id === incidentId
        ? { ...inc, finalStatus: 'FALSE_POSITIVE' as const, open: false }
        : inc
    );

    const auditEntry: AuditRecord = {
      id: `AUD-${Date.now().toString().slice(-4)}`,
      recordId: `FP-${incidentId}`,
      incidentId,
      type: 'FORCE_PASSWORD_RESET',
      target: incident.target,
      status: 'ROLLED_BACK',
      detail: `Incident marked false positive${note ? `: ${note}` : ''}. Rule suppression applied for 24h`,
      timestamp: Date.now(),
      operatorNote: note
    };

    this.state = {
      ...this.state,
      nodes: updatedNodes,
      incidents: updatedIncidents,
      responseActions: updatedActions,
      auditRecords: [auditEntry, ...this.state.auditRecords]
    };

    this.emit();

    return {
      success: true,
      message: `Marked incident ${incidentId} as false positive`
    };
  }

  public exportReport(incidentId: string): ActionResult {
    const incident = this.state.incidents.find((i) => i.id === incidentId);
    if (!incident) {
      return { success: false, message: `Incident ${incidentId} not found` };
    }

    return {
      success: true,
      message: `Exported incident-${incidentId}.md (+ .html) to reports/`
    };
  }

  public exportAllReports(): ActionResult {
    return {
      success: true,
      message: `Exported ${this.state.incidents.length} reports to reports/`
    };
  }

  public simulateIncomingAlert(): ActionResult {
    const newAlert: Alert = {
      id: `ALT-${Math.floor(1010 + Math.random() * 900)}`,
      timestamp: Date.now(),
      severity: 'HIGH',
      detector: 'anomaly',
      ruleId: 'HOST-003',
      entities: { host: 'oracle-db-01', user: 'system', action: 'audit_cleared' },
      description: 'Audit log security buffer tampering detected on high-value asset',
      incidentId: 'INC-2026-0841',
      isNew: true
    };

    this.state = {
      ...this.state,
      alerts: [newAlert, ...this.state.alerts],
      alertsSeen: this.state.alertsSeen + 1
    };

    this.emit();

    return {
      success: true,
      message: `New detection received: HOST-003 on oracle-db-01`
    };
  }

  public markAlertsSeen(): void {
    if (!this.state.alerts.some((a) => a.isNew)) {
      return;
    }
    this.state = {
      ...this.state,
      alerts: this.state.alerts.map((a) => ({ ...a, isNew: false }))
    };
    this.emit();
  }
}

export function formatActionVerb(type: string): string {
  switch (type) {
    case 'ISOLATE_HOST':
      return 'isolate host';
    case 'BLOCK_IP':
      return 'block IP';
    case 'RATE_LIMIT':
      return 'rate limit';
    case 'KILL_PROCESS':
      return 'kill process';
    case 'DISABLE_ACCOUNT':
      return 'disable account';
    case 'FORCE_PASSWORD_RESET':
      return 'force password reset';
    default:
      return type.toLowerCase().replace('_', ' ');
  }
}

export const aresStore = new AresStore();
