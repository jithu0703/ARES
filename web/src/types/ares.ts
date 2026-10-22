export type NodeType =
  | 'ROUTER'
  | 'SWITCH'
  | 'FIREWALL'
  | 'NETWORK_DEVICE'
  | 'SERVER'
  | 'DATABASE'
  | 'WORKSTATION';

export type NetworkSegment =
  | 'DMZ'
  | 'DATA_CENTER'
  | 'FINANCE'
  | 'HR'
  | 'CORPORATE';

export type Health = 'NORMAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type Severity = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type RiskLevel = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type AttackStage =
  | 'RECONNAISSANCE'
  | 'CREDENTIAL_ACCESS'
  | 'INITIAL_ACCESS'
  | 'EXECUTION'
  | 'PERSISTENCE'
  | 'DEFENSE_EVASION'
  | 'LATERAL_MOVEMENT'
  | 'EXFILTRATION'
  | 'UNKNOWN';

export type ActionType =
  | 'BLOCK_IP'
  | 'ISOLATE_HOST'
  | 'RATE_LIMIT'
  | 'KILL_PROCESS'
  | 'DISABLE_ACCOUNT'
  | 'FORCE_PASSWORD_RESET';

export type ResponseStatus =
  | 'EXECUTED'
  | 'PENDING_APPROVAL'
  | 'FAILED'
  | 'ROLLBACK_FAILED'
  | 'ROLLED_BACK'
  | 'REJECTED'
  | 'SKIPPED'
  | 'DRY_RUN';

export type FinalStatus =
  | 'FALSE_POSITIVE'
  | 'ATTENTION_REQUIRED'
  | 'AWAITING_APPROVAL'
  | 'CONTAINED'
  | 'ROLLED_BACK'
  | 'OPEN'
  | 'CLOSED';

export interface NetworkNode {
  id: string;
  hostname: string;
  type: NodeType;
  segment: NetworkSegment;
  health: Health;
  riskScore: number;
  isolated: boolean;
  incidentIds: string[];
  ip: string;
  x?: number;
  y?: number;
}

export interface ExternalAddress {
  address: string;
  blocked: boolean;
  incidentIds: string[];
  x?: number;
  y?: number;
}

export interface PhysicalLink {
  source: string;
  target: string;
}

export interface AttackEdge {
  id: string;
  from: string; // e.g. "ip:203.0.113.19" or "asset:oracle-db-01"
  to: string;
  stage: AttackStage;
  incidentId: string;
  timestamp: number;
}

export interface Alert {
  id: string;
  timestamp: number;
  severity: Severity;
  detector: string;
  ruleId: string;
  entities: Record<string, string>;
  description: string;
  incidentId?: string;
  isNew?: boolean;
}

export interface Incident {
  id: string;
  severity: Severity;
  riskScore: number;
  level: RiskLevel;
  target: string; // entity id e.g. "asset:oracle-db-01"
  alertsCount: number;
  ruleIds: string[];
  open: boolean;
  lastSeen: number;
  finalStatus: FinalStatus;
  stages: AttackStage[];
  correlatedAlertIds: string[];
  summary: string;
  recommendation: string;
}

export interface AssetRisk {
  entity: string;
  hostname: string;
  type: NodeType;
  segment: NetworkSegment;
  score: number;
  level: RiskLevel;
  incidentIds: string[];
}

export interface ResponseAction {
  recordId: string;
  incidentId: string;
  type: ActionType;
  target: string;
  status: ResponseStatus;
  detail: string;
  timestamp: number;
  pending: boolean;
  policyId?: string;
}

export interface AuditRecord {
  id: string;
  recordId: string;
  incidentId: string;
  type: ActionType;
  target: string;
  status: ResponseStatus;
  detail: string;
  timestamp: number;
  operatorNote?: string;
}

export interface AttackStepEvent {
  alertId: string;
  timestamp: number;
  stage: AttackStage;
  ruleId: string;
  severity: Severity;
  incidentId: string;
  outgoing: boolean;
  peer: string;
}

export interface EntitySwimlane {
  entity: string;
  isExternal: boolean;
  events: AttackStepEvent[];
}

export interface AresState {
  nodes: NetworkNode[];
  externalAddresses: ExternalAddress[];
  physicalLinks: PhysicalLink[];
  attackEdges: AttackEdge[];
  alerts: Alert[];
  incidents: Incident[];
  assetRisks: AssetRisk[];
  responseActions: ResponseAction[];
  auditRecords: AuditRecord[];
  alertsSeen: number;
  incidentsSeen: number;
  theme: 'dark' | 'light';
  lastUpdated: number;
  connectionState: 'live' | 'reconnecting';
}
