import type {
  NetworkNode,
  ExternalAddress,
  PhysicalLink,
  AttackEdge,
  Alert,
  Incident,
  AssetRisk,
  ResponseAction,
  AuditRecord,
  AresState
} from '../types/ares';

const now = Date.now();
const minute = 60 * 1000;

export const INITIAL_NODES: NetworkNode[] = [
  // DMZ Segment
  {
    id: 'perimeter-fw-01',
    hostname: 'perimeter-fw-01',
    type: 'FIREWALL',
    segment: 'DMZ',
    health: 'NORMAL',
    riskScore: 0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.1.1'
  },
  {
    id: 'dmz-web-01',
    hostname: 'dmz-web-01',
    type: 'SERVER',
    segment: 'DMZ',
    health: 'MEDIUM',
    riskScore: 48.0,
    isolated: false,
    incidentIds: ['INC-2026-0841'],
    ip: '10.0.1.10'
  },
  {
    id: 'dmz-web-02',
    hostname: 'dmz-web-02',
    type: 'SERVER',
    segment: 'DMZ',
    health: 'NORMAL',
    riskScore: 5.2,
    isolated: false,
    incidentIds: [],
    ip: '10.0.1.11'
  },

  // Data Center Segment
  {
    id: 'oracle-db-01',
    hostname: 'oracle-db-01',
    type: 'DATABASE',
    segment: 'DATA_CENTER',
    health: 'CRITICAL',
    riskScore: 94.2,
    isolated: false,
    incidentIds: ['INC-2026-0841'],
    ip: '10.0.2.20'
  },
  {
    id: 'app-srv-01',
    hostname: 'app-srv-01',
    type: 'SERVER',
    segment: 'DATA_CENTER',
    health: 'HIGH',
    riskScore: 78.4,
    isolated: false,
    incidentIds: ['INC-2026-0841'],
    ip: '10.0.2.15'
  },
  {
    id: 'storage-nas-01',
    hostname: 'storage-nas-01',
    type: 'SERVER',
    segment: 'DATA_CENTER',
    health: 'NORMAL',
    riskScore: 0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.2.50'
  },

  // Finance Segment
  {
    id: 'fin-srv-01',
    hostname: 'fin-srv-01',
    type: 'SERVER',
    segment: 'FINANCE',
    health: 'NORMAL',
    riskScore: 12.0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.3.10'
  },
  {
    id: 'fin-db-01',
    hostname: 'fin-db-01',
    type: 'DATABASE',
    segment: 'FINANCE',
    health: 'NORMAL',
    riskScore: 8.5,
    isolated: false,
    incidentIds: [],
    ip: '10.0.3.20'
  },
  {
    id: 'fin-ws-01',
    hostname: 'fin-ws-01',
    type: 'WORKSTATION',
    segment: 'FINANCE',
    health: 'LOW',
    riskScore: 18.2,
    isolated: false,
    incidentIds: ['INC-2026-0840'],
    ip: '10.0.3.105'
  },

  // HR Segment
  {
    id: 'hr-srv-01',
    hostname: 'hr-srv-01',
    type: 'SERVER',
    segment: 'HR',
    health: 'NORMAL',
    riskScore: 4.0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.4.10'
  },
  {
    id: 'hr-backup-01',
    hostname: 'hr-backup-01',
    type: 'SERVER',
    segment: 'HR',
    health: 'HIGH',
    riskScore: 82.5,
    isolated: false,
    incidentIds: ['INC-2026-0842'],
    ip: '10.0.4.201'
  },
  {
    id: 'hr-ws-01',
    hostname: 'hr-ws-01',
    type: 'WORKSTATION',
    segment: 'HR',
    health: 'NORMAL',
    riskScore: 0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.4.102'
  },

  // Corporate Segment
  {
    id: 'core-rtr-01',
    hostname: 'core-rtr-01',
    type: 'ROUTER',
    segment: 'CORPORATE',
    health: 'NORMAL',
    riskScore: 0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.5.1'
  },
  {
    id: 'corp-ws-101',
    hostname: 'corp-ws-101',
    type: 'WORKSTATION',
    segment: 'CORPORATE',
    health: 'MEDIUM',
    riskScore: 54.0,
    isolated: false,
    incidentIds: ['INC-2026-0843'],
    ip: '10.0.5.101'
  },
  {
    id: 'corp-ws-102',
    hostname: 'corp-ws-102',
    type: 'WORKSTATION',
    segment: 'CORPORATE',
    health: 'NORMAL',
    riskScore: 0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.5.102'
  },
  {
    id: 'corp-ws-103',
    hostname: 'corp-ws-103',
    type: 'WORKSTATION',
    segment: 'CORPORATE',
    health: 'NORMAL',
    riskScore: 0,
    isolated: false,
    incidentIds: [],
    ip: '10.0.5.103'
  }
];

export const INITIAL_EXTERNALS: ExternalAddress[] = [
  {
    address: '203.0.113.19',
    blocked: true,
    incidentIds: ['INC-2026-0841']
  },
  {
    address: '198.51.100.44',
    blocked: false,
    incidentIds: ['INC-2026-0842']
  }
];

export const INITIAL_PHYSICAL_LINKS: PhysicalLink[] = [
  { source: 'perimeter-fw-01', target: 'dmz-web-01' },
  { source: 'perimeter-fw-01', target: 'dmz-web-02' },
  { source: 'perimeter-fw-01', target: 'core-rtr-01' },
  { source: 'core-rtr-01', target: 'app-srv-01' },
  { source: 'app-srv-01', target: 'oracle-db-01' },
  { source: 'app-srv-01', target: 'storage-nas-01' },
  { source: 'core-rtr-01', target: 'fin-srv-01' },
  { source: 'fin-srv-01', target: 'fin-db-01' },
  { source: 'fin-srv-01', target: 'fin-ws-01' },
  { source: 'core-rtr-01', target: 'hr-srv-01' },
  { source: 'hr-srv-01', target: 'hr-backup-01' },
  { source: 'hr-srv-01', target: 'hr-ws-01' },
  { source: 'core-rtr-01', target: 'corp-ws-101' },
  { source: 'core-rtr-01', target: 'corp-ws-102' },
  { source: 'core-rtr-01', target: 'corp-ws-103' }
];

export const INITIAL_ATTACK_EDGES: AttackEdge[] = [
  {
    id: 'atk-1',
    from: 'ip:203.0.113.19',
    to: 'asset:dmz-web-01',
    stage: 'RECONNAISSANCE',
    incidentId: 'INC-2026-0841',
    timestamp: now - 35 * minute
  },
  {
    id: 'atk-2',
    from: 'asset:dmz-web-01',
    to: 'asset:app-srv-01',
    stage: 'INITIAL_ACCESS',
    incidentId: 'INC-2026-0841',
    timestamp: now - 28 * minute
  },
  {
    id: 'atk-3',
    from: 'asset:app-srv-01',
    to: 'asset:oracle-db-01',
    stage: 'CREDENTIAL_ACCESS',
    incidentId: 'INC-2026-0841',
    timestamp: now - 18 * minute
  },
  {
    id: 'atk-4',
    from: 'asset:oracle-db-01',
    to: 'asset:hr-backup-01',
    stage: 'LATERAL_MOVEMENT',
    incidentId: 'INC-2026-0841',
    timestamp: now - 10 * minute
  },
  {
    id: 'atk-5',
    from: 'asset:oracle-db-01',
    to: 'ip:203.0.113.19',
    stage: 'EXFILTRATION',
    incidentId: 'INC-2026-0841',
    timestamp: now - 4 * minute
  },
  {
    id: 'atk-6',
    from: 'ip:198.51.100.44',
    to: 'asset:hr-backup-01',
    stage: 'RECONNAISSANCE',
    incidentId: 'INC-2026-0842',
    timestamp: now - 14 * minute
  }
];

export const INITIAL_ALERTS: Alert[] = [
  {
    id: 'ALT-1005',
    timestamp: now - 4 * minute,
    severity: 'CRITICAL',
    detector: 'threat-intel',
    ruleId: 'TI-002',
    entities: { host: 'oracle-db-01', dstIp: '203.0.113.19', bytes: '482910' },
    description: 'Outbound traffic to adversary threat intelligence indicator address',
    incidentId: 'INC-2026-0841'
  },
  {
    id: 'ALT-1004',
    timestamp: now - 10 * minute,
    severity: 'HIGH',
    detector: 'rule',
    ruleId: 'AUTH-003',
    entities: { host: 'oracle-db-01', target: 'hr-backup-01', user: 'oracle_dba' },
    description: 'Explicit privilege credential logon reuse across network segments',
    incidentId: 'INC-2026-0841'
  },
  {
    id: 'ALT-1007',
    timestamp: now - 12 * minute,
    severity: 'HIGH',
    detector: 'anomaly',
    ruleId: 'HOST-004',
    entities: { host: 'hr-backup-01', process: 'nc.exe', pid: '4812' },
    description: 'Unusual child process spawned on server host with network socket binding',
    incidentId: 'INC-2026-0842'
  },
  {
    id: 'ALT-1006',
    timestamp: now - 14 * minute,
    severity: 'HIGH',
    detector: 'decoy',
    ruleId: 'DECOY-001',
    entities: { srcIp: '198.51.100.44', host: 'hr-backup-01', port: '445' },
    description: 'Unauthorized SMB connection probe into deception honeypot canary',
    incidentId: 'INC-2026-0842'
  },
  {
    id: 'ALT-1003',
    timestamp: now - 18 * minute,
    severity: 'HIGH',
    detector: 'rule',
    ruleId: 'AUTH-002',
    entities: { host: 'app-srv-01', target: 'oracle-db-01', attempts: '42' },
    description: 'Rapid dictionary brute-force attack against database management listener',
    incidentId: 'INC-2026-0841'
  },
  {
    id: 'ALT-1008',
    timestamp: now - 22 * minute,
    severity: 'MEDIUM',
    detector: 'rule',
    ruleId: 'HOST-001',
    entities: { host: 'corp-ws-101', task: 'OneDriveSyncHelper' },
    description: 'Suspicious scheduled task created in non-standard user directory',
    incidentId: 'INC-2026-0843'
  },
  {
    id: 'ALT-1002',
    timestamp: now - 28 * minute,
    severity: 'MEDIUM',
    detector: 'rule',
    ruleId: 'NET-002',
    entities: { srcIp: '203.0.113.19', host: 'dmz-web-01', port: '8443' },
    description: 'Unauthorized ingress connection to administrative management port',
    incidentId: 'INC-2026-0841'
  },
  {
    id: 'ALT-1009',
    timestamp: now - 31 * minute,
    severity: 'LOW',
    detector: 'sequence',
    ruleId: 'SEQ-001',
    entities: { host: 'fin-ws-01', protocol: 'RDP', surprisal: '8.4' },
    description: 'Statistical sequence anomaly detected in service transition Markov model',
    incidentId: 'INC-2026-0840'
  },
  {
    id: 'ALT-1001',
    timestamp: now - 35 * minute,
    severity: 'LOW',
    detector: 'rule',
    ruleId: 'NET-001',
    entities: { srcIp: '203.0.113.19', subnet: '10.0.1.0/24' },
    description: 'TCP SYN network sweep scan detected from external IP address',
    incidentId: 'INC-2026-0841'
  }
];

export const INITIAL_INCIDENTS: Incident[] = [
  {
    id: 'INC-2026-0841',
    severity: 'CRITICAL',
    riskScore: 94.2,
    level: 'CRITICAL',
    target: 'asset:oracle-db-01',
    alertsCount: 5,
    ruleIds: ['AUTH-002', 'AUTH-003', 'NET-001', 'NET-002', 'TI-002'],
    open: true,
    lastSeen: now - 4 * minute,
    finalStatus: 'AWAITING_APPROVAL',
    stages: ['RECONNAISSANCE', 'INITIAL_ACCESS', 'CREDENTIAL_ACCESS', 'LATERAL_MOVEMENT', 'EXFILTRATION'],
    correlatedAlertIds: ['ALT-1001', 'ALT-1002', 'ALT-1003', 'ALT-1004', 'ALT-1005'],
    summary: 'Active external multi-stage intrusion traversing DMZ into production database with exfiltration beaconing.',
    recommendation: 'Approve pending host network isolation and account suspension on oracle-db-01.'
  },
  {
    id: 'INC-2026-0842',
    severity: 'HIGH',
    riskScore: 82.5,
    level: 'HIGH',
    target: 'asset:hr-backup-01',
    alertsCount: 2,
    ruleIds: ['DECOY-001', 'HOST-004'],
    open: true,
    lastSeen: now - 12 * minute,
    finalStatus: 'AWAITING_APPROVAL',
    stages: ['RECONNAISSANCE', 'EXECUTION'],
    correlatedAlertIds: ['ALT-1006', 'ALT-1007'],
    summary: 'Probe and shell execution detected on HR deception decoy host from unverified external address.',
    recommendation: 'Approve process termination on hr-backup-01 and verify threat actor IP block.'
  },
  {
    id: 'INC-2026-0843',
    severity: 'MEDIUM',
    riskScore: 54.0,
    level: 'MEDIUM',
    target: 'asset:corp-ws-101',
    alertsCount: 1,
    ruleIds: ['HOST-001'],
    open: true,
    lastSeen: now - 22 * minute,
    finalStatus: 'OPEN',
    stages: ['PERSISTENCE'],
    correlatedAlertIds: ['ALT-1008'],
    summary: 'Suspicious task persistence registered on corporate workstation.',
    recommendation: 'Inspect scheduled task registry entries and initiate malware scan.'
  },
  {
    id: 'INC-2026-0840',
    severity: 'LOW',
    riskScore: 18.2,
    level: 'LOW',
    target: 'asset:fin-ws-01',
    alertsCount: 1,
    ruleIds: ['SEQ-001'],
    open: false,
    lastSeen: now - 31 * minute,
    finalStatus: 'CONTAINED',
    stages: ['EXECUTION'],
    correlatedAlertIds: ['ALT-1009'],
    summary: 'Infrequent RDP session transition pattern on finance workstation.',
    recommendation: 'Baseline profile updated; no further containment needed.'
  }
];

export const INITIAL_ASSET_RISKS: AssetRisk[] = [
  {
    entity: 'asset:oracle-db-01',
    hostname: 'oracle-db-01',
    type: 'DATABASE',
    segment: 'DATA_CENTER',
    score: 94.2,
    level: 'CRITICAL',
    incidentIds: ['INC-2026-0841']
  },
  {
    entity: 'asset:hr-backup-01',
    hostname: 'hr-backup-01',
    type: 'SERVER',
    segment: 'HR',
    score: 82.5,
    level: 'HIGH',
    incidentIds: ['INC-2026-0842']
  },
  {
    entity: 'asset:app-srv-01',
    hostname: 'app-srv-01',
    type: 'SERVER',
    segment: 'DATA_CENTER',
    score: 78.4,
    level: 'HIGH',
    incidentIds: ['INC-2026-0841']
  },
  {
    entity: 'asset:corp-ws-101',
    hostname: 'corp-ws-101',
    type: 'WORKSTATION',
    segment: 'CORPORATE',
    score: 54.0,
    level: 'MEDIUM',
    incidentIds: ['INC-2026-0843']
  },
  {
    entity: 'asset:dmz-web-01',
    hostname: 'dmz-web-01',
    type: 'SERVER',
    segment: 'DMZ',
    score: 48.0,
    level: 'MEDIUM',
    incidentIds: ['INC-2026-0841']
  },
  {
    entity: 'asset:fin-ws-01',
    hostname: 'fin-ws-01',
    type: 'WORKSTATION',
    segment: 'FINANCE',
    score: 18.2,
    level: 'LOW',
    incidentIds: ['INC-2026-0840']
  }
];

// Exactly 2 pending approvals in response actions
export const INITIAL_RESPONSES: ResponseAction[] = [
  {
    recordId: 'RESP-201',
    incidentId: 'INC-2026-0841',
    type: 'ISOLATE_HOST',
    target: 'oracle-db-01',
    status: 'PENDING_APPROVAL',
    detail: 'Held for human operator review: Critical database asset isolation (criticality 0.95)',
    timestamp: now - 3 * minute,
    pending: true,
    policyId: 'RSP-003'
  },
  {
    recordId: 'RESP-202',
    incidentId: 'INC-2026-0842',
    type: 'KILL_PROCESS',
    target: 'hr-backup-01 (pid:4812 nc.exe)',
    status: 'PENDING_APPROVAL',
    detail: 'Held for human operator review: Host execution termination on backup decoy node',
    timestamp: now - 11 * minute,
    pending: true,
    policyId: 'RSP-006'
  },
  {
    recordId: 'RESP-198',
    incidentId: 'INC-2026-0841',
    type: 'BLOCK_IP',
    target: '203.0.113.19',
    status: 'EXECUTED',
    detail: 'Perimeter firewall ACL drop rule applied on external adversary IP',
    timestamp: now - 25 * minute,
    pending: false,
    policyId: 'RSP-001'
  },
  {
    recordId: 'RESP-195',
    incidentId: 'INC-2026-0841',
    type: 'RATE_LIMIT',
    target: '203.0.113.19',
    status: 'EXECUTED',
    detail: 'Inbound bandwidth throttled to 10 packets/sec during sweep phase',
    timestamp: now - 34 * minute,
    pending: false,
    policyId: 'RSP-002'
  },
  {
    recordId: 'RESP-190',
    incidentId: 'INC-2026-0840',
    type: 'FORCE_PASSWORD_RESET',
    target: 'usr:fin-analyst-04',
    status: 'ROLLED_BACK',
    detail: 'Password reset notification expired; account reverted to standard state',
    timestamp: now - 50 * minute,
    pending: false,
    policyId: 'RSP-007'
  }
];

export const INITIAL_AUDIT: AuditRecord[] = [
  {
    id: 'AUD-501',
    recordId: 'RESP-201',
    incidentId: 'INC-2026-0841',
    type: 'ISOLATE_HOST',
    target: 'oracle-db-01',
    status: 'PENDING_APPROVAL',
    detail: 'Proposed containment action escalated to approval queue per policy RSP-003',
    timestamp: now - 3 * minute
  },
  {
    id: 'AUD-500',
    recordId: 'RESP-202',
    incidentId: 'INC-2026-0842',
    type: 'KILL_PROCESS',
    target: 'hr-backup-01 (pid:4812 nc.exe)',
    status: 'PENDING_APPROVAL',
    detail: 'Process kill proposal escalated to approval queue per policy RSP-006',
    timestamp: now - 11 * minute
  },
  {
    id: 'AUD-498',
    recordId: 'RESP-198',
    incidentId: 'INC-2026-0841',
    type: 'BLOCK_IP',
    target: '203.0.113.19',
    status: 'EXECUTED',
    detail: 'Autonomous firewall block rule enforced without human intervention',
    timestamp: now - 25 * minute
  },
  {
    id: 'AUD-495',
    recordId: 'RESP-195',
    incidentId: 'INC-2026-0841',
    type: 'RATE_LIMIT',
    target: '203.0.113.19',
    status: 'EXECUTED',
    detail: 'Rate limit applied on ingress perimeter interface',
    timestamp: now - 34 * minute
  },
  {
    id: 'AUD-492',
    recordId: 'RESP-190',
    incidentId: 'INC-2026-0840',
    type: 'FORCE_PASSWORD_RESET',
    target: 'usr:fin-analyst-04',
    status: 'ROLLED_BACK',
    detail: 'Autonomous session expiry completed; action rolled back cleanly',
    timestamp: now - 50 * minute
  }
];

export function getInitialState(): AresState {
  return {
    nodes: INITIAL_NODES,
    externalAddresses: INITIAL_EXTERNALS,
    physicalLinks: INITIAL_PHYSICAL_LINKS,
    attackEdges: INITIAL_ATTACK_EDGES,
    alerts: INITIAL_ALERTS,
    incidents: INITIAL_INCIDENTS,
    assetRisks: INITIAL_ASSET_RISKS,
    responseActions: INITIAL_RESPONSES,
    auditRecords: INITIAL_AUDIT,
    alertsSeen: 14,
    incidentsSeen: 4,
    theme: 'dark',
    lastUpdated: now,
    connectionState: 'live'
  };
}
