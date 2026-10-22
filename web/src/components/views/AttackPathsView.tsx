import React, { useState } from 'react';
import type { AttackEdge, Incident, Alert, AttackStage } from '../../types/ares';
import { AttackPathSwimlane } from '../swimlane/AttackPathSwimlane';
import { getStageCssVar } from '../common/Badge';

interface AttackPathsViewProps {
  attackEdges: AttackEdge[];
  incidents: Incident[];
  alerts: Alert[];
}

export const AttackPathsView: React.FC<AttackPathsViewProps> = ({
  attackEdges,
  incidents,
  alerts
}) => {
  const [selectedIncidentFilter, setSelectedIncidentFilter] = useState<string>('ALL');

  const filteredEdges = selectedIncidentFilter === 'ALL'
    ? attackEdges
    : attackEdges.filter((e) => e.incidentId === selectedIncidentFilter);

  const stages: AttackStage[] = [
    'RECONNAISSANCE',
    'CREDENTIAL_ACCESS',
    'INITIAL_ACCESS',
    'EXECUTION',
    'PERSISTENCE',
    'DEFENSE_EVASION',
    'LATERAL_MOVEMENT',
    'EXFILTRATION',
    'UNKNOWN'
  ];

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        width: '100%',
        height: '100%',
        backgroundColor: 'var(--bg-app)',
        padding: 'var(--space-4)',
        gap: 'var(--space-3)',
        overflowY: 'auto'
      }}
    >
      {/* Header with incident selector */}
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          flexWrap: 'wrap',
          gap: 'var(--space-2)'
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-3)' }}>
          <h2 style={{ fontSize: 'var(--font-md)', fontWeight: 500, color: 'var(--text)', margin: 0 }}>
            Attack progression swimlanes
          </h2>
          <span style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
            Showing {filteredEdges.length} steps
          </span>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
          <label style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
            Filter by incident:
          </label>
          <select
            value={selectedIncidentFilter}
            onChange={(e) => setSelectedIncidentFilter(e.target.value)}
            aria-label="Filter attack paths by incident"
          >
            <option value="ALL">All remembered incidents</option>
            {incidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.id} ({inc.target})
              </option>
            ))}
          </select>
        </div>
      </div>

      {/* Kill-chain stage legend pills */}
      <div
        style={{
          display: 'flex',
          flexWrap: 'wrap',
          gap: 'var(--space-2)',
          padding: 'var(--space-2) var(--space-3)',
          backgroundColor: 'var(--bg-panel)',
          border: '1px solid var(--line)',
          borderRadius: 'var(--radius-control)',
          fontSize: 'var(--font-xs)',
          alignItems: 'center'
        }}
      >
        <span style={{ fontWeight: 500, color: 'var(--text)' }}>Stages:</span>
        {stages.map((stg) => (
          <span
            key={stg}
            style={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: '4px',
              color: 'var(--text-muted)'
            }}
          >
            <span
              style={{
                width: '7px',
                height: '7px',
                borderRadius: '50%',
                backgroundColor: `var(${getStageCssVar(stg)})`
              }}
            />
            {stg.toLowerCase().replace('_', ' ')}
          </span>
        ))}
      </div>

      {/* Main Swimlane Component */}
      <div style={{ flex: 1, minHeight: '400px' }}>
        <AttackPathSwimlane edges={filteredEdges} alerts={alerts} compact={false} />
      </div>
    </div>
  );
};
