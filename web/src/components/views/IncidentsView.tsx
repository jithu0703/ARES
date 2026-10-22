import React from 'react';
import type { Incident, AssetRisk } from '../../types/ares';
import { Badge } from '../common/Badge';

interface IncidentsViewProps {
  incidents: Incident[];
  assetRisks: AssetRisk[];
  selectedIncidentId: string | null;
  onSelectIncident: (incident: Incident) => void;
}

export const IncidentsView: React.FC<IncidentsViewProps> = ({
  incidents,
  assetRisks,
  selectedIncidentId,
  onSelectIncident
}) => {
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
      {/* Incidents Section */}
      <div style={{ flex: '1 1 55%', minHeight: '280px', display: 'flex', flexDirection: 'column' }}>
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
          <h2 style={{ fontSize: 'var(--font-sm)', fontWeight: 500, color: 'var(--text)' }}>
            Correlated incidents ({incidents.length})
          </h2>
          <span style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)' }}>
            Select an incident to open the investigation drawer
          </span>
        </div>

        <div className="table-container" style={{ flex: 1 }}>
          <table className="data-table" aria-label="Correlated incidents table">
            <thead>
              <tr>
                <th style={{ width: '150px' }}>Incident</th>
                <th style={{ width: '90px' }}>Severity</th>
                <th style={{ width: '70px' }} className="num">Risk</th>
                <th style={{ width: '90px' }}>Level</th>
                <th style={{ width: '180px' }}>Target</th>
                <th style={{ width: '70px' }} className="num">Alerts</th>
                <th>Triggered rules</th>
                <th style={{ width: '80px' }}>State</th>
                <th style={{ width: '90px' }}>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {incidents.map((inc) => {
                const isSelected = inc.id === selectedIncidentId;
                const timeStr = new Date(inc.lastSeen).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit'
                });

                return (
                  <tr
                    key={inc.id}
                    className={isSelected ? 'selected' : ''}
                    onClick={() => onSelectIncident(inc)}
                    tabIndex={0}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter') onSelectIncident(inc);
                    }}
                  >
                    <td className="mono" style={{ fontWeight: 500, color: 'var(--text)' }}>
                      {inc.id}
                    </td>
                    <td>
                      <Badge label={inc.severity} variant="severity" severity={inc.severity} />
                    </td>
                    <td className="num mono" style={{ fontWeight: 500 }}>
                      {inc.riskScore.toFixed(1)}
                    </td>
                    <td>
                      <Badge label={inc.level} variant="severity" severity={inc.level} />
                    </td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {inc.target}
                    </td>
                    <td className="num mono">{inc.alertsCount}</td>
                    <td
                      className="mono"
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 'var(--font-xs)',
                        maxWidth: '240px',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis'
                      }}
                      title={inc.ruleIds.join(', ')}
                    >
                      {inc.ruleIds.join(', ')}
                    </td>
                    <td>
                      <span
                        style={{
                          fontSize: 'var(--font-xs)',
                          color: inc.open ? 'var(--sev-high)' : 'var(--text-muted)',
                          fontWeight: inc.open ? 500 : 400
                        }}
                      >
                        {inc.open ? 'open' : 'closed'}
                      </span>
                    </td>
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {timeStr}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Asset Risk Section */}
      <div
        style={{
          flex: '1 1 45%',
          minHeight: '220px',
          display: 'flex',
          flexDirection: 'column',
          borderTop: '1px solid var(--line)'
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
            Risk by asset ({assetRisks.length})
          </h2>
        </div>

        <div className="table-container" style={{ flex: 1 }}>
          <table className="data-table" aria-label="Risk by asset table">
            <thead>
              <tr>
                <th style={{ width: '240px' }}>Asset / entity</th>
                <th>Hostname</th>
                <th>Segment</th>
                <th style={{ width: '90px' }} className="num">Risk score</th>
                <th style={{ width: '100px' }}>Risk level</th>
                <th style={{ width: '90px' }} className="num">Incidents</th>
              </tr>
            </thead>
            <tbody>
              {assetRisks.map((ar) => (
                <tr key={ar.entity} tabIndex={0}>
                  <td className="mono" style={{ fontWeight: 500 }}>
                    {ar.entity}
                  </td>
                  <td className="mono" style={{ color: 'var(--text-muted)' }}>
                    {ar.hostname}
                  </td>
                  <td style={{ color: 'var(--text-muted)' }}>
                    {ar.segment.toLowerCase().replace('_', ' ')}
                  </td>
                  <td className="num mono" style={{ fontWeight: 500 }}>
                    {ar.score.toFixed(1)}
                  </td>
                  <td>
                    <Badge label={ar.level} variant="severity" severity={ar.level} />
                  </td>
                  <td className="num mono">{ar.incidentIds.length}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
