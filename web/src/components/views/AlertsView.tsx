import React, { useState, useMemo } from 'react';
import { Search, Filter } from 'lucide-react';
import type { Alert, Severity } from '../../types/ares';
import { Badge } from '../common/Badge';

interface AlertsViewProps {
  alerts: Alert[];
  onMarkSeen: () => void;
}

export const AlertsView: React.FC<AlertsViewProps> = ({ alerts, onMarkSeen }) => {
  const [searchTerm, setSearchTerm] = useState('');
  const [severityFilter, setSeverityFilter] = useState<string>('ALL');
  const [detectorFilter, setDetectorFilter] = useState<string>('ALL');

  const filteredAlerts = useMemo(() => {
    return alerts.filter((alt) => {
      if (severityFilter !== 'ALL' && alt.severity !== severityFilter) {
        return false;
      }
      if (detectorFilter !== 'ALL' && alt.detector !== detectorFilter) {
        return false;
      }
      if (searchTerm.trim() !== '') {
        const query = searchTerm.toLowerCase();
        const entitiesStr = Object.entries(alt.entities)
          .map(([k, v]) => `${k}=${v}`)
          .join(' ')
          .toLowerCase();

        return (
          alt.ruleId.toLowerCase().includes(query) ||
          alt.description.toLowerCase().includes(query) ||
          alt.detector.toLowerCase().includes(query) ||
          entitiesStr.includes(query)
        );
      }
      return true;
    });
  }, [alerts, searchTerm, severityFilter, detectorFilter]);

  const detectors = ['ALL', 'rule', 'anomaly', 'ml', 'sequence', 'threat-intel', 'decoy'];
  const severities: (Severity | 'ALL')[] = ['ALL', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        width: '100%',
        height: '100%',
        backgroundColor: 'var(--bg-app)',
        overflow: 'hidden'
      }}
      onMouseEnter={onMarkSeen}
    >
      {/* Filter Row */}
      <div
        style={{
          height: '44px',
          padding: '0 var(--space-4)',
          borderBottom: '1px solid var(--line)',
          backgroundColor: 'var(--bg-panel)',
          display: 'flex',
          alignItems: 'center',
          gap: 'var(--space-3)',
          flexShrink: 0
        }}
      >
        {/* Search */}
        <div style={{ position: 'relative', width: '260px' }}>
          <Search
            size={14}
            color="var(--text-muted)"
            style={{ position: 'absolute', left: '10px', top: '9px', pointerEvents: 'none' }}
          />
          <input
            type="text"
            placeholder="Filter by rule, description, entity..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            style={{ paddingLeft: '30px', width: '100%' }}
            aria-label="Filter alerts"
          />
        </div>

        {/* Severity Filter */}
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1)' }}>
          <Filter size={14} color="var(--text-muted)" />
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value)}
            aria-label="Filter by severity"
          >
            {severities.map((s) => (
              <option key={s} value={s}>
                {s === 'ALL' ? 'All severities' : s.toLowerCase()}
              </option>
            ))}
          </select>
        </div>

        {/* Detector Filter */}
        <select
          value={detectorFilter}
          onChange={(e) => setDetectorFilter(e.target.value)}
          aria-label="Filter by detector"
        >
          {detectors.map((d) => (
            <option key={d} value={d}>
              {d === 'ALL' ? 'All detectors' : d}
            </option>
          ))}
        </select>

        <span style={{ fontSize: 'var(--font-xs)', color: 'var(--text-muted)', marginLeft: 'auto' }}>
          Showing {filteredAlerts.length} of {alerts.length}
        </span>
      </div>

      {/* Table Container */}
      <div className="table-container" style={{ flex: 1 }}>
        {filteredAlerts.length === 0 ? (
          <div
            style={{
              padding: 'var(--space-8)',
              textAlign: 'center',
              color: 'var(--text-muted)',
              fontSize: 'var(--font-sm)'
            }}
          >
            No alerts yet. New detections will appear here as they arrive.
          </div>
        ) : (
          <table className="data-table" aria-label="Security alerts feed">
            <thead>
              <tr>
                <th style={{ width: '80px' }}>Time</th>
                <th style={{ width: '90px' }}>Severity</th>
                <th style={{ width: '100px' }}>Detector</th>
                <th style={{ width: '110px' }}>Rule</th>
                <th style={{ width: '280px' }}>Entities</th>
                <th>Description</th>
              </tr>
            </thead>
            <tbody>
              {filteredAlerts.map((alert) => {
                const timeStr = new Date(alert.timestamp).toLocaleTimeString([], {
                  hour: '2-digit',
                  minute: '2-digit',
                  second: '2-digit'
                });

                const entitiesStr = Object.entries(alert.entities)
                  .map(([k, v]) => `${k}=${v}`)
                  .join(', ');

                return (
                  <tr
                    key={alert.id}
                    className={alert.isNew ? 'row-new' : ''}
                    tabIndex={0}
                    style={{
                      backgroundColor: alert.isNew ? 'var(--bg-raised)' : undefined
                    }}
                  >
                    <td className="mono" style={{ color: 'var(--text-muted)' }}>
                      {timeStr}
                    </td>
                    <td>
                      <Badge label={alert.severity} variant="severity" severity={alert.severity} />
                    </td>
                    <td style={{ color: 'var(--text-muted)' }}>{alert.detector}</td>
                    <td className="mono" style={{ fontWeight: 500 }}>
                      {alert.ruleId}
                    </td>
                    <td
                      className="mono"
                      style={{
                        color: 'var(--text-muted)',
                        fontSize: 'var(--font-xs)',
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        maxWidth: '280px'
                      }}
                      title={entitiesStr}
                    >
                      {entitiesStr}
                    </td>
                    <td style={{ color: 'var(--text)' }}>{alert.description}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
