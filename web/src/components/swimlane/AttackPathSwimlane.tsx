import React, { useState } from 'react';
import type { AttackEdge, AttackStage, Alert } from '../../types/ares';
import { getStageCssVar } from '../common/Badge';

interface AttackPathSwimlaneProps {
  edges: AttackEdge[];
  alerts?: Alert[];
  compact?: boolean;
}

interface StepDetail {
  timeStr: string;
  stage: AttackStage;
  ruleId: string;
  severity: string;
  from: string;
  to: string;
  incidentId: string;
}

export const AttackPathSwimlane: React.FC<AttackPathSwimlaneProps> = ({
  edges,
  alerts = [],
  compact = false
}) => {
  const [hoveredStep, setHoveredStep] = useState<StepDetail | null>(null);

  if (edges.length === 0) {
    return (
      <div
        style={{
          padding: 'var(--space-4)',
          textAlign: 'center',
          color: 'var(--text-muted)',
          fontSize: 'var(--font-sm)',
          backgroundColor: 'var(--bg-app)',
          borderRadius: 'var(--radius-control)',
          border: '1px solid var(--line)'
        }}
      >
        No attack steps recorded for this path yet.
      </div>
    );
  }

  // 1. Collect entities and events
  const entityMap = new Map<string, { entity: string; isExternal: boolean; firstTime: number }>();
  let minTime = Infinity;
  let maxTime = -Infinity;

  edges.forEach((edge) => {
    minTime = Math.min(minTime, edge.timestamp);
    maxTime = Math.max(maxTime, edge.timestamp);

    const fromExt = edge.from.startsWith('ip:');
    const toExt = edge.to.startsWith('ip:');

    if (!entityMap.has(edge.from)) {
      entityMap.set(edge.from, { entity: edge.from, isExternal: fromExt, firstTime: edge.timestamp });
    }
    if (!entityMap.has(edge.to)) {
      entityMap.set(edge.to, { entity: edge.to, isExternal: toExt, firstTime: edge.timestamp });
    }
  });

  // Sort entities: external attackers first, then by earliest event time
  const sortedEntities = Array.from(entityMap.values()).sort((a, b) => {
    if (a.isExternal && !b.isExternal) return -1;
    if (!a.isExternal && b.isExternal) return 1;
    return a.firstTime - b.firstTime;
  });

  const laneHeight = compact ? 32 : 40;
  const labelWidth = compact ? 140 : 180;
  const paddingRight = 40;
  const timeSpan = maxTime === minTime ? 1 : maxTime - minTime;

  const totalWidth = 600;
  const plotWidth = totalWidth - labelWidth - paddingRight;
  const totalHeight = sortedEntities.length * laneHeight + 36;

  const getX = (t: number) => {
    if (maxTime === minTime) return labelWidth + plotWidth / 2;
    return labelWidth + ((t - minTime) / timeSpan) * plotWidth;
  };

  const getY = (index: number) => {
    return 24 + index * laneHeight + laneHeight / 2;
  };

  const getEntityIndex = (entity: string) => {
    return sortedEntities.findIndex((e) => e.entity === entity);
  };

  // Associate rule info if present
  const getRuleForStage = (_stage: AttackStage, from: string, to: string) => {
    const alert = alerts.find(
      (a) =>
        (a.entities.host && (from.includes(a.entities.host) || to.includes(a.entities.host))) ||
        (a.entities.srcIp && from.includes(a.entities.srcIp))
    );
    return {
      ruleId: alert?.ruleId || 'ATTACK-STEP',
      severity: alert?.severity || 'HIGH'
    };
  };

  return (
    <div
      style={{
        display: 'flex',
        flexDirection: 'column',
        gap: 'var(--space-2)',
        width: '100%',
        backgroundColor: 'var(--bg-app)',
        border: '1px solid var(--line)',
        borderRadius: 'var(--radius-panel)',
        padding: 'var(--space-3)',
        overflow: 'hidden'
      }}
    >
      {/* SVG Canvas */}
      <div style={{ width: '100%', overflowX: 'auto' }}>
        <svg
          viewBox={`0 0 ${totalWidth} ${totalHeight}`}
          style={{ width: '100%', minWidth: '480px', height: 'auto', display: 'block' }}
        >
          {/* Time axis ticks */}
          <line
            x1={labelWidth}
            y1={16}
            x2={totalWidth - paddingRight}
            y2={16}
            stroke="var(--line)"
            strokeWidth={1}
          />
          {[0, 0.5, 1].map((pct, idx) => {
            const t = minTime + pct * timeSpan;
            const x = labelWidth + pct * plotWidth;
            const timeStr = new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

            return (
              <g key={idx}>
                <line x1={x} y1={12} x2={x} y2={totalHeight - 8} stroke="var(--line-subtle)" strokeWidth={1} />
                <text
                  x={x}
                  y={10}
                  fill="var(--text-muted)"
                  fontSize={10}
                  textAnchor={idx === 0 ? 'start' : idx === 1 ? 'middle' : 'end'}
                  fontFamily="var(--font-mono)"
                >
                  {timeStr}
                </text>
              </g>
            );
          })}

          {/* Swimlanes and entity labels */}
          {sortedEntities.map((ent, idx) => {
            const y = getY(idx);
            const isExt = ent.isExternal;

            return (
              <g key={ent.entity}>
                {/* Lane divider */}
                <line
                  x1={labelWidth}
                  y1={y}
                  x2={totalWidth - paddingRight}
                  y2={y}
                  stroke="var(--line-subtle)"
                  strokeWidth={1}
                />
                {/* Entity label */}
                <text
                  x={labelWidth - 10}
                  y={y + 4}
                  fill={isExt ? 'var(--external-addr)' : 'var(--text)'}
                  fontSize={11}
                  fontWeight={500}
                  textAnchor="end"
                  fontFamily={isExt ? 'var(--font-mono)' : 'var(--font-sans)'}
                >
                  {ent.entity.replace(/^(asset|ip):/, '')}
                </text>
              </g>
            );
          })}

          {/* Connectors between source and target lanes */}
          {edges.map((edge) => {
            const fromIdx = getEntityIndex(edge.from);
            const toIdx = getEntityIndex(edge.to);
            if (fromIdx === -1 || toIdx === -1 || fromIdx === toIdx) return null;

            const x = getX(edge.timestamp);
            const y1 = getY(fromIdx);
            const y2 = getY(toIdx);
            const stageColor = `var(${getStageCssVar(edge.stage)})`;
            const dir = Math.sign(y2 - y1);
            const stopY = y2 - dir * 8;

            return (
              <g key={`conn-${edge.id}`}>
                <line
                  x1={x}
                  y1={y1}
                  x2={x}
                  y2={stopY}
                  stroke={stageColor}
                  strokeWidth={1.75}
                  strokeOpacity={0.85}
                />
                {/* Arrowhead */}
                <polygon
                  points={`${x},${y2 - dir * 7} ${x - 4},${y2 - dir * 14} ${x + 4},${y2 - dir * 14}`}
                  fill={stageColor}
                />
              </g>
            );
          })}

          {/* Event Dots: solid for source, ring for target */}
          {edges.map((edge) => {
            const fromIdx = getEntityIndex(edge.from);
            const toIdx = getEntityIndex(edge.to);
            if (fromIdx === -1 || toIdx === -1) return null;

            const x = getX(edge.timestamp);
            const ySource = getY(fromIdx);
            const yTarget = getY(toIdx);
            const stageColor = `var(${getStageCssVar(edge.stage)})`;
            const ruleInfo = getRuleForStage(edge.stage, edge.from, edge.to);

            const detail: StepDetail = {
              timeStr: new Date(edge.timestamp).toLocaleTimeString([], {
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit'
              }),
              stage: edge.stage,
              ruleId: ruleInfo.ruleId,
              severity: ruleInfo.severity,
              from: edge.from.replace(/^(asset|ip):/, ''),
              to: edge.to.replace(/^(asset|ip):/, ''),
              incidentId: edge.incidentId
            };

            return (
              <g key={`dots-${edge.id}`}>
                {/* Source Dot (Solid) */}
                <circle
                  cx={x}
                  cy={ySource}
                  r={5}
                  fill={stageColor}
                  style={{ cursor: 'pointer' }}
                  onMouseEnter={() => setHoveredStep(detail)}
                  onMouseLeave={() => setHoveredStep(null)}
                />
                {/* Target Dot (Open Ring) */}
                <circle
                  cx={x}
                  cy={yTarget}
                  r={5}
                  fill="var(--bg-app)"
                  stroke={stageColor}
                  strokeWidth={2}
                  style={{ cursor: 'pointer' }}
                  onMouseEnter={() => setHoveredStep(detail)}
                  onMouseLeave={() => setHoveredStep(null)}
                />
              </g>
            );
          })}
        </svg>
      </div>

      {/* Fixed readout under the chart */}
      <div
        style={{
          borderTop: '1px solid var(--line)',
          paddingTop: 'var(--space-2)',
          fontSize: 'var(--font-xs)',
          color: hoveredStep ? 'var(--text)' : 'var(--text-muted)',
          display: 'flex',
          alignItems: 'center',
          gap: 'var(--space-3)',
          minHeight: '24px'
        }}
      >
        {hoveredStep ? (
          <>
            <span className="mono">{hoveredStep.timeStr}</span>
            <span style={{ fontWeight: 500, color: `var(${getStageCssVar(hoveredStep.stage)})` }}>
              {hoveredStep.stage.toLowerCase().replace('_', ' ')}
            </span>
            <span className="mono">{hoveredStep.ruleId}</span>
            <span>
              {hoveredStep.from} → {hoveredStep.to}
            </span>
            <span className="mono" style={{ color: 'var(--text-muted)' }}>
              {hoveredStep.incidentId}
            </span>
          </>
        ) : (
          <span>Hover a step dot for details</span>
        )}
      </div>
    </div>
  );
};
