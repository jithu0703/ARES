import React, { useState, useMemo, useRef } from 'react';
import {
  ZoomIn,
  ZoomOut,
  RotateCcw,
  List,
  GitBranch,
  ChevronDown,
  ChevronUp
} from 'lucide-react';
import type { NetworkNode, ExternalAddress, PhysicalLink, AttackEdge, NetworkSegment } from '../../types/ares';
import { Badge, getStageCssVar } from '../common/Badge';

interface NetworkViewProps {
  nodes: NetworkNode[];
  externalAddresses: ExternalAddress[];
  physicalLinks: PhysicalLink[];
  attackEdges: AttackEdge[];
  onSelectNode: (node: NetworkNode) => void;
}

// Fixed deterministic layout bounds per segment
const SEGMENT_REGIONS: Record<NetworkSegment, { label: string; x: number; y: number; w: number; h: number }> = {
  DMZ: { label: 'DMZ', x: 200, y: 40, w: 260, h: 260 },
  DATA_CENTER: { label: 'Data center', x: 200, y: 340, w: 280, h: 280 },
  CORPORATE: { label: 'Corporate', x: 500, y: 40, w: 280, h: 260 },
  HR: { label: 'HR', x: 520, y: 340, w: 260, h: 280 },
  FINANCE: { label: 'Finance', x: 820, y: 160, w: 250, h: 360 }
};

// Deterministic node coordinates based on segment and position
const FIXED_NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  // DMZ
  'perimeter-fw-01': { x: 250, y: 110 },
  'dmz-web-01': { x: 380, y: 110 },
  'dmz-web-02': { x: 320, y: 220 },

  // Data Center
  'app-srv-01': { x: 260, y: 420 },
  'oracle-db-01': { x: 410, y: 430 },
  'storage-nas-01': { x: 340, y: 540 },

  // Corporate
  'core-rtr-01': { x: 560, y: 110 },
  'corp-ws-101': { x: 700, y: 100 },
  'corp-ws-102': { x: 620, y: 210 },
  'corp-ws-103': { x: 720, y: 210 },

  // HR
  'hr-srv-01': { x: 600, y: 410 },
  'hr-backup-01': { x: 710, y: 430 },
  'hr-ws-01': { x: 640, y: 530 },

  // Finance
  'fin-srv-01': { x: 880, y: 240 },
  'fin-db-01': { x: 990, y: 250 },
  'fin-ws-01': { x: 930, y: 420 }
};

export const NetworkView: React.FC<NetworkViewProps> = ({
  nodes,
  externalAddresses,
  physicalLinks,
  attackEdges,
  onSelectNode
}) => {
  const [viewMode, setViewMode] = useState<'map' | 'table'>('map');
  const [showPhysicalLinks, setShowPhysicalLinks] = useState(false);
  const [showLegend, setShowLegend] = useState(true);
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [isPanning, setIsPanning] = useState(false);
  const startPanRef = useRef({ x: 0, y: 0 });

  const [hoveredNode, setHoveredNode] = useState<NetworkNode | null>(null);
  const [hoveredExternal, setHoveredExternal] = useState<ExternalAddress | null>(null);
  const [hoveredEdge, setHoveredEdge] = useState<AttackEdge | null>(null);

  // Position external addresses along left column
  const externalPositions = useMemo(() => {
    return externalAddresses.map((ext, idx) => ({
      ...ext,
      x: 80,
      y: 180 + idx * 160
    }));
  }, [externalAddresses]);

  const nodeMap = useMemo(() => {
    const map = new Map<string, { x: number; y: number }>();
    nodes.forEach((n) => {
      const pos = FIXED_NODE_POSITIONS[n.id] || { x: 500, y: 300 };
      map.set(`asset:${n.id}`, pos);
    });
    externalPositions.forEach((ext) => {
      map.set(`ip:${ext.address}`, { x: ext.x, y: ext.y });
    });
    return map;
  }, [nodes, externalPositions]);

  // Zoom and Pan Handlers
  const handleWheel = (e: React.WheelEvent) => {
    if (viewMode !== 'map') return;
    e.preventDefault();
    const factor = e.deltaY < 0 ? 1.08 : 0.92;
    setZoom((prev) => Math.min(2.5, Math.max(0.6, prev * factor)));
  };

  const handleMouseDown = (e: React.MouseEvent) => {
    if (e.button !== 0) return;
    setIsPanning(true);
    startPanRef.current = { x: e.clientX - pan.x, y: e.clientY - pan.y };
  };

  const handleMouseMove = (e: React.MouseEvent) => {
    if (!isPanning) return;
    setPan({
      x: e.clientX - startPanRef.current.x,
      y: e.clientY - startPanRef.current.y
    });
  };

  const handleMouseUp = () => setIsPanning(false);

  const resetView = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  return (
    <div
      style={{
        position: 'relative',
        width: '100%',
        height: '100%',
        overflow: 'hidden',
        backgroundColor: 'var(--bg-app)',
        display: 'flex',
        flexDirection: 'column'
      }}
    >
      {/* Topology Controls Strip */}
      <div
        style={{
          height: '40px',
          padding: '0 var(--space-4)',
          borderBottom: '1px solid var(--line)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          backgroundColor: 'var(--bg-panel)',
          zIndex: 10
        }}
      >
        <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-2)' }}>
          {/* Toggle Map / Table view (Text alternative) */}
          <div style={{ display: 'flex', backgroundColor: 'var(--bg-raised)', borderRadius: 'var(--radius-control)', padding: '2px' }}>
            <button
              onClick={() => setViewMode('map')}
              className={viewMode === 'map' ? 'btn-primary' : 'btn-ghost'}
              style={{ height: '26px', fontSize: 'var(--font-xs)', padding: '0 var(--space-2)' }}
            >
              <GitBranch size={13} />
              <span>Topology map</span>
            </button>
            <button
              onClick={() => setViewMode('table')}
              className={viewMode === 'table' ? 'btn-primary' : 'btn-ghost'}
              style={{ height: '26px', fontSize: 'var(--font-xs)', padding: '0 var(--space-2)' }}
            >
              <List size={13} />
              <span>Table alternative</span>
            </button>
          </div>

          {viewMode === 'map' && (
            <label
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 'var(--space-2)',
                fontSize: 'var(--font-xs)',
                color: 'var(--text-muted)',
                marginLeft: 'var(--space-3)',
                cursor: 'pointer'
              }}
            >
              <input
                type="checkbox"
                checked={showPhysicalLinks}
                onChange={(e) => setShowPhysicalLinks(e.target.checked)}
              />
              <span>Show physical links</span>
            </label>
          )}
        </div>

        {viewMode === 'map' && (
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--space-1)' }}>
            <button
              onClick={() => setZoom((z) => Math.min(2.5, z * 1.15))}
              className="btn-ghost"
              style={{ height: '28px', width: '28px', padding: 0 }}
              title="Zoom in"
            >
              <ZoomIn size={14} />
            </button>
            <button
              onClick={() => setZoom((z) => Math.max(0.6, z * 0.85))}
              className="btn-ghost"
              style={{ height: '28px', width: '28px', padding: 0 }}
              title="Zoom out"
            >
              <ZoomOut size={14} />
            </button>
            <button
              onClick={resetView}
              className="btn-ghost"
              style={{ height: '28px', width: '28px', padding: 0 }}
              title="Reset view"
            >
              <RotateCcw size={14} />
            </button>
          </div>
        )}
      </div>

      {/* Main Content: Map or Table Alternative */}
      {viewMode === 'table' ? (
        <div className="table-container" style={{ flex: 1 }}>
          <table className="data-table" aria-label="Network nodes list">
            <thead>
              <tr>
                <th>Hostname</th>
                <th>Type</th>
                <th>Segment</th>
                <th>IP address</th>
                <th className="num">Risk score</th>
                <th>Health</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {nodes.map((n) => (
                <tr
                  key={n.id}
                  onClick={() => onSelectNode(n)}
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') onSelectNode(n);
                  }}
                >
                  <td className="mono" style={{ fontWeight: 500 }}>{n.hostname}</td>
                  <td>{n.type.toLowerCase().replace('_', ' ')}</td>
                  <td>{n.segment.toLowerCase().replace('_', ' ')}</td>
                  <td className="mono">{n.ip}</td>
                  <td className="num mono">{n.riskScore.toFixed(1)}</td>
                  <td>
                    <Badge label={n.health} variant="severity" severity={n.health} />
                  </td>
                  <td>
                    {n.isolated ? (
                      <span style={{ color: 'var(--sev-critical)', fontSize: 'var(--font-xs)', fontWeight: 500 }}>
                        Isolated
                      </span>
                    ) : (
                      <span style={{ color: 'var(--text-muted)', fontSize: 'var(--font-xs)' }}>Standard</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div
          style={{
            flex: 1,
            position: 'relative',
            cursor: isPanning ? 'grabbing' : 'grab',
            userSelect: 'none'
          }}
          onWheel={handleWheel}
          onMouseDown={handleMouseDown}
          onMouseMove={handleMouseMove}
          onMouseUp={handleMouseUp}
          onMouseLeave={handleMouseUp}
        >
          <svg
            viewBox="0 0 1120 680"
            style={{
              width: '100%',
              height: '100%',
              display: 'block'
            }}
          >
            {/* SVG Definitions for Arrowheads */}
            <defs>
              {attackEdges.map((e) => {
                const stageColor = `var(${getStageCssVar(e.stage)})`;
                return (
                  <marker
                    key={`marker-${e.id}`}
                    id={`arrow-${e.id}`}
                    viewBox="0 0 10 10"
                    refX="9"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto-start-reverse"
                  >
                    <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={stageColor} />
                  </marker>
                );
              })}
            </defs>

            {/* Transform Group for Pan and Zoom */}
            <g transform={`translate(${pan.x}, ${pan.y}) scale(${zoom})`}>
              {/* External Zone Separator (outside the network column) */}
              <line
                x1={160}
                y1={20}
                x2={160}
                y2={660}
                stroke="var(--line)"
                strokeDasharray="4 4"
                strokeWidth={1}
              />
              <text
                x={80}
                y={36}
                fill="var(--text-muted)"
                fontSize={11}
                fontWeight={500}
                textAnchor="middle"
              >
                Outside network
              </text>

              {/* Segment Regions: soft labeled background containers */}
              {Object.entries(SEGMENT_REGIONS).map(([segKey, reg]) => (
                <g key={segKey}>
                  <rect
                    x={reg.x}
                    y={reg.y}
                    width={reg.w}
                    height={reg.h}
                    rx={10}
                    ry={10}
                    fill="var(--bg-panel)"
                    stroke="var(--line)"
                    strokeWidth={1}
                  />
                  <text
                    x={reg.x + 14}
                    y={reg.y + 22}
                    fill="var(--text-muted)"
                    fontSize={12}
                    fontWeight={500}
                  >
                    {reg.label}
                  </text>
                </g>
              ))}

              {/* Physical Links (if toggled) */}
              {showPhysicalLinks &&
                physicalLinks.map((link, idx) => {
                  const p1 = nodeMap.get(`asset:${link.source}`);
                  const p2 = nodeMap.get(`asset:${link.target}`);
                  if (!p1 || !p2) return null;

                  return (
                    <line
                      key={`phys-${idx}`}
                      x1={p1.x}
                      y1={p1.y}
                      x2={p2.x}
                      y2={p2.y}
                      stroke="var(--line)"
                      strokeWidth={1}
                    />
                  );
                })}

              {/* Attack Edges: Curved colored arrows */}
              {attackEdges.map((edge) => {
                const fromPos = nodeMap.get(edge.from);
                const toPos = nodeMap.get(edge.to);
                if (!fromPos || !toPos) return null;

                const dx = toPos.x - fromPos.x;
                const dy = toPos.y - fromPos.y;
                const dist = Math.hypot(dx, dy);
                if (dist === 0) return null;

                // Stop line slightly before node boundary
                const nodeRadius = 14;
                const endX = toPos.x - (dx / dist) * nodeRadius;
                const endY = toPos.y - (dy / dist) * nodeRadius;

                // Control point for a gentle curve
                const midX = (fromPos.x + endX) / 2;
                const midY = (fromPos.y + endY) / 2;
                const curveOffset = Math.min(30, dist * 0.15);
                const cx = midX - (dy / dist) * curveOffset;
                const cy = midY + (dx / dist) * curveOffset;

                const stageColor = `var(${getStageCssVar(edge.stage)})`;

                return (
                  <path
                    key={edge.id}
                    d={`M ${fromPos.x} ${fromPos.y} Q ${cx} ${cy} ${endX} ${endY}`}
                    fill="none"
                    stroke={stageColor}
                    strokeWidth={2}
                    markerEnd={`url(#arrow-${edge.id})`}
                    style={{ cursor: 'pointer' }}
                    onMouseEnter={() => setHoveredEdge(edge)}
                    onMouseLeave={() => setHoveredEdge(null)}
                  />
                );
              })}

              {/* External Addresses in Left Column */}
              {externalPositions.map((ext) => (
                <g
                  key={ext.address}
                  transform={`translate(${ext.x}, ${ext.y})`}
                  style={{ cursor: 'pointer' }}
                  onMouseEnter={() => setHoveredExternal(ext)}
                  onMouseLeave={() => setHoveredExternal(null)}
                >
                  {/* Diamond glyph */}
                  <polygon
                    points="0,-11 11,0 0,11 -11,0"
                    fill={ext.blocked ? 'var(--text-muted)' : 'var(--external-addr)'}
                    stroke="var(--bg-app)"
                    strokeWidth={1.5}
                  />
                  <text
                    x={0}
                    y={22}
                    fill={ext.blocked ? 'var(--text-muted)' : 'var(--text)'}
                    fontSize={11}
                    textAnchor="middle"
                    fontFamily="var(--font-mono)"
                    style={{ textDecoration: ext.blocked ? 'line-through' : 'none' }}
                  >
                    {ext.address}
                  </text>
                  {ext.blocked && (
                    <text
                      x={0}
                      y={34}
                      fill="var(--text-muted)"
                      fontSize={9}
                      textAnchor="middle"
                    >
                      (blocked)
                    </text>
                  )}
                </g>
              ))}

              {/* Internal Nodes */}
              {nodes.map((node) => {
                const pos = nodeMap.get(`asset:${node.id}`) || { x: 500, y: 300 };
                const healthColor =
                  node.health === 'CRITICAL'
                    ? 'var(--sev-critical)'
                    : node.health === 'HIGH'
                    ? 'var(--sev-high)'
                    : node.health === 'MEDIUM'
                    ? 'var(--sev-medium)'
                    : node.health === 'LOW'
                    ? 'var(--sev-low)'
                    : 'var(--sev-normal)';

                return (
                  <g
                    key={node.id}
                    transform={`translate(${pos.x}, ${pos.y})`}
                    style={{ cursor: 'pointer' }}
                    onClick={() => onSelectNode(node)}
                    onMouseEnter={() => setHoveredNode(node)}
                    onMouseLeave={() => setHoveredNode(null)}
                  >
                    {/* Isolated host ring: dashed stroke surrounding node */}
                    {node.isolated && (
                      <circle
                        r={18}
                        fill="none"
                        stroke="var(--text)"
                        strokeWidth={2}
                        strokeDasharray="4 3"
                      />
                    )}

                    {/* Node Glyphs according to spec */}
                    {node.type === 'ROUTER' ||
                    node.type === 'SWITCH' ||
                    node.type === 'FIREWALL' ||
                    node.type === 'NETWORK_DEVICE' ? (
                      <rect
                        x={-8}
                        y={-8}
                        width={16}
                        height={16}
                        fill={healthColor}
                        stroke="var(--bg-panel)"
                        strokeWidth={1.5}
                      />
                    ) : node.type === 'SERVER' || node.type === 'DATABASE' ? (
                      <circle
                        r={11}
                        fill={healthColor}
                        stroke="var(--bg-panel)"
                        strokeWidth={1.5}
                      />
                    ) : (
                      // Workstation
                      <circle
                        r={7}
                        fill={healthColor}
                        stroke="var(--bg-panel)"
                        strokeWidth={1.5}
                      />
                    )}

                    {/* Node Label */}
                    <text
                      x={0}
                      y={node.type === 'WORKSTATION' ? 18 : 22}
                      fill="var(--text-muted)"
                      fontSize={10}
                      fontFamily="var(--font-mono)"
                      textAnchor="middle"
                    >
                      {node.hostname}
                    </text>
                  </g>
                );
              })}
            </g>
          </svg>

          {/* Floating Tooltips */}
          {hoveredNode && (
            <div
              style={{
                position: 'absolute',
                top: '12px',
                right: '12px',
                zIndex: 20,
                backgroundColor: 'var(--bg-panel)',
                border: '1px solid var(--line)',
                borderRadius: 'var(--radius-panel)',
                padding: 'var(--space-3)',
                fontSize: 'var(--font-xs)',
                color: 'var(--text)',
                maxWidth: '260px',
                pointerEvents: 'none'
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '4px' }}>
                <span className="mono" style={{ fontWeight: 500 }}>{hoveredNode.hostname}</span>
                <Badge label={hoveredNode.health} variant="severity" severity={hoveredNode.health} />
              </div>
              <div style={{ color: 'var(--text-muted)' }}>
                {hoveredNode.type.toLowerCase().replace('_', ' ')} in {hoveredNode.segment.toLowerCase().replace('_', ' ')}
              </div>
              <div style={{ marginTop: '4px' }}>
                Risk: <span className="mono" style={{ fontWeight: 500 }}>{hoveredNode.riskScore.toFixed(1)}</span>
              </div>
              {hoveredNode.isolated && (
                <div style={{ color: 'var(--sev-critical)', fontWeight: 500, marginTop: '2px' }}>
                  ISOLATED
                </div>
              )}
              {hoveredNode.incidentIds.length > 0 && (
                <div style={{ color: 'var(--text-muted)', marginTop: '2px' }}>
                  Incidents: {hoveredNode.incidentIds.join(', ')}
                </div>
              )}
            </div>
          )}

          {hoveredExternal && (
            <div
              style={{
                position: 'absolute',
                top: '12px',
                left: '180px',
                zIndex: 20,
                backgroundColor: 'var(--bg-panel)',
                border: '1px solid var(--line)',
                borderRadius: 'var(--radius-panel)',
                padding: 'var(--space-3)',
                fontSize: 'var(--font-xs)',
                color: 'var(--text)',
                maxWidth: '240px',
                pointerEvents: 'none'
              }}
            >
              <div className="mono" style={{ fontWeight: 500 }}>
                {hoveredExternal.address} {hoveredExternal.blocked && '(blocked)'}
              </div>
              <div style={{ color: 'var(--text-muted)', marginTop: '4px' }}>
                Incidents: {hoveredExternal.incidentIds.join(', ')}
              </div>
            </div>
          )}

          {hoveredEdge && (
            <div
              style={{
                position: 'absolute',
                bottom: '12px',
                right: '12px',
                zIndex: 20,
                backgroundColor: 'var(--bg-panel)',
                border: '1px solid var(--line)',
                borderRadius: 'var(--radius-panel)',
                padding: 'var(--space-3)',
                fontSize: 'var(--font-xs)',
                color: 'var(--text)',
                maxWidth: '300px',
                pointerEvents: 'none'
              }}
            >
              <div style={{ fontWeight: 500, color: `var(${getStageCssVar(hoveredEdge.stage)})` }}>
                {hoveredEdge.stage.toLowerCase().replace('_', ' ')}
              </div>
              <div style={{ marginTop: '2px' }}>
                {hoveredEdge.from} → {hoveredEdge.to}
              </div>
              <div style={{ color: 'var(--text-muted)', marginTop: '2px' }}>
                Incident: {hoveredEdge.incidentId}
              </div>
            </div>
          )}

          {/* Quiet Collapsible Legend */}
          <div
            style={{
              position: 'absolute',
              bottom: '12px',
              left: '12px',
              zIndex: 10,
              backgroundColor: 'var(--bg-panel)',
              border: '1px solid var(--line)',
              borderRadius: 'var(--radius-control)',
              padding: showLegend ? 'var(--space-2) var(--space-3)' : 'var(--space-1) var(--space-2)',
              fontSize: 'var(--font-xs)',
              color: 'var(--text-muted)',
              display: 'flex',
              flexDirection: 'column',
              gap: '6px'
            }}
          >
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                justifyContent: 'space-between',
                cursor: 'pointer',
                gap: 'var(--space-4)'
              }}
              onClick={() => setShowLegend(!showLegend)}
            >
              <span style={{ fontWeight: 500, color: 'var(--text)' }}>Legend</span>
              {showLegend ? <ChevronDown size={14} /> : <ChevronUp size={14} />}
            </div>

            {showLegend && (
              <div style={{ display: 'flex', flexWrap: 'wrap', gap: 'var(--space-3)', maxWidth: '380px' }}>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <span style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: 'var(--sev-normal)' }} />
                  Normal
                </span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <span style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: 'var(--sev-high)' }} />
                  High risk
                </span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <span style={{ width: '8px', height: '8px', borderRadius: '50%', backgroundColor: 'var(--sev-critical)' }} />
                  Critical
                </span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <span style={{ width: '8px', height: '8px', border: '1px dashed var(--text)', borderRadius: '50%' }} />
                  Isolated
                </span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <span style={{ width: '7px', height: '7px', transform: 'rotate(45deg)', backgroundColor: 'var(--external-addr)' }} />
                  External
                </span>
                <span style={{ display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
                  <span style={{ width: '12px', height: '2px', backgroundColor: 'var(--stage-recon)' }} />
                  Attack step
                </span>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
