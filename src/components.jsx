import React, { useId } from 'react';
import Icon from './icons.jsx';
import { attackColors } from './demoData.js';
import { formatBytes, formatClock, formatNumber, formatTime } from './api.js';

export function Card({ children, className = '', ...props }) {
  return <section className={`card ${className}`} {...props}>{children}</section>;
}

export function PageHeader({ eyebrow, title, description, children }) {
  return (
    <div className="page-header">
      <div>
        {eyebrow && <div className="eyebrow">{eyebrow}</div>}
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {children && <div className="page-actions">{children}</div>}
    </div>
  );
}

export function Button({ children, variant = 'primary', icon, className = '', ...props }) {
  return (
    <button className={`button button-${variant} ${className}`} {...props}>
      {icon && <Icon name={icon} size={16} />}
      {children}
    </button>
  );
}

export function IconButton({ icon, label, className = '', ...props }) {
  return <button className={`icon-button ${className}`} aria-label={label} title={label} {...props}><Icon name={icon} size={18} /></button>;
}

export function StatusDot({ color = 'green', pulse = false }) {
  return <span className={`status-dot status-${color} ${pulse ? 'pulse' : ''}`} />;
}

export function StatusPill({ children, color = 'green' }) {
  return <span className={`status-pill status-pill-${color}`}><StatusDot color={color} />{children}</span>;
}

export function SeverityBadge({ severity }) {
  return <span className={`severity severity-${String(severity).toLowerCase()}`}>{severity}</span>;
}

export function AttackBadge({ attack }) {
  return <span className="attack-badge"><span style={{ background: attackColors[attack] || '#94a3b8' }} />{attack}</span>;
}

export function StatCard({ icon, label, value, detail, trend, accent = 'cyan', children }) {
  return (
    <Card className={`stat-card stat-${accent}`}>
      <div className="stat-card-top">
        <span className="stat-icon"><Icon name={icon} size={19} /></span>
        <span className="stat-label">{label}</span>
        {trend && <span className={`stat-trend ${trend.startsWith('-') ? 'negative' : ''}`}>{trend}</span>}
      </div>
      <div className="stat-value">{value}</div>
      <div className="stat-detail">{detail}</div>
      {children}
    </Card>
  );
}

export function Sparkline({ data = [], color = '#67e8f9', width = 120, height = 36 }) {
  if (!data.length) return null;
  const min = Math.min(...data);
  const max = Math.max(...data);
  const range = max - min || 1;
  const points = data.map((value, index) => `${(index / Math.max(1, data.length - 1)) * width},${height - 3 - ((value - min) / range) * (height - 8)}`).join(' ');
  return <svg className="sparkline" viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none"><polyline points={points} fill="none" stroke={color} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" /></svg>;
}

export function TrafficChart({ data = [], color = '#67e8f9', height = 250, label = 'Packets / second', live = true }) {
  const gradientId = useId().replaceAll(':', '');
  const width = 760;
  const chartHeight = 190;
  const values = data.length ? data : [0, 0, 0, 0, 0, 0];
  const min = Math.min(...values) * 0.85;
  const max = Math.max(...values) * 1.12 || 1;
  const range = max - min || 1;
  const points = values.map((value, index) => ({
    x: (index / Math.max(1, values.length - 1)) * width,
    y: chartHeight - ((value - min) / range) * (chartHeight - 18) - 8,
    value,
  }));
  const line = points.map((point) => `${point.x},${point.y}`).join(' ');
  const area = `M 0 ${chartHeight} L ${points.map((point) => `${point.x} ${point.y}`).join(' L ')} L ${width} ${chartHeight} Z`;
  return (
    <div className="traffic-chart">
      <div className="chart-legend"><span><i style={{ background: color }} />{label}</span><span className="chart-live"><StatusDot pulse={live} /> {live ? 'LIVE' : 'DEMO'}</span></div>
      <svg viewBox={`0 0 ${width} ${chartHeight + 28}`} preserveAspectRatio="none" role="img" aria-label={`${label} over the last 60 seconds`}>
        <defs><linearGradient id={gradientId} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={color} stopOpacity=".28"/><stop offset="100%" stopColor={color} stopOpacity="0"/></linearGradient></defs>
        {[0, 1, 2, 3].map((lineNumber) => <line key={lineNumber} x1="0" x2={width} y1={20 + lineNumber * 48} y2={20 + lineNumber * 48} stroke="#263449" strokeDasharray="4 6" />)}
        <path d={area} fill={`url(#${gradientId})`} />
        <polyline points={line} fill="none" stroke={color} strokeWidth="2.5" strokeLinecap="round" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
        {points.length > 0 && <circle cx={points[points.length - 1].x} cy={points[points.length - 1].y} r="4" fill={color} stroke="#0f172a" strokeWidth="3" vectorEffect="non-scaling-stroke" />}
        <text x="0" y={chartHeight + 22} fill="#71809a" fontSize="11">60s ago</text>
        <text x={width / 2} y={chartHeight + 22} textAnchor="middle" fill="#71809a" fontSize="11">30s ago</text>
        <text x={width} y={chartHeight + 22} textAnchor="end" fill="#71809a" fontSize="11">now</text>
      </svg>
      <div className="chart-footer"><span>Peak <strong>{formatNumber(Math.max(...values), true)}</strong> pps</span><span>Average <strong>{formatNumber(values.reduce((a, b) => a + b, 0) / values.length, true)}</strong> pps</span></div>
    </div>
  );
}

export function DonutChart({ data = [], size = 180, centerLabel = 'Total', centerValue }) {
  const total = data.reduce((sum, item) => sum + Number(item.value || 0), 0) || 1;
  const circumference = 2 * Math.PI * 54;
  let offset = 0;
  return (
    <div className="donut-wrap" style={{ width: size, height: size }}>
      <svg viewBox="0 0 140 140" width={size} height={size}>
        <circle cx="70" cy="70" r="54" fill="none" stroke="#223147" strokeWidth="14" />
        {data.map((item) => {
          const length = (Number(item.value || 0) / total) * circumference;
          const dash = `${Math.max(0, length - 2)} ${circumference - Math.max(0, length - 2)}`;
          const element = <circle key={item.name} cx="70" cy="70" r="54" fill="none" stroke={item.color} strokeWidth="14" strokeDasharray={dash} strokeDashoffset={-offset} transform="rotate(-90 70 70)" strokeLinecap="round" />;
          offset += length;
          return element;
        })}
      </svg>
      <div className="donut-center"><strong>{centerValue ?? formatNumber(total, true)}</strong><span>{centerLabel}</span></div>
    </div>
  );
}

export function ThreatGauge({ score = 0, size = 190 }) {
  const value = Math.max(0, Math.min(100, Number(score) || 0));
  const color = value >= 75 ? '#fb7185' : value >= 50 ? '#fbbf24' : '#4ade80';
  const circumference = 2 * Math.PI * 70;
  return (
    <div className="threat-gauge" style={{ width: size, height: size }}>
      <svg viewBox="0 0 180 180" width={size} height={size}>
        <circle cx="90" cy="90" r="70" fill="none" stroke="#223147" strokeWidth="12" />
        <circle cx="90" cy="90" r="70" fill="none" stroke={color} strokeWidth="12" strokeLinecap="round" strokeDasharray={`${(value / 100) * circumference} ${circumference}`} transform="rotate(-90 90 90)" />
        <circle cx="90" cy="90" r="54" fill="#111d30" />
      </svg>
      <div className="gauge-center"><strong style={{ color }}>{value}</strong><span>THREAT SCORE</span><small>{value >= 75 ? 'Critical' : value >= 50 ? 'Elevated' : 'Guarded'}</small></div>
    </div>
  );
}

export function ProgressBar({ value, color = '#67e8f9', className = '' }) {
  return <div className={`progress-track ${className}`}><span style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: color }} /></div>;
}

export function AlertsTable({ alerts = [], onSelect, onAcknowledge, selectedIds = [], onToggleSelect, compact = false }) {
  return (
    <div className="table-scroll">
      <table className="data-table alerts-table">
        <thead><tr>
          {onToggleSelect && <th className="check-cell"><input type="checkbox" aria-label="Select all alerts" checked={alerts.length > 0 && alerts.every((alert) => selectedIds.includes(alert.id))} onChange={(event) => alerts.forEach((alert) => onToggleSelect(alert.id, event.target.checked))} /></th>}
          <th>Severity</th><th>Source</th><th>Destination</th><th>Attack type</th><th>Confidence</th><th>Time</th><th aria-label="Actions" />
        </tr></thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.id} className={alert.acknowledged ? 'acknowledged-row' : ''} onClick={() => onSelect?.(alert)}>
              {onToggleSelect && <td className="check-cell" onClick={(event) => event.stopPropagation()}><input type="checkbox" aria-label={`Select alert ${alert.id}`} checked={selectedIds.includes(alert.id)} onChange={(event) => onToggleSelect(alert.id, event.target.checked)} /></td>}
              <td><SeverityBadge severity={alert.severity} /></td>
              <td><div className="ip-cell"><strong>{alert.src_ip}</strong><span>:{alert.src_port}</span></div></td>
              <td><div className="ip-cell"><strong>{alert.dst_ip}</strong><span>:{alert.dst_port}</span></div></td>
              <td><AttackBadge attack={alert.attack_type} /></td>
              <td><div className="confidence-cell"><span>{(alert.confidence * 100).toFixed(1)}%</span><ProgressBar value={alert.confidence * 100} color={attackColors[alert.attack_type] || '#67e8f9'} /></div></td>
              <td className="muted-cell">{formatTime(alert.timestamp)}</td>
              <td onClick={(event) => event.stopPropagation()}><div className="row-actions">{!alert.acknowledged && onAcknowledge && <IconButton icon="check" label="Acknowledge alert" onClick={() => onAcknowledge(alert.id)} />}<IconButton icon="eye" label="View alert details" onClick={() => onSelect?.(alert)} /></div></td>
            </tr>
          ))}
        </tbody>
      </table>
      {!alerts.length && <div className="empty-table"><Icon name="checkCircle" size={28} /><strong>No alerts match this view</strong><span>Try another severity or search term.</span></div>}
    </div>
  );
}

export function FlowTable({ flows = [], onSelect }) {
  return (
    <div className="table-scroll">
      <table className="data-table flow-table">
        <thead><tr><th>Flow ID</th><th>Source</th><th>Destination</th><th>Protocol</th><th>Classification</th><th>Packets</th><th>Duration</th></tr></thead>
        <tbody>{flows.map((flow) => <tr key={flow.id} onClick={() => onSelect?.(flow)}>
          <td><span className="flow-id">#{String(flow.id).padStart(4, '0')}</span></td>
          <td><div className="ip-cell"><strong>{flow.src_ip}</strong><span>:{flow.src_port}</span></div></td>
          <td><div className="ip-cell"><strong>{flow.dst_ip}</strong><span>:{flow.dst_port}</span></div></td>
          <td><span className="protocol-badge">{flow.protocol}</span></td>
          <td><AttackBadge attack={flow.attack_type || flow.label} /></td>
          <td>{formatNumber(flow.packets || flow.packets_total, true)}</td>
          <td className="muted-cell">{(Number(flow.duration || flow.flow_duration || 0) / 1000000).toFixed(2)}s</td>
        </tr>)}</tbody>
      </table>
      {!flows.length && <div className="empty-table"><Icon name="network" size={28} /><strong>No flows found</strong><span>Adjust your filters and try again.</span></div>}
    </div>
  );
}

export function Modal({ title, children, onClose, className = '' }) {
  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className={`modal ${className}`} role="dialog" aria-modal="true" aria-label={title} onMouseDown={(event) => event.stopPropagation()}>
        <div className="modal-header"><h2>{title}</h2><IconButton icon="x" label="Close dialog" onClick={onClose} /></div>
        {children}
      </div>
    </div>
  );
}

export function AlertDrawer({ alert, onClose, onAcknowledge }) {
  if (!alert) return null;
  return (
    <Modal title="Alert details" onClose={onClose} className="alert-drawer">
      <div className="alert-detail-hero"><SeverityBadge severity={alert.severity} /><span className="alert-detail-id">ALERT #{alert.id}</span><h3>{alert.attack_type}</h3><p>{alert.description}</p></div>
      <div className="detail-grid">
        <div><span>Source</span><strong>{alert.src_ip}:{alert.src_port}</strong></div>
        <div><span>Destination</span><strong>{alert.dst_ip}:{alert.dst_port}</strong></div>
        <div><span>Detection rule</span><strong>{alert.rule_name}</strong></div>
        <div><span>Detected</span><strong>{formatClock(alert.timestamp)} · {formatTime(alert.timestamp)}</strong></div>
      </div>
      <div className="confidence-detail"><div><span>ML confidence</span><strong>{(alert.confidence * 100).toFixed(2)}%</strong></div><ProgressBar value={alert.confidence * 100} color={attackColors[alert.attack_type]} /></div>
      <div className="alert-recommendation"><Icon name="shield" size={20} /><div><strong>Recommended action</strong><p>Validate the source with your network team, isolate the affected asset if necessary, and review related flows.</p></div></div>
      <div className="modal-footer"><Button variant="secondary" onClick={onClose}>Close</Button>{!alert.acknowledged ? <Button icon="check" onClick={() => onAcknowledge(alert.id)}>Acknowledge alert</Button> : <StatusPill>ACKNOWLEDGED</StatusPill>}</div>
    </Modal>
  );
}

export function Toast({ message, onClose }) {
  if (!message) return null;
  return <div className="toast"><Icon name="checkCircle" size={19} /><span>{message}</span><IconButton icon="x" label="Dismiss notification" onClick={onClose} /></div>;
}

export function SectionHeading({ title, subtitle, action }) {
  return <div className="section-heading"><div><h2>{title}</h2>{subtitle && <p>{subtitle}</p>}</div>{action}</div>;
}
