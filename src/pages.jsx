import React, { useEffect, useMemo, useState } from 'react';
import Icon from './icons.jsx';
import { attackColors, fallbackInterfaces } from './demoData.js';
import { formatBytes, formatNumber } from './api.js';
import {
  AlertsTable, Button, Card, DonutChart, FlowTable,
  IconButton, PageHeader, ProgressBar, SectionHeading, SeverityBadge, Sparkline,
  StatCard, StatusDot, StatusPill, ThreatGauge, TrafficChart,
} from './components.jsx';

const severityOrder = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

function criticalCount(alerts) {
  return alerts.filter((alert) => alert.severity === 'CRITICAL' && !alert.acknowledged).length;
}

function attackData(stats) {
  const breakdown = stats?.attack_breakdown || {};
  return Object.entries(breakdown)
    .filter(([name]) => name !== 'Benign')
    .map(([name, value]) => ({ name, value, color: attackColors[name] || '#94a3b8' }))
    .sort((a, b) => b.value - a.value);
}

function topSources(alerts) {
  const counts = alerts.reduce((accumulator, alert) => {
    accumulator[alert.src_ip] = (accumulator[alert.src_ip] || 0) + 1;
    return accumulator;
  }, {});
  return Object.entries(counts).sort((a, b) => b[1] - a[1]).slice(0, 5);
}

export function OverviewPage({ stats, alerts, onNavigate, onCaptureToggle, capturing, onSelectAlert, onAcknowledge, onRefresh, refreshing, apiOnline }) {
  const data = attackData(stats);
  const sources = topSources(alerts);
  const threatLabel = stats?.threat_score >= 75 ? 'Critical' : stats?.threat_score >= 50 ? 'Elevated' : 'Guarded';
  return (
    <div className="page overview-page">
      <PageHeader eyebrow="SECURITY OPERATIONS / OVERVIEW" title="Network overview" description="Real-time visibility across your network, models, and alerts.">
        <Button variant="secondary" icon="refresh" onClick={onRefresh} disabled={refreshing}>{refreshing ? 'Refreshing…' : 'Refresh'}</Button>
        <Button variant={capturing ? 'danger' : 'primary'} icon={capturing ? 'square' : 'play'} onClick={onCaptureToggle}>{capturing ? 'Stop capture' : 'Start capture'}</Button>
      </PageHeader>

      <div className={`system-banner ${apiOnline ? '' : 'offline'}`}>
        <div><StatusDot color={capturing ? 'green' : 'amber'} pulse={capturing && stats?.data_source !== 'synthetic-demo'} /><strong>{stats?.data_source === 'synthetic-demo' ? 'Synthetic demo dataset' : capturing ? 'Capture engine is running' : 'Capture engine is stopped'}</strong><span>·</span><span>{stats?.model_source === 'demo-synthetic' ? 'Demo inference engine' : 'Trained inference engine'} · {stats?.data_source === 'pcap' ? 'PCAP replay' : stats?.data_source === 'api' ? 'API ingestion' : 'demo data'}</span></div>
        <span className="banner-meta"><Icon name="shield" size={15} /> AI-NIDS v1.0 <i /> {new Date().toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' })}</span>
      </div>

      <div className="stats-grid">
        <StatCard icon="shield" label="THREAT LEVEL" value={<>{stats?.threat_score ?? '—'}<small>/100</small></>} detail={`${threatLabel} · ${criticalCount(alerts)} critical alerts`} accent="red"><ProgressBar value={stats?.threat_score || 0} color="#fb7185" /></StatCard>
        <StatCard icon="activity" label="PACKETS / SECOND" value={formatNumber(stats?.packets_per_second, true)} detail={formatBytes(stats?.bytes_per_second)} trend={stats?.data_source === 'synthetic-demo' ? 'SYNTHETIC' : 'OBSERVED'} accent="cyan"><Sparkline data={stats?.chart_data?.slice(-24) || []} /></StatCard>
        <StatCard icon="network" label="TOTAL FLOWS" value={formatNumber(stats?.total_flows, true)} detail={`${formatNumber(stats?.attack_flows, true)} malicious flows`} trend={stats?.data_source === 'synthetic-demo' ? 'SYNTHETIC' : 'OBSERVED'} accent="violet"><Sparkline data={(stats?.chart_data || []).map((value, index) => value * (1 + index / 100))} color="#a78bfa" /></StatCard>
        <StatCard icon="alert" label="ACTIVE ALERTS" value={formatNumber(stats?.active_alerts)} detail={`${alerts.filter((alert) => !alert.acknowledged).length} awaiting review`} trend="Needs attention" accent="amber"><div className="mini-severity-row">{severityOrder.map((severity) => <span key={severity} className={`mini-severity mini-${severity.toLowerCase()}`}>{alerts.filter((alert) => alert.severity === severity && !alert.acknowledged).length}</span>)}</div></StatCard>
      </div>

      <div className="dashboard-grid overview-main-grid">
        <Card className="chart-card span-2">
          <SectionHeading title="Live network traffic" subtitle="Packets captured across active interfaces" action={<div className="chart-tabs"><button className="active">60 sec</button><button onClick={() => onNavigate('traffic')}>5 min</button><button onClick={() => onNavigate('traffic')}>1 hour</button></div>} />
          <TrafficChart data={stats?.chart_data || []} live={stats?.data_source !== 'synthetic-demo'} />
        </Card>
        <Card className="posture-card">
          <SectionHeading title="Security posture" subtitle="Composite risk assessment" />
          <div className="gauge-wrap"><ThreatGauge score={stats?.threat_score || 0} size={164} /></div>
          <div className="posture-list">
            <div><span><StatusDot color={stats?.model_source === 'demo-synthetic' ? 'amber' : 'green'} /> AI engine</span><strong>{stats?.model_source === 'demo-synthetic' ? 'Demo' : 'Online'}</strong></div>
            <div><span><StatusDot color="green" /> SQLite storage</span><strong>Healthy</strong></div>
            <div><span><StatusDot color="amber" /> Autoencoder</span><strong>{['autoencoder-anomaly', 'autoencoder-baseline', 'ensemble-autoencoder'].includes(stats?.model_source) ? 'Loaded' : 'Not loaded'}</strong></div>
          </div>
        </Card>
      </div>

      <div className="dashboard-grid overview-bottom-grid">
        <Card className="span-2 alerts-card">
          <SectionHeading title="Recent alerts" subtitle="Latest detections requiring your attention" action={<Button variant="ghost" onClick={() => onNavigate('alerts')}>View all <Icon name="chevron" size={15} /></Button>} />
          <AlertsTable alerts={alerts.slice(0, 5)} onSelect={onSelectAlert} onAcknowledge={onAcknowledge} />
        </Card>
        <Card className="attack-distribution-card">
          <SectionHeading title="Attack distribution" subtitle="Classified flows by category" />
          <div className="distribution-content"><DonutChart data={data} size={150} centerLabel="Attacks" centerValue={formatNumber(stats?.attack_flows, true)} /><div className="donut-legend">{data.slice(0, 5).map((item) => <div key={item.name}><span><i style={{ background: item.color }} />{item.name}</span><strong>{formatNumber(item.value, true)}</strong></div>)}</div></div>
        </Card>
      </div>

      <div className="bottom-insight-grid">
        <Card className="source-card"><SectionHeading title="Top attacking sources" subtitle="Based on recent alert activity" action={<Icon name="globe" size={18} />} />{sources.length ? sources.map(([ip, count], index) => <div className="source-row" key={ip}><span className="source-rank">0{index + 1}</span><div><strong>{ip}</strong><span>{count} alert{count === 1 ? '' : 's'}</span></div><span className="source-risk">{index === 0 ? 'HIGH RISK' : 'MONITOR'}</span></div>) : <div className="small-empty">No source activity yet.</div>}</Card>
        <Card className="module-card"><SectionHeading title="System modules" subtitle="All services connected" action={<StatusPill color={stats?.data_source === 'synthetic-demo' ? 'amber' : 'green'}>{stats?.data_source === 'synthetic-demo' ? 'DEMO MODE' : 'OPERATIONAL'}</StatusPill>} /><div className="module-flow"><div><Icon name="network" /><span>Capture</span><small>Rust</small></div><Icon name="chevron" /><div><Icon name="cpu" /><span>AI inference</span><small>Python</small></div><Icon name="chevron" /><div><Icon name="shield" /><span>Decision</span><small>Rust</small></div><Icon name="chevron" /><div><Icon name="layout" /><span>Dashboard</span><small>React preview</small></div></div></Card>
      </div>
    </div>
  );
}

export function TrafficPage({ stats, flows, onExportFlows, initialQuery = '' }) {
  const [query, setQuery] = useState(initialQuery);
  const [label, setLabel] = useState('All');
  const [range, setRange] = useState('60 sec');
  useEffect(() => setQuery(initialQuery), [initialQuery]);
  const filteredFlows = flows.filter((flow) => {
    const matchesLabel = label === 'All' || (flow.attack_type || flow.label) === label;
    const matchesQuery = !query || `${flow.src_ip} ${flow.dst_ip} ${flow.id}`.toLowerCase().includes(query.toLowerCase());
    return matchesLabel && matchesQuery;
  });
  const protocolData = useMemo(() => {
    const counts = flows.reduce((accumulator, flow) => ({ ...accumulator, [flow.protocol]: (accumulator[flow.protocol] || 0) + 1 }), {});
    return [{ name: 'TCP', value: counts.TCP || 0, color: '#67e8f9' }, { name: 'UDP', value: counts.UDP || 0, color: '#a78bfa' }, { name: 'ICMP', value: counts.ICMP || 0, color: '#fbbf24' }];
  }, [flows]);
  return (
    <div className="page">
      <PageHeader eyebrow="NETWORK / TRAFFIC ANALYSIS" title="Traffic analysis" description="Inspect packet volume, protocols, and individual network flows.">
        <Button variant="secondary" icon="download" onClick={onExportFlows}>Export flows</Button>
      </PageHeader>
      <div className="stats-grid compact-stats">
        <StatCard icon="activity" label="CURRENT THROUGHPUT" value={formatNumber(stats?.packets_per_second, true)} detail="packets per second" accent="cyan" />
        <StatCard icon="database" label="BANDWIDTH" value={formatBytes(stats?.bytes_per_second)} detail="observed network traffic" accent="violet" />
        <StatCard icon="network" label="UNIQUE FLOWS" value={formatNumber(flows.length)} detail="in the current capture window" accent="green" />
      </div>
      <div className="dashboard-grid traffic-top-grid">
        <Card className="chart-card span-2"><SectionHeading title="Packet rate" subtitle="Live capture stream · 54-feature flow pipeline" action={<div className="chart-tabs">{['60 sec', '5 min', '1 hour'].map((item) => <button key={item} className={range === item ? 'active' : ''} onClick={() => setRange(item)}>{item}</button>)}</div>} /><TrafficChart data={stats?.chart_data || []} label={`${range} packet rate`} live={stats?.data_source !== 'synthetic-demo'} /></Card>
        <Card><SectionHeading title="Protocol distribution" subtitle="Current flow sample" /><div className="protocol-content"><DonutChart data={protocolData} size={156} centerLabel="Flows" centerValue={flows.length} /><div className="protocol-legend">{protocolData.map((item) => <div key={item.name}><span><i style={{ background: item.color }} />{item.name}</span><strong>{item.value}</strong></div>)}</div></div></Card>
      </div>
      <Card className="flows-card"><SectionHeading title="Flow explorer" subtitle="Search and classify captured network flows" action={<div className="table-tools"><label className="search-field"><Icon name="search" size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search IP or flow ID" /></label><select value={label} onChange={(event) => setLabel(event.target.value)}><option>All</option>{Object.keys(attackColors).map((item) => <option key={item}>{item}</option>)}</select></div>} /><FlowTable flows={filteredFlows} /></Card>
    </div>
  );
}

export function AlertsPage({ alerts, onSelectAlert, onAcknowledge, onAcknowledgeAll, onExportAlerts }) {
  const [severity, setSeverity] = useState('ALL');
  const [query, setQuery] = useState('');
  const [selectedIds, setSelectedIds] = useState([]);
  const filtered = alerts.filter((alert) => {
    const matchesSeverity = severity === 'ALL' || alert.severity === severity;
    const matchesQuery = !query || `${alert.src_ip} ${alert.dst_ip} ${alert.attack_type} ${alert.rule_name}`.toLowerCase().includes(query.toLowerCase());
    return matchesSeverity && matchesQuery;
  });
  const toggleSelect = (id, checked) => setSelectedIds((current) => checked ? [...new Set([...current, id])] : current.filter((item) => item !== id));
  const acknowledgeSelected = () => {
    selectedIds.forEach((id) => onAcknowledge(id));
    setSelectedIds([]);
  };
  return (
    <div className="page">
      <PageHeader eyebrow="SECURITY / ALERTS CENTER" title="Alerts center" description="Triage detections, review evidence, and acknowledge resolved threats.">
        <Button variant="secondary" icon="download" onClick={onExportAlerts}>Export CSV</Button>
        <Button icon="check" onClick={onAcknowledgeAll} disabled={!alerts.some((alert) => !alert.acknowledged)}>Acknowledge all</Button>
      </PageHeader>
      <div className="alert-summary-grid">{severityOrder.map((item) => <button key={item} className={`alert-summary severity-summary-${item.toLowerCase()} ${severity === item ? 'selected' : ''}`} onClick={() => setSeverity(severity === item ? 'ALL' : item)}><span><StatusDot color={item === 'CRITICAL' ? 'red' : item === 'HIGH' ? 'orange' : item === 'MEDIUM' ? 'amber' : 'blue'} />{item}</span><strong>{alerts.filter((alert) => alert.severity === item && !alert.acknowledged).length}</strong><small>unacknowledged</small></button>)}</div>
      <Card className="alerts-center-card">
        <div className="alerts-toolbar"><div className="filter-tabs"><button className={severity === 'ALL' ? 'active' : ''} onClick={() => setSeverity('ALL')}>All alerts <span>{alerts.length}</span></button>{severityOrder.map((item) => <button key={item} className={severity === item ? 'active' : ''} onClick={() => setSeverity(item)}>{item}</button>)}</div><label className="search-field"><Icon name="search" size={16} /><input value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search alerts…" /></label></div>
        {selectedIds.length > 0 && <div className="bulk-bar"><span><Icon name="checkCircle" size={17} />{selectedIds.length} alert{selectedIds.length === 1 ? '' : 's'} selected</span><Button variant="ghost" onClick={acknowledgeSelected}>Acknowledge selected</Button><Button variant="ghost" onClick={() => setSelectedIds([])}>Clear</Button></div>}
        <AlertsTable alerts={filtered} onSelect={onSelectAlert} onAcknowledge={onAcknowledge} selectedIds={selectedIds} onToggleSelect={toggleSelect} />
        <div className="table-footer"><span>Showing {filtered.length} of {alerts.length} alerts</span><span><Icon name="refresh" size={14} /> Updates automatically</span></div>
      </Card>
    </div>
  );
}

const mapNodePositions = [
  { x: 170, y: 145, ip: '185.220.101.42', type: 'DDoS' },
  { x: 265, y: 190, ip: '45.148.10.87', type: 'PortScan' },
  { x: 430, y: 135, ip: '103.75.190.28', type: 'DoS' },
  { x: 505, y: 170, ip: '91.240.118.172', type: 'WebAttack' },
  { x: 650, y: 190, ip: '194.26.135.41', type: 'BruteForce' },
  { x: 735, y: 270, ip: '203.0.113.77', type: 'Botnet' },
  { x: 350, y: 300, ip: '198.51.100.24', type: 'ZeroDay' },
];

function AttackMap({ alerts }) {
  const nodes = alerts.slice(0, mapNodePositions.length).map((alert, index) => ({
    ...mapNodePositions[index], ip: alert.src_ip, type: alert.attack_type,
  }));
  return (
    <div className="attack-map-wrap">
      <svg className="attack-map" viewBox="0 0 900 430" role="img" aria-label="Global attack source map">
        <defs><pattern id="map-grid" width="45" height="45" patternUnits="userSpaceOnUse"><path d="M 45 0 L 0 0 0 45" fill="none" stroke="#1d2c41" strokeWidth="1" /></pattern><radialGradient id="map-glow"><stop offset="0%" stopColor="#67e8f9" stopOpacity=".28"/><stop offset="100%" stopColor="#67e8f9" stopOpacity="0"/></radialGradient></defs>
        <rect width="900" height="430" fill="url(#map-grid)" />
        <g fill="#1b3045" stroke="#2b465e" strokeWidth="1.5">
          <path d="M80 100 125 65 205 70 250 105 225 135 185 145 170 185 130 170 105 140Z" />
          <path d="m205 195 45 12 28 45-12 70-28 55-20-35 5-55-25-45Z" />
          <path d="m390 105 45-25 70 8 35 25-20 30-60-5-35 20-40-20Z" />
          <path d="m430 175 65-10 45 45-15 85-45 50-35-45-20-65Z" />
          <path d="m535 90 85-35 125 25 75 55-30 45-65-5-35 35-50-20-45 20-45-45Z" />
          <path d="m710 285 55-25 65 25-10 55-60 20-45-30Z" />
        </g>
        <path d="M170 145 Q300 20 430 135 T650 190" fill="none" stroke="#fb7185" strokeOpacity=".45" strokeWidth="1.5" strokeDasharray="5 7" />
        <path d="M265 190 Q350 80 505 170 T735 270" fill="none" stroke="#a78bfa" strokeOpacity=".4" strokeWidth="1.5" strokeDasharray="5 7" />
        {nodes.map((node, index) => <g key={`${node.ip}-${index}`} className="map-node"><circle cx={node.x} cy={node.y} r="28" fill="url(#map-glow)" /><circle cx={node.x} cy={node.y} r={7 + (index % 3) * 2} fill={attackColors[node.type]} fillOpacity=".18" stroke={attackColors[node.type]} strokeWidth="1.5" /><circle cx={node.x} cy={node.y} r="3" fill={attackColors[node.type]} /><title>{node.ip} · {node.type}</title></g>)}
        <g fill="#71809a" fontSize="11" fontFamily="DM Sans, sans-serif"><text x="110" y="48">NORTH AMERICA</text><text x="410" y="62">EUROPE</text><text x="610" y="55">ASIA</text><text x="735" y="375">AUSTRALIA</text></g>
      </svg>
      <div className="map-legend"><span><StatusDot color="red" pulse /> Critical source</span><span><StatusDot color="violet" /> Anomalous source</span><span className="map-live"><StatusDot /> Alert telemetry</span></div>
    </div>
  );
}

export function AttackMapPage({ alerts, stats }) {
  const data = attackData(stats);
  const ports = Object.entries(alerts.reduce((accumulator, alert) => ({ ...accumulator, [alert.dst_port]: (accumulator[alert.dst_port] || 0) + 1 }), {})).sort((a, b) => b[1] - a[1]).slice(0, 5);
  const heatmap = Array.from({ length: 7 }, () => Array(24).fill(0));
  alerts.forEach((alert) => {
    const date = new Date(Number(alert.timestamp));
    if (!Number.isNaN(date.getTime())) heatmap[(date.getDay() + 6) % 7][date.getHours()] += 1;
  });
  return (
    <div className="page">
      <PageHeader eyebrow="THREAT INTELLIGENCE / ATTACK MAP" title="Attack map" description="Geographic view of detected sources and attack patterns."><StatusPill color={stats?.data_source === 'synthetic-demo' ? 'amber' : 'green'}>{stats?.data_source === 'synthetic-demo' ? 'DEMO TELEMETRY' : 'ALERT TELEMETRY'}</StatusPill></PageHeader>
      <div className="dashboard-grid attack-map-grid"><Card className="span-2 map-card"><SectionHeading title="Global attack origins" subtitle="Schematic source telemetry · not geolocation" action={<Icon name="globe" size={19} />} /><AttackMap alerts={alerts} /></Card><Card><SectionHeading title="Attack categories" subtitle="Distribution in current sample" /><div className="map-category-list">{data.map((item) => <div key={item.name}><span><i style={{ background: item.color }} />{item.name}</span><div><ProgressBar value={(item.value / Math.max(...data.map((entry) => entry.value), 1)) * 100} color={item.color} /><strong>{formatNumber(item.value, true)}</strong></div></div>)}</div></Card></div>
      <div className="dashboard-grid attack-lower-grid"><Card><SectionHeading title="Top attacked ports" subtitle="Destination service exposure" /><div className="port-list">{ports.map(([port, count]) => <div key={port}><span className="port-number">:{port}</span><div><ProgressBar value={(count / Math.max(...ports.map((entry) => entry[1]), 1)) * 100} color="#a78bfa" /><small>{count} detection{count === 1 ? '' : 's'}</small></div></div>)}</div></Card><Card><SectionHeading title="Attack timeline" subtitle="Detections by weekday and hour · alert records" /><div className="heatmap">{Array.from({ length: 7 }, (_, row) => <div className="heatmap-row" key={row}><span>{['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'][row]}</span>{heatmap[row].map((count, column) => <i key={column} className={`heat-${Math.min(10, count)}`} title={`${count} events`} />)}</div>)}</div><div className="heatmap-scale"><span>Less</span>{[1, 3, 5, 7, 9].map((value) => <i key={value} className={`heat-${value}`} />)}<span>More</span></div></Card></div>
    </div>
  );
}

export function ReportsPage({ stats, alerts, onExportReport }) {
  const [start, setStart] = useState(new Date(Date.now() - 7 * 86400000).toISOString().slice(0, 10));
  const [end, setEnd] = useState(new Date().toISOString().slice(0, 10));
  const [generated, setGenerated] = useState(false);
  const [exporting, setExporting] = useState(false);
  const exportReport = async () => {
    setExporting(true);
    try {
      await onExportReport(start, end);
      setGenerated(true);
    } finally {
      setExporting(false);
    }
  };
  return (
    <div className="page">
      <PageHeader eyebrow="SECURITY / REPORTS" title="Reports & exports" description="Generate audit-ready summaries from captured flows and alerts."><Button variant="secondary" icon="download" onClick={exportReport} disabled={exporting}>{exporting ? 'Preparing…' : 'Download report'}</Button></PageHeader>
      {generated && <div className="success-banner"><Icon name="checkCircle" size={19} /> Your AI-NIDS report is ready. The CSV download has started.</div>}
      <div className="stats-grid compact-stats"><StatCard icon="file" label="REPORT COVERAGE" value="7 days" detail="Rolling security window" accent="violet" /><StatCard icon="alert" label="EVENTS ANALYZED" value={formatNumber(alerts.length)} detail="alert records in this sample" accent="amber" /><StatCard icon="shield" label="CURRENT THREAT" value={`${stats?.threat_score || 0}/100`} detail="Composite risk score" accent="red" /></div>
      <div className="dashboard-grid reports-grid"><Card className="report-builder"><SectionHeading title="Report generator" subtitle="Choose a date range and export format" /><div className="form-grid"><label>Start date<input type="date" value={start} onChange={(event) => setStart(event.target.value)} /></label><label>End date<input type="date" value={end} onChange={(event) => setEnd(event.target.value)} /></label></div><div className="report-format"><span>Format</span><div><button className="active"><Icon name="file" size={17} /> CSV <small>.csv</small></button><button disabled><Icon name="file" size={17} /> PDF <small>Coming soon</small></button></div></div><div className="report-includes"><strong>Included in this report</strong><span><Icon name="check" size={15} /> Alert metadata and severity</span><span><Icon name="check" size={15} /> Source and destination IPs</span><span><Icon name="check" size={15} /> ML confidence and attack class</span></div><Button icon="download" onClick={exportReport} disabled={exporting}>{exporting ? 'Generating…' : 'Generate & download CSV'}</Button></Card><Card className="report-summary"><SectionHeading title="Executive summary" subtitle="Current security posture" /><div className="summary-score"><ThreatGauge score={stats?.threat_score || 0} size={140} /></div><div className="summary-lines"><div><span>Total flows analyzed</span><strong>{formatNumber(stats?.total_flows, true)}</strong></div><div><span>Malicious flows</span><strong>{formatNumber(stats?.attack_flows, true)}</strong></div><div><span>Unacknowledged alerts</span><strong>{stats?.active_alerts || 0}</strong></div></div><p className="report-note"><Icon name="shield" size={16} /> Reports are generated from the current SQLite alert store.</p></Card></div>
      <Card className="recent-reports"><SectionHeading title="Recent exports" subtitle="Locally generated report history" /><div className="report-row"><span className="file-icon"><Icon name="file" /></span><div><strong>ai-nids-security-summary.csv</strong><span>{generated ? `Generated just now · ${alerts.length} records` : 'No report generated in this session'}</span></div><StatusPill color={generated ? 'green' : 'amber'}>{generated ? 'READY' : 'PENDING'}</StatusPill><IconButton icon="download" label="Download latest report" onClick={exportReport} disabled={exporting} /></div></Card>
    </div>
  );
}

export function SystemPage({ stats, interfaces = fallbackInterfaces, apiOnline = true }) {
  const isDemo = stats?.data_source === 'synthetic-demo';
  const modules = [
    { icon: 'network', title: 'Rust Capture Engine', language: 'Rust · pcap', description: 'Live packets, offline PCAP replay, protocol parsing, and 54-feature flow vectors.', status: isDemo ? 'DEMO' : 'RUNNING' },
    { icon: 'cpu', title: 'Python AI Engine', language: 'XGBoost · TensorFlow', description: 'Eight-class flow classification with optional autoencoder zero-day detection.', status: stats?.model_source === 'demo-synthetic' ? 'DEMO' : 'ONLINE' },
    { icon: 'shield', title: 'Decision & Alert Engine', language: 'Rust · SQLite', description: 'Rule evaluation, composite scoring, severity assignment, and alert persistence.', status: isDemo ? 'DEMO' : 'ONLINE' },
    { icon: 'layout', title: 'Blood WASM Dashboard', language: 'Blood · WebAssembly', description: 'Real-time charts, alerts, attack analytics, and report views.', status: 'WEB PREVIEW' },
    { icon: 'server', title: 'REST API Bridge', language: 'Rust · Actix-web', description: 'Unified HTTP/JSON service layer for capture, prediction, alerts, and reports.', status: apiOnline ? 'ONLINE' : 'OFFLINE' },
  ];
  return (
    <div className="page">
      <PageHeader eyebrow="SYSTEM / ARCHITECTURE" title="System health" description="Cross-platform services powering the AI-NIDS pipeline."><StatusPill color={isDemo || !apiOnline ? 'amber' : 'green'}>{isDemo ? 'DEMO MODE' : apiOnline ? 'SYSTEMS ONLINE' : 'API OFFLINE'}</StatusPill></PageHeader>
      <Card className="architecture-card"><SectionHeading title="AI-NIDS master architecture" subtitle="Five modules · one unified security pipeline" /><div className="architecture-diagram"><div className="architecture-layer"><span>NETWORK LAYER</span><strong>Linux libpcap / Windows Npcap</strong></div><Icon name="down" size={22} /><div className="architecture-modules">{modules.map((module) => <div className="architecture-module" key={module.title}><span><Icon name={module.icon} size={22} /></span><strong>{module.title}</strong><small>{module.language}</small><StatusPill color={module.status === 'OFFLINE' ? 'red' : module.status === 'DEMO' || module.status === 'WEB PREVIEW' ? 'amber' : 'green'}>{module.status}</StatusPill></div>)}</div><Icon name="down" size={22} /><div className="architecture-layer"><span>STORAGE & VISUALIZATION</span><strong>SQLite · Blood WebAssembly · REST API</strong></div></div></Card>
      <div className="dashboard-grid system-lower-grid"><Card><SectionHeading title="Capture interfaces" subtitle="Available on this deployment" /><div className="interface-list">{interfaces.length === 0 && <div className="small-empty">No live interfaces exposed by this deployment.</div>}{interfaces.map((item) => <div key={item.name}><span className="interface-icon"><Icon name="wifi" /></span><div><strong>{item.name}</strong><span>{item.type} · {item.speed}</span></div><StatusPill>{item.status.toUpperCase()}</StatusPill></div>)}</div></Card><Card><SectionHeading title="Cross-platform targets" subtitle="One codebase, multiple environments" /><div className="platform-list"><div><span className="platform-icon">🐧</span><div><strong>Linux</strong><span>x86_64 · ARM64</span></div><StatusPill color="amber">TARGET</StatusPill></div><div><span className="platform-icon">⊞</span><div><strong>Windows</strong><span>x86_64 · Npcap</span></div><StatusPill color="amber">TARGET</StatusPill></div><div><span className="platform-icon">⌘</span><div><strong>WebAssembly</strong><span>Modern browsers</span></div><StatusPill color="amber">TARGET</StatusPill></div></div></Card></div>
      <Card className="api-card"><SectionHeading title="REST API contract" subtitle="Core endpoints exposed by the API service" action={<span className="api-version">v1.0</span>} /><div className="endpoint-grid">{[['GET', '/api/health'], ['POST', '/api/start'], ['POST', '/api/stop'], ['GET', '/api/stats/live'], ['GET', '/api/flows'], ['GET', '/api/alerts'], ['POST', '/api/predict'], ['GET', '/api/report']].map(([method, path]) => <div key={path}><span className={`method method-${method.toLowerCase()}`}>{method}</span><code>{path}</code></div>)}</div></Card>
    </div>
  );
}
