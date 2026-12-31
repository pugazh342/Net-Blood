import React, { useCallback, useEffect, useMemo, useState } from 'react';
import Icon from './icons.jsx';
import { api, authHeaders, downloadText } from './api.js';
import { AlertDrawer, IconButton, StatusDot, Toast } from './components.jsx';
import { fallbackAlerts, fallbackFlows, fallbackInterfaces, fallbackStats } from './demoData.js';
import PreventionPage from './IpsPage.jsx';
import EnterprisePage from './EnterprisePage.jsx';
import { AlertsPage, AttackMapPage, OverviewPage, ReportsPage, SystemPage, TrafficPage } from './pages.jsx';

const navigation = [
  { id: 'overview', label: 'Overview', icon: 'layout', group: 'MONITOR' },
  { id: 'traffic', label: 'Traffic analysis', icon: 'activity', group: 'MONITOR' },
  { id: 'alerts', label: 'Alerts center', icon: 'alert', group: 'MONITOR' },
  { id: 'prevention', label: 'Prevention / IPS', icon: 'shield', group: 'PROTECT' },
  { id: 'enterprise', label: 'Enterprise', icon: 'lock', group: 'PROTECT' },
  { id: 'map', label: 'Attack map', icon: 'map', group: 'ANALYZE' },
  { id: 'reports', label: 'Reports', icon: 'file', group: 'ANALYZE' },
];

const navGroups = ['MONITOR', 'PROTECT', 'ANALYZE'];
const validPages = new Set([...navigation.map((item) => item.id), 'system']);
const pageLabels = { overview: 'Overview', traffic: 'Traffic analysis', alerts: 'Alerts center', prevention: 'Prevention / IPS', enterprise: 'Enterprise control plane', map: 'Attack map', reports: 'Reports', system: 'System health' };

function pageFromHash() {
  const page = window.location.hash.replace('#/', '').replace('#', '');
  return validPages.has(page) ? page : 'overview';
}

function alertsToCsv(alerts) {
  const lines = ['id,timestamp,severity,source,destination,attack_type,confidence,acknowledged'];
  alerts.forEach((alert) => lines.push([alert.id, alert.timestamp, alert.severity, alert.src_ip, `${alert.dst_ip}:${alert.dst_port}`, alert.attack_type, alert.confidence, alert.acknowledged].join(',')));
  return lines.join('\n');
}

function flowsToCsv(flows) {
  const lines = ['id,timestamp,source,destination,protocol,classification,packets,bytes'];
  flows.forEach((flow) => lines.push([flow.id, flow.timestamp, `${flow.src_ip}:${flow.src_port}`, `${flow.dst_ip}:${flow.dst_port}`, flow.protocol, flow.attack_type || flow.label, flow.packets || flow.packets_total || 0, flow.bytes || flow.bytes_total || 0].join(',')));
  return lines.join('\n');
}

export default function App() {
  const [page, setPage] = useState(pageFromHash);
  const [stats, setStats] = useState(fallbackStats);
  const [alerts, setAlerts] = useState(fallbackAlerts);
  const [flows, setFlows] = useState(fallbackFlows);
  const [interfaces, setInterfaces] = useState(fallbackInterfaces);
  const [apiOnline, setApiOnline] = useState(true);
  const [capturing, setCapturing] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [toast, setToast] = useState('');
  const [globalQuery, setGlobalQuery] = useState('');
  const [trafficQuery, setTrafficQuery] = useState('');

  const showToast = useCallback((message) => setToast(message), []);

  const navigate = useCallback((nextPage) => {
    if (!validPages.has(nextPage)) return;
    setPage(nextPage);
    setSidebarOpen(false);
    window.location.hash = `/${nextPage}`;
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }, []);

  useEffect(() => {
    const onHashChange = () => setPage(pageFromHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const loadData = useCallback(async (manual = false) => {
    if (manual) setRefreshing(true);
    try {
      const [nextStats, nextAlerts, nextFlows, nextInterfaces] = await Promise.all([
        api('/stats/live'), api('/alerts/recent?limit=100'), api('/flows/recent?limit=100'), api('/interfaces'),
      ]);
      setStats(nextStats);
      setAlerts(nextAlerts);
      setFlows(nextFlows);
      setInterfaces(nextInterfaces);
      setCapturing(nextStats.capture_status === 'active');
      setApiOnline(true);
    } catch (error) {
      setApiOnline(false);
      if (manual) showToast(`API unavailable: ${error.message}`);
    } finally {
      if (manual) setRefreshing(false);
    }
  }, [showToast]);

  useEffect(() => {
    loadData();
    const interval = window.setInterval(() => {
      if (!document.hidden) loadData();
    }, 1500);
    return () => window.clearInterval(interval);
  }, [loadData]);

  useEffect(() => {
    if (!toast) return undefined;
    const timeout = window.setTimeout(() => setToast(''), 4200);
    return () => window.clearTimeout(timeout);
  }, [toast]);

  const toggleCapture = async () => {
    const next = !capturing;
    setCapturing(next);
    try {
      await api(next ? '/start' : '/stop', { method: 'POST' });
      showToast(next ? 'Packet capture started on eth0.' : 'Packet capture stopped safely.');
      await loadData();
    } catch (error) {
      setCapturing(!next);
      showToast(`Could not change capture state: ${error.message}`);
    }
  };

  const acknowledge = async (id) => {
    try {
      const updated = await api(`/alerts/${id}/ack`, { method: 'POST' });
      setAlerts((current) => current.map((alert) => alert.id === id ? updated : alert));
      setSelectedAlert((current) => current?.id === id ? updated : current);
      setStats((current) => ({ ...current, active_alerts: Math.max(0, (current.active_alerts || 0) - 1) }));
      showToast(`Alert #${id} acknowledged.`);
    } catch (error) {
      showToast(`Could not acknowledge alert: ${error.message}`);
    }
  };

  const acknowledgeAll = async () => {
    const pending = alerts.filter((alert) => !alert.acknowledged);
    if (!pending.length) return;
    try {
      await api('/alerts/ack-all', { method: 'POST' });
      setAlerts((current) => current.map((alert) => ({ ...alert, acknowledged: true })));
      setStats((current) => ({ ...current, active_alerts: 0 }));
      showToast(`${pending.length} alerts acknowledged.`);
    } catch (error) {
      showToast(`Could not acknowledge all alerts: ${error.message}`);
    }
  };

  const exportAlerts = () => {
    downloadText('ai-nids-alerts.csv', alertsToCsv(alerts));
    showToast('Alert CSV exported.');
  };

  const exportFlows = () => {
    downloadText('ai-nids-flows.csv', flowsToCsv(flows));
    showToast('Flow CSV exported.');
  };

  const exportReport = async (start, end) => {
    const params = new URLSearchParams({ format: 'csv' });
    if (start) params.set('start', start);
    if (end) params.set('end', end);
    try {
      const response = await fetch(`/api/report?${params.toString()}`, { headers: { ...authHeaders() } });
      if (!response.ok) throw new Error(`Report request failed (${response.status})`);
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = 'ai-nids-security-report.csv';
      anchor.click();
      URL.revokeObjectURL(url);
    } catch {
      const startTime = start ? new Date(`${start}T00:00:00`).getTime() : 0;
      const endTime = end ? new Date(`${end}T23:59:59.999`).getTime() : Number.MAX_SAFE_INTEGER;
      const filtered = alerts.filter((alert) => alert.timestamp >= startTime && alert.timestamp <= endTime);
      downloadText('ai-nids-security-report.csv', alertsToCsv(filtered));
    }
    showToast('Security report downloaded for the selected date range.');
  };

  const currentLabel = pageLabels[page] || 'Overview';
  const activeAlerts = useMemo(() => alerts.filter((alert) => !alert.acknowledged).length, [alerts]);

  const renderPage = () => {
    switch (page) {
      case 'traffic': return <TrafficPage stats={stats} flows={flows} onExportFlows={exportFlows} initialQuery={trafficQuery} />;
      case 'alerts': return <AlertsPage alerts={alerts} onSelectAlert={setSelectedAlert} onAcknowledge={acknowledge} onAcknowledgeAll={acknowledgeAll} onExportAlerts={exportAlerts} />;
      case 'prevention': return <PreventionPage onToast={showToast} />;
      case 'enterprise': return <EnterprisePage onToast={showToast} />;
      case 'map': return <AttackMapPage alerts={alerts} stats={stats} />;
      case 'reports': return <ReportsPage stats={stats} alerts={alerts} onExportReport={exportReport} />;
      case 'system': return <SystemPage stats={stats} interfaces={interfaces} apiOnline={apiOnline} />;
      default: return <OverviewPage stats={stats} alerts={alerts} onNavigate={navigate} onCaptureToggle={toggleCapture} capturing={capturing} onSelectAlert={setSelectedAlert} onAcknowledge={acknowledge} onRefresh={() => loadData(true)} refreshing={refreshing} apiOnline={apiOnline} />;
    }
  };

  return (
    <div className="app-shell">
      {sidebarOpen && <div className="sidebar-overlay" onClick={() => setSidebarOpen(false)} />}
      <aside className={`sidebar ${sidebarOpen ? 'sidebar-open' : ''}`}>
        <div className="brand" onClick={() => navigate('overview')} role="button" tabIndex={0} onKeyDown={(event) => event.key === 'Enter' && navigate('overview')}>
          <span className="brand-mark"><Icon name="shield" size={25} strokeWidth={1.7} /></span>
          <span><strong>AI<span>·</span>NIDS</strong><small>NETWORK SECURITY</small></span>
        </div>
        <div className="sidebar-caption">WORKSPACE</div>
        <nav className="sidebar-nav">
          {navGroups.map((group) => <div className="nav-group" key={group}><div className="nav-group-label">{group}</div>{navigation.filter((item) => item.group === group).map((item) => <button key={item.id} className={`nav-item ${page === item.id ? 'active' : ''}`} onClick={() => navigate(item.id)}><Icon name={item.icon} size={19} /><span>{item.label}</span>{item.id === 'alerts' && activeAlerts > 0 && <em>{activeAlerts}</em>}{page === item.id && <i className="nav-active-line" />}</button>)}</div>)}
        </nav>
        <div className="sidebar-spacer" />
        <div className="sidebar-system-card"><div className="sidebar-system-heading"><span>SYSTEM STATUS</span><StatusDot pulse={capturing} /></div><strong><Icon name="shield" size={16} /> {stats?.data_source === 'synthetic-demo' ? 'AI-NIDS demo workspace' : 'AI-NIDS protected'}</strong><p>{stats?.data_source === 'synthetic-demo' ? 'Synthetic data stream' : capturing ? 'Capture engine active' : 'Capture engine paused'}</p><div className="sidebar-system-meta"><span>{stats?.data_source === 'synthetic-demo' ? 'Python demo' : 'Python API'}</span><span className="online-text">{apiOnline ? 'ONLINE' : 'OFFLINE'}</span></div><div className="sidebar-system-meta"><span>AI inference</span><span className="online-text">{stats?.model_source === 'demo-synthetic' ? 'DEMO' : 'ONLINE'}</span></div></div>
        <button className={`nav-item system-nav ${page === 'system' ? 'active' : ''}`} onClick={() => navigate('system')}><Icon name="settings" size={19} /><span>System health</span>{page === 'system' && <i className="nav-active-line" />}</button>
        <div className="sidebar-user"><span className="user-avatar">SA</span><div><strong>Security Analyst</strong><span>Administrator</span></div><Icon name="more" size={17} /></div>
      </aside>

      <div className="main-shell">
        <header className="topbar">
          <div className="topbar-left"><IconButton icon="menu" label="Open navigation" className="mobile-menu" onClick={() => setSidebarOpen(true)} /><div className="breadcrumb"><span>AI-NIDS</span><Icon name="chevron" size={13} /><strong>{currentLabel}</strong></div></div>
          <div className="topbar-right">
            <label className="global-search"><Icon name="search" size={17} /><input value={globalQuery} onChange={(event) => setGlobalQuery(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { setTrafficQuery(globalQuery); navigate('traffic'); setGlobalQuery(''); } }} placeholder="Search flows…" /><kbd>↵</kbd></label>
            <IconButton icon="bell" label="View alerts" className="notification-button" onClick={() => navigate('alerts')} />{activeAlerts > 0 && <span className="notification-badge">{activeAlerts > 9 ? '9+' : activeAlerts}</span>}
            <span className="topbar-divider" />
            <div className="topbar-status"><StatusDot color={capturing ? 'green' : 'amber'} /><span>{capturing ? 'LIVE' : 'PAUSED'}</span></div>
            <span className="topbar-avatar">SA</span>
          </div>
        </header>
        {!apiOnline && <div className="offline-banner"><Icon name="alert" size={16} /><span>API offline — showing the built-in demo dataset.</span><button onClick={() => loadData(true)}>Retry connection</button></div>}
        <main className="main-content">{renderPage()}</main>
        <footer className="app-footer"><span>Net-Blood · NIDS + NIPS Intrusion Detection &amp; Prevention</span><span><Icon name="lock" size={13} /> Local-first security operations</span></footer>
      </div>
      <AlertDrawer alert={selectedAlert} onClose={() => setSelectedAlert(null)} onAcknowledge={acknowledge} />
      <Toast message={toast} onClose={() => setToast('')} />
    </div>
  );
}
