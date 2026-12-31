import React, { useCallback, useEffect, useState } from 'react';
import Icon from './icons.jsx';
import { authHeaders } from './api.js';

async function jget(path) {
  const res = await fetch(path, { headers: { Accept: 'application/json', ...authHeaders() } });
  const text = await res.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  if (!res.ok) throw new Error((body && body.detail) || `HTTP ${res.status}`);
  return body;
}

function Card({ title, children }) {
  return <section className="panel ips-panel"><div className="panel-head"><div><p className="eyebrow">ENTERPRISE</p><h3>{title}</h3></div></div>{children}</section>;
}

export default function EnterprisePage({ onToast }) {
  const [status, setStatus] = useState(null);
  const [bootstrap, setBootstrap] = useState(null);
  const [tenants, setTenants] = useState([]);
  const [sensors, setSensors] = useState([]);
  const [integrations, setIntegrations] = useState([]);
  const [audit, setAudit] = useState(null);
  const [error, setError] = useState('');

  const load = useCallback(async () => {
    setError('');
    try {
      const bs = await jget('/api/v1/enterprise/bootstrap/status');
      setBootstrap(bs);
      if (!bs.configured) {
        setStatus({ configured: false });
        return;
      }
      try {
        const st = await jget('/api/v1/enterprise/status');
        setStatus(st);
        const [t, s, i, a] = await Promise.all([
          jget('/api/v1/enterprise/tenants').catch(() => []),
          jget('/api/v1/enterprise/sensors').catch(() => []),
          jget('/api/v1/enterprise/integrations').catch(() => []),
          jget('/api/v1/enterprise/audit?limit=20').catch(() => null),
        ]);
        setTenants(Array.isArray(t) ? t : []);
        setSensors(Array.isArray(s) ? s : []);
        setIntegrations(Array.isArray(i) ? i : []);
        setAudit(a);
      } catch (e) {
        setStatus({ configured: true, auth_required: true, detail: e.message });
      }
    } catch (e) {
      setError(e.message);
    }
  }, []);

  useEffect(() => { load(); }, [load]);

  return <div className="page-stack ips-page">
    <div className="page-head">
      <div><p className="eyebrow">PHASE 3</p><h2>Enterprise control plane</h2><p className="muted">Multi-tenant RBAC, sensor fleet, SIEM/event bus, and hash-chained audit (opt-in).</p></div>
      <button className="secondary-button" onClick={load}><Icon name="refresh" size={15} /> Refresh</button>
    </div>

    {error && <div className="inline-error">{error}</div>}

    <div className="ips-grid">
      <Card title="Control plane status">
        {!bootstrap ? <p className="muted">Loading…</p> : !bootstrap.configured ? <p className="muted">Enterprise control plane is disabled. Set <code>AI_NIDS_ENTERPRISE=1</code> and configure JWT/OIDC secrets to enable.</p> : status?.auth_required ? <div><p className="muted">Control plane is enabled but this UI session is not authenticated for enterprise APIs.</p><p className="muted">Use <code>/api/v1/enterprise/auth/login</code> (local JWT) or an OIDC bearer token / scoped API key via <code>X-API-Key</code>. Bootstrap available: {String(bootstrap.bootstrap_available)}.</p></div> : <div className="kv-grid">
          <div><span>Configured</span><strong>{String(bootstrap.configured)}</strong></div>
          <div><span>OIDC</span><strong>{String(bootstrap.oidc_enabled)}</strong></div>
          <div><span>Local JWT</span><strong>{String(bootstrap.local_jwt_enabled)}</strong></div>
          <div><span>Tenants</span><strong>{bootstrap.tenants}</strong></div>
          <div><span>Schema</span><strong>{status?.schema_version ?? '—'}</strong></div>
          <div><span>Bus published</span><strong>{status?.bus?.published ?? 0}</strong></div>
          <div><span>SIEM sent/failed</span><strong>{status?.siem?.sent ?? 0}/{status?.siem?.failed ?? 0}</strong></div>
          <div><span>Auth method</span><strong>{status?.auth_method ?? '—'}</strong></div>
        </div>}
      </Card>

      <Card title="Tenants">
        {tenants.length === 0 ? <p className="muted">No tenant data visible (disabled or not authenticated).</p> : <div className="table-wrap"><table className="data-table compact"><thead><tr><th>ID</th><th>Name</th><th>Plan</th><th>Status</th></tr></thead><tbody>{tenants.map(t => <tr key={t.id}><td><code>{t.id}</code></td><td>{t.name}</td><td>{t.plan}</td><td>{t.status}</td></tr>)}</tbody></table></div>}
      </Card>

      <Card title="Sensors">
        {sensors.length === 0 ? <p className="muted">No sensors enrolled.</p> : <div className="table-wrap"><table className="data-table compact"><thead><tr><th>ID</th><th>Name</th><th>Group</th><th>Status</th><th>Version</th></tr></thead><tbody>{sensors.map(s => <tr key={s.id}><td><code>{s.id}</code></td><td>{s.name}</td><td>{s.group_id || '—'}</td><td>{s.status}</td><td>{s.version}</td></tr>)}</tbody></table></div>}
      </Card>

      <Card title="Integrations">
        {integrations.length === 0 ? <p className="muted">No SIEM integrations configured.</p> : <div className="table-wrap"><table className="data-table compact"><thead><tr><th>ID</th><th>Kind</th><th>Name</th><th>Status</th></tr></thead><tbody>{integrations.map(i => <tr key={i.id}><td><code>{i.id}</code></td><td>{i.kind}</td><td>{i.name}</td><td>{i.status}</td></tr>)}</tbody></table></div>}
      </Card>
    </div>

    <Card title="Audit chain">
      {!audit ? <p className="muted">No audit data visible.</p> : <div><p className="muted">Chain valid: <strong>{String(audit.chain_valid)}</strong> · entries: {audit.entries?.length ?? 0}</p><div className="table-wrap"><table className="data-table compact"><thead><tr><th>Seq</th><th>Actor</th><th>Action</th><th>Resource</th><th>Result</th></tr></thead><tbody>{(audit.entries || []).map(e => <tr key={e.seq}><td>{e.seq}</td><td>{e.actor}</td><td>{e.action}</td><td>{e.resource}</td><td>{e.result}</td></tr>)}</tbody></table></div></div>}
    </Card>
  </div>;
}
