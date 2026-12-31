import React, { useCallback, useEffect, useRef, useState } from 'react';
import { api, formatClock } from './api.js';
import InlineSection from './InlinePage.jsx';

const MODES = [
  { id: 'ids', label: 'IDS only', hint: 'Detect & alert — no blocking' },
  { id: 'monitor', label: 'Monitor', hint: 'Record would-block decisions' },
  { id: 'safe', label: 'Safe IPS', hint: 'Block high-confidence rule attacks' },
  { id: 'ai', label: 'AI IPS', hint: 'Include ML decisions (gated)' },
];

const STATE_CLASS = { enforced: 'ips-pill-enforced', simulated: 'ips-pill-simulated', failed: 'ips-pill-failed', revoked: 'ips-pill-revoked', expired: 'ips-pill-expired' };

function timeLabel(ts) {
  if (!ts) return '—';
  try { return new Date(Number(ts)).toLocaleTimeString('en-US', { hour12: false }); } catch { return '—'; }
}

function Card({ title, subtitle, action, children }) {
  return (
    <section className="ips-card">
      <header className="ips-card-head">
        <div>
          <h3>{title}</h3>
          {subtitle && <p>{subtitle}</p>}
        </div>
        {action}
      </header>
      {children}
    </section>
  );
}

function Pill({ children, className = '' }) {
  return <span className={`ips-pill ${className}`}>{children}</span>;
}

export default function PreventionPage({ onToast }) {
  const [status, setStatus] = useState(null);
  const [policies, setPolicies] = useState([]);
  const [blocklist, setBlocklist] = useState([]);
  const [allowlist, setAllowlist] = useState([]);
  const [decisions, setDecisions] = useState([]);
  const [audit, setAudit] = useState([]);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [blockTarget, setBlockTarget] = useState('');
  const [blockTtl, setBlockTtl] = useState(900);
  const [allowTarget, setAllowTarget] = useState('');
  const timer = useRef(null);

  const load = useCallback(async (silent = true) => {
    try {
      const [s, p, b, a, d, au] = await Promise.all([
        api('/v1/ips/status'),
        api('/v1/ips/policies'),
        api('/v1/ips/blocklist'),
        api('/v1/ips/allowlist'),
        api('/v1/ips/decisions?limit=50'),
        api('/v1/ips/audit?limit=50'),
      ]);
      setStatus(s); setPolicies(p); setBlocklist(b); setAllowlist(a); setDecisions(d); setAudit(au);
    } catch (error) {
      if (!silent && onToast) onToast(`IPS API error: ${error.message}`);
    } finally {
      setLoading(false);
    }
  }, [onToast]);

  useEffect(() => {
    load();
    timer.current = window.setInterval(() => { if (!document.hidden) load(); }, 3000);
    return () => window.clearInterval(timer.current);
  }, [load]);

  const run = useCallback(async (fn, success) => {
    setBusy(true);
    try {
      await fn();
      await load();
      if (onToast && success) onToast(success);
    } catch (error) {
      if (onToast) onToast(`IPS action failed: ${error.message}`);
    } finally {
      setBusy(false);
    }
  }, [load, onToast]);

  const setMode = (mode) => run(
    () => api('/v1/ips/mode', { method: 'POST', body: JSON.stringify({ mode }) }),
    `IPS mode set to ${mode.toUpperCase()}`,
  );

  const toggleKillSwitch = () => {
    const engaged = !status?.kill_switch?.engaged;
    if (engaged && !window.confirm('Engage the KILL SWITCH? This immediately removes all Net-Blood firewall blocks and stops new enforcement.')) return;
    run(
      () => api('/v1/ips/kill-switch', { method: 'POST', body: JSON.stringify({ engaged, reason: engaged ? 'Operator kill-switch from dashboard' : 'Operator resumed enforcement' }) }),
      engaged ? 'Kill-switch engaged — blocks revoked, mode reverted to IDS' : 'Kill-switch released — mode stays IDS until re-enabled',
    );
  };

  const addBlock = (event) => {
    event.preventDefault();
    const target = blockTarget.trim();
    if (!target) return;
    run(
      () => api('/v1/ips/blocklist', { method: 'POST', body: JSON.stringify({ target, ttl_seconds: Number(blockTtl) || 900, reason: 'Manual block from Prevention console' }) }),
      `Blocked ${target}`,
    ).then(() => setBlockTarget(''));
  };

  const revoke = (target) => run(
    () => api('/v1/ips/blocklist/revoke', { method: 'POST', body: JSON.stringify({ target }) }),
    `Revoked block for ${target}`,
  );

  const addAllow = (event) => {
    event.preventDefault();
    const target = allowTarget.trim();
    if (!target) return;
    run(
      () => api('/v1/ips/allowlist', { method: 'POST', body: JSON.stringify({ target, reason: 'Allowlisted from Prevention console' }) }),
      `Allowlisted ${target}`,
    ).then(() => setAllowTarget(''));
  };

  const removeAllow = (target) => run(
    () => api('/v1/ips/allowlist/remove', { method: 'POST', body: JSON.stringify({ target }) }),
    `Removed ${target} from allowlist`,
  );

  const togglePolicy = (policy) => run(
    () => api(`/v1/ips/policies/${policy.id}/toggle`, { method: 'POST', body: JSON.stringify({ enabled: !policy.enabled }) }),
    `Policy "${policy.name}" ${policy.enabled ? 'disabled' : 'enabled'}`,
  );

  const mode = status?.mode || 'ids';
  const killEngaged = status?.kill_switch?.engaged;
  const counts = status?.counts || {};

  return (
    <div className="ips-page">
      <div className="ips-page-head">
        <div>
          <p className="ips-eyebrow">PREVENTION / INTRUSION PREVENTION</p>
          <h2>Prevention &amp; Response</h2>
          <p className="ips-sub">
            NIDS + NIPS control plane. Enforcement uses the <strong>{status?.adapter || '…'}</strong> adapter.
            Default mode is <strong>IDS</strong> — switch to <strong>Monitor</strong> to simulate, then <strong>Safe IPS</strong> to block.
          </p>
        </div>
        <button
          type="button"
          className={`ips-kill ${killEngaged ? 'ips-kill-on' : ''}`}
          onClick={toggleKillSwitch}
          disabled={busy || loading}
        >
          <span className="ips-kill-dot" />
          {killEngaged ? 'KILL-SWITCH ENGAGED' : 'EMERGENCY KILL-SWITCH'}
        </button>
      </div>

      {killEngaged && (
        <div className="ips-banner ips-banner-danger">
          Kill-switch is active{status?.kill_switch?.reason ? ` — ${status.kill_switch.reason}` : ''}. All managed firewall rules were removed and new blocks are suppressed.
        </div>
      )}

      <div className="ips-mode-bar">
        {MODES.map((item) => {
          const locked = item.id === 'ai' && !status?.ai_mode_available;
          return (
            <button
              key={item.id}
              type="button"
              className={`ips-mode-btn ${mode === item.id ? 'ips-mode-active' : ''} ${item.id === 'safe' || item.id === 'ai' ? 'ips-mode-enforce' : ''} ${locked ? 'ips-mode-locked' : ''}`}
              onClick={() => setMode(item.id)}
              disabled={busy || killEngaged || locked}
              title={locked ? 'Locked until shadow-validation gates pass (AI_NIDS_IPS_AI_MODE=1)' : item.hint}
            >
              <strong>{item.label}{locked ? ' 🔒' : ''}</strong>
              <span>{locked ? 'Locked — Phase 4 shadow gate' : item.hint}</span>
            </button>
          );
        })}
      </div>

      <div className="ips-stat-grid">
        <div className="ips-stat"><span>Active blocks</span><strong>{counts.active_blocks ?? 0}</strong></div>
        <div className="ips-stat"><span>Allowlist entries</span><strong>{counts.allowlist ?? 0}</strong></div>
        <div className="ips-stat"><span>Policies</span><strong>{counts.policies ?? 0}</strong></div>
        <div className="ips-stat"><span>Decisions</span><strong>{counts.decisions ?? 0}</strong></div>
        <div className="ips-stat"><span>Audit events</span><strong>{counts.audit_events ?? 0}</strong></div>
        <div className="ips-stat"><span>Audit chain</span><strong className={status?.chain_valid ? 'ips-ok' : 'ips-bad'}>{status?.chain_valid ? 'VALID' : 'BROKEN'}</strong></div>
      </div>

      <div className="ips-grid">
        <Card title="Blocked targets" subtitle="Active time-bound blocklist enforced on sensors">
          <form className="ips-inline-form" onSubmit={addBlock}>
            <input value={blockTarget} onChange={(e) => setBlockTarget(e.target.value)} placeholder="IP / CIDR (e.g. 203.0.113.7)" />
            <select value={blockTtl} onChange={(e) => setBlockTtl(e.target.value)}>
              <option value={300}>5 min</option>
              <option value={900}>15 min</option>
              <option value={3600}>1 hour</option>
              <option value={86400}>24 hours</option>
            </select>
            <button type="submit" className="ips-btn ips-btn-danger" disabled={busy}>Block</button>
          </form>
          <div className="ips-table-wrap">
            <table className="ips-table">
              <thead><tr><th>Target</th><th>Reason</th><th>Expires</th><th /></tr></thead>
              <tbody>
                {blocklist.length === 0 && <tr><td colSpan={4} className="ips-empty">No active blocks</td></tr>}
                {blocklist.map((entry) => (
                  <tr key={entry.target}>
                    <td><code>{entry.target}</code><Pill className="ips-pill-muted">{entry.kind}</Pill></td>
                    <td className="ips-muted">{entry.reason}</td>
                    <td className="ips-muted">{entry.expires_ms ? formatClock(entry.expires_ms) : 'permanent'}</td>
                    <td className="ips-ta-right"><button className="ips-link-danger" onClick={() => revoke(entry.target)} disabled={busy}>Revoke</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Allowlist" subtitle="Trusted IPs/CIDRs that automation can never block">
          <form className="ips-inline-form" onSubmit={addAllow}>
            <input value={allowTarget} onChange={(e) => setAllowTarget(e.target.value)} placeholder="IP / CIDR (e.g. 10.0.0.0/8)" />
            <button type="submit" className="ips-btn" disabled={busy}>Allow</button>
          </form>
          <div className="ips-table-wrap">
            <table className="ips-table">
              <thead><tr><th>Pattern</th><th>Reason</th><th /></tr></thead>
              <tbody>
                {allowlist.length === 0 && <tr><td colSpan={3} className="ips-empty">No custom allowlist entries</td></tr>}
                {allowlist.map((entry) => (
                  <tr key={entry.target}>
                    <td><code>{entry.target}</code></td>
                    <td className="ips-muted">{entry.reason}</td>
                    <td className="ips-ta-right"><button className="ips-link" onClick={() => removeAllow(entry.target)} disabled={busy}>Remove</button></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Prevention policies" subtitle="Which detections become enforcement actions">
          <div className="ips-policy-list">
            {policies.map((policy) => (
              <div key={policy.id} className={`ips-policy ${policy.enabled ? '' : 'ips-policy-off'}`}>
                <div className="ips-policy-main">
                  <strong>{policy.name}</strong>
                  <span className="ips-muted">
                    {(policy.rule_ids || []).length ? policy.rule_ids.join(', ') : 'all rules'} · ≥ {policy.min_severity} · TTL {policy.ttl_seconds}s
                  </span>
                </div>
                <button
                  type="button"
                  className={`ips-toggle ${policy.enabled ? 'ips-toggle-on' : ''}`}
                  onClick={() => togglePolicy(policy)}
                  disabled={busy}
                  aria-pressed={policy.enabled}
                >
                  <span />
                </button>
              </div>
            ))}
            {policies.length === 0 && <p className="ips-empty">No policies</p>}
          </div>
        </Card>

        <Card title="Recent decisions" subtitle="Policy evaluations and enforcement state">
          <div className="ips-table-wrap ips-table-tall">
            <table className="ips-table">
              <thead><tr><th>Time</th><th>Target</th><th>Action</th><th>Mode</th><th>State</th><th>Reason</th></tr></thead>
              <tbody>
                {decisions.length === 0 && <tr><td colSpan={6} className="ips-empty">No decisions yet — switch to Monitor and replay an attack</td></tr>}
                {decisions.map((d) => (
                  <tr key={d.decision_id}>
                    <td className="ips-muted ips-nowrap">{timeLabel(d.ts_ms)}</td>
                    <td><code>{d.target}</code></td>
                    <td>{d.action}</td>
                    <td><Pill className="ips-pill-muted">{d.mode}</Pill></td>
                    <td><Pill className={STATE_CLASS[d.state] || ''}>{d.state}</Pill></td>
                    <td className="ips-muted ips-reason">{d.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>

        <Card title="Enforcement audit" subtitle="Append-only, hash-chained action trail" action={<Pill className={status?.chain_valid ? 'ips-pill-ok' : 'ips-pill-bad'}>{status?.chain_valid ? 'CHAIN VALID' : 'CHAIN ERROR'}</Pill>}>
          <div className="ips-table-wrap ips-table-tall">
            <table className="ips-table">
              <thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Event</th><th>Target</th><th>Result</th><th>Detail</th></tr></thead>
              <tbody>
                {audit.length === 0 && <tr><td colSpan={7} className="ips-empty">No audit events</td></tr>}
                {audit.map((e) => (
                  <tr key={e.seq}>
                    <td className="ips-muted">{e.seq}</td>
                    <td className="ips-muted ips-nowrap">{timeLabel(e.ts_ms)}</td>
                    <td>{e.actor}</td>
                    <td>{e.kind}</td>
                    <td><code>{e.target || '—'}</code></td>
                    <td><Pill className={e.result === 'ok' || e.result === 'enforced' ? 'ips-pill-ok' : e.result === 'failed' ? 'ips-pill-bad' : 'ips-pill-muted'}>{e.result}</Pill></td>
                    <td className="ips-muted ips-reason">{e.detail}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      </div>

      <div className="ips-inline-wrap">
        <InlineSection onToast={onToast} busy={busy} onChanged={load} />
      </div>
    </div>
  );
}
