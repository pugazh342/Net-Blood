import React, { useCallback, useEffect, useState } from 'react';
import { api } from './api.js';

const ACTIONS = ['alert', 'drop', 'reject', 'pass'];

function CodeBlock({ title, value }) {
  const [open, setOpen] = useState(false);
  const copy = () => {
    try { navigator.clipboard?.writeText(value); } catch { /* clipboard optional */ }
  };
  return (
    <div className="ips-code-box">
      <div className="ips-code-head">
        <button type="button" className="ips-link" onClick={() => setOpen(!open)}>
          {open ? '▾' : '▸'} {title}
        </button>
        <button type="button" className="ips-link" onClick={copy}>Copy</button>
      </div>
      {open && <pre className="ips-code">{value}</pre>}
    </div>
  );
}

export default function InlineSection({ onToast, busy, onChanged }) {
  const [inline, setInline] = useState(null);
  const [rules, setRules] = useState([]);
  const [stageLines, setStageLines] = useState('');
  const [eveInput, setEveInput] = useState('');
  const [eveResult, setEveResult] = useState(null);
  const [config, setConfig] = useState({ enabled: false, dry_run: true, fail_policy: 'open', queue_number: 0 });

  const load = useCallback(async () => {
    try {
      const [s, r] = await Promise.all([
        api('/v1/ips/inline/status'),
        api('/v1/ips/inline/rules'),
      ]);
      setInline(s);
      setRules(r);
      setConfig({
        enabled: Boolean(s.enabled),
        dry_run: Boolean(s.dry_run),
        fail_policy: s.fail_policy || 'open',
        queue_number: Number(s.queue_number || 0),
      });
    } catch (error) {
      if (onToast) onToast(`Inline API error: ${error.message}`);
    }
  }, [onToast]);

  useEffect(() => { load(); }, [load]);

  const run = async (fn, message) => {
    try {
      const result = await fn();
      await load();
      if (onChanged) onChanged();
      if (onToast && message) onToast(message);
      return result;
    } catch (error) {
      if (onToast) onToast(`Inline action failed: ${error.message}`);
      return null;
    }
  };

  const saveConfig = (event) => {
    event.preventDefault();
    run(
      () => api('/v1/ips/inline/config', { method: 'POST', body: JSON.stringify(config) }),
      'Inline configuration saved (nftables/Suricata config generated for operator provisioning)',
    );
  };

  const toggleRule = (rule) => run(
    () => api(`/v1/ips/inline/rules/${encodeURIComponent(rule.id)}/toggle`, {
      method: 'POST', body: JSON.stringify({ enabled: !rule.enabled }),
    }),
    `Rule ${rule.id} ${rule.enabled ? 'disabled' : 'enabled'}`,
  );

  const changeAction = (rule, action) => run(
    () => api(`/v1/ips/inline/rules/${encodeURIComponent(rule.id)}/action`, {
      method: 'POST', body: JSON.stringify({ action }),
    }),
    `Rule ${rule.id} action set to ${action.toUpperCase()}`,
  );

  const stageRules = () => {
    if (!stageLines.trim()) return;
    run(async () => {
      const staged = await api('/v1/ips/inline/rules/stage', {
        method: 'POST', body: JSON.stringify({ lines: stageLines, source: 'custom' }),
      });
      if (!staged.valid) {
        throw new Error(staged.errors.slice(0, 2).join('; '));
      }
      const promoted = await api('/v1/ips/inline/rules/promote', {
        method: 'POST', body: JSON.stringify({ staged }),
      });
      setStageLines('');
      return promoted;
    }, 'Suricata rules staged, validated and promoted');
  };

  const ingestEve = () => {
    if (!eveInput.trim()) return;
    run(async () => {
      const result = await api('/v1/ips/inline/eve', {
        method: 'POST', body: JSON.stringify({ events: eveInput }),
      });
      setEveResult(result);
      return result;
    }, 'Suricata EVE JSON ingested');
  };

  return (
    <section className="ips-card ips-inline-section">
      <header className="ips-card-head">
        <div>
          <h3>Phase 2 · Suricata inline prevention (Linux NFQUEUE)</h3>
          <p>
            Net-Blood acts as the policy/AI brain; Suricata performs wire-speed inline verdicts.
            Inline integration is disabled and fail-open until explicitly enabled; Windows stays reactive-firewall only.
          </p>
        </div>
        <span className={`ips-pill ${inline?.enabled ? 'ips-pill-ok' : 'ips-pill-muted'}`}>
          {inline?.enabled ? (inline?.dry_run ? 'INLINE · DRY-RUN' : 'INLINE · ENFORCING') : 'INLINE DISABLED'}
        </span>
      </header>

      <div className="ips-inline-config">
        <form className="ips-inline-form" onSubmit={saveConfig}>
          <label className="ips-check"><input type="checkbox" checked={config.enabled} onChange={(e) => setConfig({ ...config, enabled: e.target.checked })} /> Enable inline integration</label>
          <label className="ips-check"><input type="checkbox" checked={config.dry_run} onChange={(e) => setConfig({ ...config, dry_run: e.target.checked })} /> Dry-run (simulate only)</label>
          <select value={config.fail_policy} onChange={(e) => setConfig({ ...config, fail_policy: e.target.value })}>
            <option value="open">Fail-open (queue bypass)</option>
            <option value="closed">Fail-closed (HA required)</option>
          </select>
          <label className="ips-check">Queue <input className="ips-num" type="number" min="0" max="65535" value={config.queue_number} onChange={(e) => setConfig({ ...config, queue_number: e.target.value })} /></label>
          <button type="submit" className="ips-btn" disabled={busy}>Apply config</button>
        </form>
      </div>

      <div className="ips-inline-cols">
        <div>
          <h4 className="ips-inline-title">Suricata rule library ({rules.length})</h4>
          <div className="ips-table-wrap ips-table-tall">
            <table className="ips-table">
              <thead><tr><th>ID</th><th>SID</th><th>Message</th><th>Action</th><th>On</th></tr></thead>
              <tbody>
                {rules.map((rule) => (
                  <tr key={rule.id} className={rule.enabled ? '' : 'ips-row-off'}>
                    <td><code>{rule.id}</code></td>
                    <td className="ips-muted">{rule.sid}</td>
                    <td className="ips-reason">{rule.message}</td>
                    <td>
                      <select className="ips-mini-select" value={rule.action} onChange={(e) => changeAction(rule, e.target.value)} disabled={busy}>
                        {ACTIONS.map((a) => <option key={a} value={a}>{a}</option>)}
                      </select>
                    </td>
                    <td>
                      <button type="button" className={`ips-toggle ${rule.enabled ? 'ips-toggle-on' : ''}`} onClick={() => toggleRule(rule)} disabled={busy} aria-pressed={rule.enabled}><span /></button>
                    </td>
                  </tr>
                ))}
                {rules.length === 0 && <tr><td colSpan={5} className="ips-empty">No rules loaded</td></tr>}
              </tbody>
            </table>
          </div>

          <h4 className="ips-inline-title">Stage raw Suricata rules</h4>
          <textarea className="ips-textarea" rows={3} value={stageLines} onChange={(e) => setStageLines(e.target.value)} placeholder={'alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"Probe"; sid:9100999; rev:1;)'} />
          <button type="button" className="ips-btn" onClick={stageRules} disabled={busy || !stageLines.trim()}>Validate &amp; promote</button>
        </div>

        <div>
          <h4 className="ips-inline-title">Ingest Suricata EVE JSON (NDJSON)</h4>
          <textarea className="ips-textarea" rows={4} value={eveInput} onChange={(e) => setEveInput(e.target.value)} placeholder='{"timestamp":"...","event_type":"alert","src_ip":"203.0.113.7","alert":{"severity":1,"signature_id":2000001,"signature":"SYN Flood"}}' />
          <button type="button" className="ips-btn" onClick={ingestEve} disabled={busy || !eveInput.trim()}>Ingest EVE</button>
          {eveResult && (
            <div className="ips-eve-result">
              <PillMini label={`parsed ${eveResult.parsed}`} />
              <PillMini label={`signals ${eveResult.signals.length}`} />
              <PillMini label={`decisions ${eveResult.decisions.length}`} />
              <PillMini label={eveResult.enforced ? 'enforcing' : 'simulated'} tone={eveResult.enforced ? 'ok' : 'muted'} />
            </div>
          )}

          <h4 className="ips-inline-title">Operator-provisioned configs</h4>
          <CodeBlock title="nftables inline table" value={inline?.nftables_rules || ''} />
          <CodeBlock title="suricata.yaml NFQUEUE + EVE" value={inline?.suricata_yaml || ''} />
          <CodeBlock title="Vector → NATS EVE pipeline" value={inline?.eve_pipeline || ''} />
          <CodeBlock title="suricatasc reload command" value={(inline?.suricatasc_reload || []).join(' ')} />
        </div>
      </div>
    </section>
  );
}

function PillMini({ label, tone = 'muted' }) {
  return <span className={`ips-pill ${tone === 'ok' ? 'ips-pill-ok' : 'ips-pill-muted'}`}>{label}</span>;
}
