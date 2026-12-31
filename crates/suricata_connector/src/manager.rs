//! Suricata inline enforcement manager.
//!
//! Bridges Suricata EVE alerts into the Phase 1 `enforcement` engine and
//! `response_agent` firewall adapters, with allowlist precedence, mode gating,
//! kill-switch, rule staging and a hash-chained audit log.
//!
//! Safe default: no NFQUEUE config enabled, fail-open, `ids` mode, `dry-run`
//! firewall adapter. Generating inline config never changes the host firewall.

use inline_verdict::FailPolicy;
use serde::{Deserialize, Serialize};

use enforcement::{AuditLog, EnforcementEngine, IpsDecision, IpsMode, TriggerEvent};
use response_agent::{DryRunAdapter, FirewallAdapter, ResponseAgent};

use crate::config::{nftables_inline_rules, suricata_nfq_yaml};
use crate::eve::{enforcement_signal, parse_ndjson, EnforcementSignal};
use crate::rules::{RuleLibrary, StagedUpdate, SuricataRule};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineConfigStatus {
    pub inline_enabled: bool,
    pub mode: IpsMode,
    pub kill_switch_engaged: bool,
    pub fail_policy: FailPolicy,
    pub queue_number: u16,
    pub adapter: String,
    pub ai_mode_available: bool,
    pub active_blocks: usize,
    pub allowlist_entries: usize,
    pub rule_count: usize,
    pub audit_events: usize,
    pub chain_valid: bool,
    pub nftables_rules: String,
    pub suricata_yaml: String,
}

pub struct SuricataInlineManager {
    engine: EnforcementEngine,
    rules: RuleLibrary,
    adapter: ResponseAgent,
    audit: AuditLog,
    queue_number: u16,
    fail_policy: FailPolicy,
    inline_enabled: bool,
    ai_mode_allowed: bool,
    eve_path: String,
}

impl Default for SuricataInlineManager {
    fn default() -> Self {
        Self::with_adapter(Box::new(DryRunAdapter::new()))
    }
}

impl SuricataInlineManager {
    pub fn with_adapter(adapter: Box<dyn FirewallAdapter>) -> Self {
        Self {
            engine: EnforcementEngine::new(IpsMode::Ids),
            rules: RuleLibrary::with_netblood_defaults(),
            adapter: ResponseAgent::new(adapter),
            audit: AuditLog::new(),
            queue_number: 0,
            fail_policy: FailPolicy::Open,
            inline_enabled: false,
            ai_mode_allowed: false,
            eve_path: "/var/log/suricata/eve.json".into(),
        }
    }

    pub fn bootstrap_protected(&mut self, allow: &[String]) {
        self.engine.bootstrap_protected(allow);
    }

    pub fn allow_ai_mode(&mut self, allowed: bool) {
        self.ai_mode_allowed = allowed;
    }

    pub fn set_mode(&mut self, mode: IpsMode, now_ms: u64) -> Result<(), String> {
        if mode == IpsMode::Ai && !self.ai_mode_allowed {
            return Err("ai mode requires shadow-validation opt-in".into());
        }
        if self.engine.kill_switch.is_engaged() {
            return Err("kill-switch engaged; release it before changing mode".into());
        }
        let previous = self.engine.mode;
        self.engine.set_mode(mode);
        self.audit.append(
            now_ms, "operator", "mode_change", None, None, "ok",
            format!("{} -> {}", previous.as_str(), mode.as_str()),
        );
        Ok(())
    }

    /// Generate inline config for operator review; never executes nft/Suricata.
    pub fn configure_inline(
        &mut self,
        inline_enabled: bool,
        fail_policy: FailPolicy,
        queue_number: u16,
        now_ms: u64,
    ) -> InlineConfigStatus {
        self.inline_enabled = inline_enabled;
        self.fail_policy = fail_policy;
        self.queue_number = queue_number;
        self.audit.append(
            now_ms, "operator", "inline_config", None, None, "ok",
            format!(
                "inline_enabled={inline_enabled}, fail_policy={:?}, queue={queue_number}",
                fail_policy
            ),
        );
        self.status()
    }

    pub fn engage_kill_switch(&mut self, now_ms: u64, reason: &str) {
        for entry in self.engine.blocklist.clear() {
            let _ = self.adapter.unblock(&entry.target);
        }
        self.engine.engage_kill_switch(now_ms, reason);
        self.engine.set_mode(IpsMode::Ids);
        self.inline_enabled = false;
        self.audit.append(
            now_ms,
            "operator",
            "kill_switch",
            None,
            None,
            "engaged",
            format!("{reason}; mode reverted to ids, inline disabled"),
        );
    }

    pub fn release_kill_switch(&mut self, now_ms: u64) {
        self.engine.release_kill_switch();
        self.audit.append(
            now_ms,
            "operator",
            "kill_switch",
            None,
            None,
            "released",
            "mode stays ids and inline stays disabled until re-enabled",
        );
    }

    pub fn stage_rules(&self, candidates: Vec<SuricataRule>) -> StagedUpdate {
        self.rules.stage(candidates)
    }

    pub fn promote_rules(&mut self, staged: &StagedUpdate, now_ms: u64) -> Result<usize, String> {
        let count = self.rules.promote(staged)?;
        self.audit.append(
            now_ms, "operator", "rule_update", None, None, "ok",
            format!("promoted {count} rules (reload via suricatasc reload-rules or SIGHUP)"),
        );
        Ok(count)
    }

    pub fn render_rules(&self) -> Result<String, String> {
        self.rules.render_enabled()
    }

    pub fn status(&self) -> InlineConfigStatus {
        InlineConfigStatus {
            inline_enabled: self.inline_enabled,
            mode: self.engine.mode,
            kill_switch_engaged: self.engine.kill_switch.is_engaged(),
            fail_policy: self.fail_policy,
            queue_number: self.queue_number,
            adapter: self.adapter.adapter_name().to_string(),
            ai_mode_available: self.ai_mode_allowed,
            active_blocks: self.engine.blocklist.len(),
            allowlist_entries: self.engine.blocklist.allowlist().count(),
            rule_count: self.rules.rules().len(),
            audit_events: self.audit.len(),
            chain_valid: self.audit.verify_chain(),
            nftables_rules: nftables_inline_rules(self.queue_number, self.fail_policy),
            suricata_yaml: suricata_nfq_yaml(self.queue_number, &self.eve_path),
        }
    }

    pub fn audit_events(&self) -> &[enforcement::AuditEvent] {
        self.audit.events()
    }

    /// Ingest Suricata EVE NDJSON and feed high-severity alerts into the IPS plane.
    /// Returns the resulting enforcement decisions (empty in IDS / kill-switch mode).
    pub fn ingest_eve_ndjson(&mut self, input: &str, now_ms: u64) -> Vec<IpsDecision> {
        let (events, _invalid) = parse_ndjson(input);
        let allowlist: Vec<String> = self
            .engine
            .blocklist
            .allowlist()
            .cloned()
            .collect();
        let signals: Vec<EnforcementSignal> = events
            .iter()
            .filter_map(|event| enforcement_signal(event, 2, &allowlist, now_ms))
            .collect();
        let mut decisions = Vec::new();
        for signal in signals {
            let trigger = TriggerEvent {
                event_id: signal.event_id,
                rule_id: Some(signal.rule_id),
                severity: signal.severity,
                confidence: signal.confidence,
                is_attack: true,
                src_ip: Some(signal.src_ip.clone()),
                dst_ip: signal.dst_ip,
                src_port: signal.src_port,
                dst_port: signal.dst_port,
                protocol: signal.protocol,
                ts_ms: signal.ts_ms,
            };
            for mut decision in self.engine.evaluate(&trigger, now_ms) {
                if decision.simulated {
                    self.audit.append(
                        now_ms,
                        "automation",
                        "eve_would_block",
                        Some(decision.target.clone()),
                        Some(decision.decision_id.clone()),
                        "simulated",
                        format!("{} ({})", decision.reason, signal.signature),
                    );
                } else {
                    match self.adapter.apply(&decision) {
                        Ok(reference) => {
                            self.audit.append(
                                now_ms,
                                "automation",
                                "eve_enforce",
                                Some(decision.target.clone()),
                                Some(decision.decision_id.clone()),
                                "enforced",
                                format!(
                                    "{} via {} ({})",
                                    decision.action.as_str(),
                                    self.adapter.adapter_name(),
                                    reference.unwrap_or_default()
                                ),
                            );
                        }
                        Err(err) => {
                            // Roll back logical block when the firewall command fails.
                            decision.state = enforcement::DecisionState::Failed;
                            self.engine.revoke(&decision.target);
                            self.audit.append(
                                now_ms,
                                "automation",
                                "eve_enforce",
                                Some(decision.target.clone()),
                                Some(decision.decision_id.clone()),
                                "failed",
                                err,
                            );
                        }
                    }
                }
                decisions.push(decision);
            }
        }
        decisions
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enforcement::{ActionSpec, ActionType, Policy};

    const SEVERE_EVE: &str = r#"{"timestamp":"2026-12-31T10:11:12Z","event_type":"alert","flow_id":999,"src_ip":"203.0.113.7","dest_ip":"10.0.0.14","src_port":43000,"dest_port":80,"proto":"TCP","alert":{"signature":"ET DOS SYN Flood","signature_id":2000001,"severity":1}}"#;

    fn safe_policy() -> Policy {
        Policy {
            id: "p-inline".into(),
            name: "Inline high severity".into(),
            enabled: true,
            rule_ids: Vec::new(),
            min_severity: "HIGH".into(),
            min_confidence: 0.0,
            ttl_seconds: 900,
            actions: vec![ActionSpec {
                action: ActionType::BlockSrc,
                ttl_seconds: Some(900),
                rate_pps: None,
            }],
            priority: 10,
        }
    }

    #[test]
    fn default_is_safe() {
        let manager = SuricataInlineManager::default();
        let status = manager.status();
        assert_eq!(status.mode, IpsMode::Ids);
        assert_eq!(status.adapter, "dry-run");
        assert!(!status.inline_enabled);
        assert_eq!(status.fail_policy, FailPolicy::Open);
        assert!(status.nftables_rules.contains("bypass"));
        assert!(!status.ai_mode_available);
    }

    #[test]
    fn eve_signal_simulates_then_enforces_by_mode() {
        let mut manager = SuricataInlineManager::default();
        manager.engine.add_policy(safe_policy());
        assert!(manager.set_mode(IpsMode::Monitor, 1_000).is_ok());
        let simulated = manager.ingest_eve_ndjson(SEVERE_EVE, 1_000);
        assert_eq!(simulated.len(), 1);
        assert!(simulated[0].simulated);
        assert!(manager.engine.blocklist.is_empty());

        manager.set_mode(IpsMode::Safe, 2_000).unwrap();
        let enforced = manager.ingest_eve_ndjson(SEVERE_EVE, 2_000);
        assert_eq!(enforced.len(), 1);
        assert_eq!(enforced[0].target, "203.0.113.7");
        assert!(manager.status().chain_valid);
    }

    #[test]
    fn allowlist_and_kill_switch_protect_traffic() {
        let mut manager = SuricataInlineManager::default();
        manager.bootstrap_protected(&["203.0.113.0/24".into()]);
        manager.engine.add_policy(safe_policy());
        manager.set_mode(IpsMode::Safe, 1_000).unwrap();
        assert!(manager.ingest_eve_ndjson(SEVERE_EVE, 1_000).is_empty());

        manager.engine.blocklist.allow_remove("203.0.113.0/24");
        assert_eq!(manager.ingest_eve_ndjson(SEVERE_EVE, 1_000).len(), 1);
        manager.configure_inline(true, FailPolicy::Open, 4, 1_500);
        manager.engage_kill_switch(2_000, "emergency");
        let status = manager.status();
        assert_eq!(status.mode, IpsMode::Ids);
        assert!(!status.inline_enabled);
        assert!(status.kill_switch_engaged);
        assert_eq!(status.active_blocks, 0);
        assert!(manager.ingest_eve_ndjson(SEVERE_EVE, 2_500).is_empty());
    }

    #[test]
    fn ai_mode_is_gated_and_rule_staging_is_audited() {
        let mut manager = SuricataInlineManager::default();
        assert!(manager.set_mode(IpsMode::Ai, 1_000).is_err());
        manager.allow_ai_mode(true);
        assert!(manager.set_mode(IpsMode::Ai, 1_000).is_ok());

        let staged = manager.stage_rules(crate::rules::netblood_rules(
            crate::rules::RuleAction::Drop,
        ));
        assert!(staged.valid);
        assert_eq!(manager.promote_rules(&staged, 2_000).unwrap(), 7);
        assert!(manager.render_rules().unwrap().contains("drop tcp"));
        assert!(manager.status().chain_valid);
    }
}
