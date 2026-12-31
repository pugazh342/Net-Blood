//! Inline verdict engine combining rolling features, the seven deterministic
//! Net-Blood rules, allowlist precedence, fail-open/closed and the kill-switch.

use serde::{Deserialize, Serialize};

use alert_engine::rules::{
    BotnetRule, BruteForceRule, DataExfiltrationRule, DetectionRule, DdosVolumeRule,
    PortScanRule, SlowDosRule, SynFloodRule,
};
use enforcement::{cidr_contains, is_protected_address, KillSwitch};
use nids_core::{FlowFeatures, RuleMatch};

use crate::packet::{parse_ethernet, parse_ipv4, LinkType, PacketMeta};
use crate::window::RollingState;

const DEFAULT_WINDOW_MS: u64 = 10_000;

/// Inline operating mode. Safe default is [`InlineMode::Passthrough`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InlineMode {
    /// Forward every packet; evaluate rules without dropping.
    Passthrough,
    /// Record `would_drop` verdicts without dropping packets.
    Monitor,
    /// Drop packets matching high-confidence deterministic rules.
    Enforce,
}

impl Default for InlineMode {
    fn default() -> Self {
        Self::Passthrough
    }
}

/// Behaviour when a packet cannot be parsed or the verdict path errors.
/// Defaults to [`FailPolicy::Open`] (`nft queue-bypass` semantics).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailPolicy {
    Open,
    Closed,
}

impl Default for FailPolicy {
    fn default() -> Self {
        Self::Open
    }
}

/// Verdict returned to the NFQUEUE / AF_XDP binding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Pass,
    WouldDrop,
    Drop,
}

impl Verdict {
    pub fn is_drop(self) -> bool {
        matches!(self, Self::Drop)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineDecision {
    pub verdict: Verdict,
    pub src_ip: String,
    pub dst_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    pub reason: String,
    pub ts_ms: u64,
    pub fail_policy_applied: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineStats {
    pub mode: InlineMode,
    pub fail_policy: FailPolicy,
    pub kill_switch_engaged: bool,
    pub window_ms: u64,
    pub tracked_sources: usize,
    pub allowlist_entries: usize,
}

pub struct InlineVerdictEngine {
    mode: InlineMode,
    fail_policy: FailPolicy,
    kill_switch: KillSwitch,
    allowlist: Vec<String>,
    state: RollingState,
    rules: Vec<Box<dyn DetectionRule>>,
}

impl Default for InlineVerdictEngine {
    fn default() -> Self {
        Self::new(InlineMode::Passthrough, FailPolicy::Open)
    }
}

/// The seven deterministic Net-Blood rules used by the inline fast path.
pub fn default_rules() -> Vec<Box<dyn DetectionRule>> {
    vec![
        Box::new(SynFloodRule::default()),
        Box::new(PortScanRule::default()),
        Box::new(DataExfiltrationRule::default()),
        Box::new(BruteForceRule::default()),
        Box::new(DdosVolumeRule::default()),
        Box::new(SlowDosRule::default()),
        Box::new(BotnetRule),
    ]
}

fn best_rule(rules: &[Box<dyn DetectionRule>], features: &FlowFeatures) -> Option<RuleMatch> {
    rules
        .iter()
        .filter_map(|rule| rule.check(features))
        .max_by(|left, right| {
            left.severity
                .cmp(&right.severity)
                .then_with(|| left.score.total_cmp(&right.score))
        })
}

impl InlineVerdictEngine {
    pub fn new(mode: InlineMode, fail_policy: FailPolicy) -> Self {
        Self {
            mode,
            fail_policy,
            kill_switch: KillSwitch::new(),
            allowlist: Vec::new(),
            state: RollingState::new(DEFAULT_WINDOW_MS),
            rules: default_rules(),
        }
    }

    pub fn with_window_ms(mut self, window_ms: u64) -> Self {
        self.state = RollingState::new(window_ms);
        self
    }

    pub fn set_mode(&mut self, mode: InlineMode) {
        self.mode = mode;
    }

    pub fn set_fail_policy(&mut self, fail_policy: FailPolicy) {
        self.fail_policy = fail_policy;
    }

    pub fn bootstrap_protected(&mut self, allow: &[String]) {
        for pattern in allow {
            let trimmed = pattern.trim();
            if !trimmed.is_empty() && !self.allowlist.iter().any(|p| p == trimmed) {
                self.allowlist.push(trimmed.to_string());
            }
        }
    }

    pub fn engage_kill_switch(&mut self, now_ms: u64, reason: impl Into<String>) {
        self.kill_switch.engage(now_ms, reason);
        self.state.clear();
    }

    pub fn release_kill_switch(&mut self) {
        self.kill_switch.release();
    }

    pub fn stats(&self) -> InlineStats {
        InlineStats {
            mode: self.mode,
            fail_policy: self.fail_policy,
            kill_switch_engaged: self.kill_switch.is_engaged(),
            window_ms: self.state.window_ms(),
            tracked_sources: self.state.source_count(),
            allowlist_entries: self.allowlist.len(),
        }
    }

    fn is_allowed(&self, ip: &str) -> bool {
        is_protected_address(ip)
            || self
                .allowlist
                .iter()
                .any(|pattern| pattern == ip || cidr_contains(pattern, ip))
    }

    fn decision(
        verdict: Verdict,
        src_ip: impl Into<String>,
        dst_ip: impl Into<String>,
        rule: Option<&RuleMatch>,
        reason: impl Into<String>,
        ts_ms: u64,
        fail_policy_applied: bool,
    ) -> InlineDecision {
        InlineDecision {
            verdict,
            src_ip: src_ip.into(),
            dst_ip: dst_ip.into(),
            rule_id: rule.map(|r| r.rule_name.clone()),
            severity: rule.map(|r| r.severity.to_string()),
            reason: reason.into(),
            ts_ms,
            fail_policy_applied,
        }
    }

    fn pass(&self, src: &str, dst: &str, reason: impl Into<String>, ts_ms: u64) -> InlineDecision {
        Self::decision(Verdict::Pass, src, dst, None, reason, ts_ms, false)
    }

    fn fail_decision(&self, ts_ms: u64, detail: &str) -> InlineDecision {
        if self.mode == InlineMode::Passthrough || self.kill_switch.is_engaged() {
            return self.pass("", "", format!("pass-through: {detail}"), ts_ms);
        }
        match self.fail_policy {
            FailPolicy::Open => Self::decision(
                Verdict::Pass,
                "",
                "",
                None,
                format!("fail-open: {detail}"),
                ts_ms,
                true,
            ),
            FailPolicy::Closed => Self::decision(
                Verdict::Drop,
                "",
                "",
                None,
                format!("fail-closed: {detail}"),
                ts_ms,
                true,
            ),
        }
    }

    /// Evaluate one already-parsed packet.
    pub fn evaluate_packet(&mut self, packet: &PacketMeta) -> InlineDecision {
        if self.mode == InlineMode::Passthrough {
            return self.pass(&packet.src_ip, &packet.dst_ip, "inline passthrough", packet.ts_ms);
        }
        if self.kill_switch.is_engaged() {
            return self.pass(&packet.src_ip, &packet.dst_ip, "kill-switch engaged", packet.ts_ms);
        }
        if self.is_allowed(&packet.src_ip) {
            return self.pass(&packet.src_ip, &packet.dst_ip, "allowlisted source", packet.ts_ms);
        }

        let stats = self.state.observe(packet);
        let Some(rule) = best_rule(&self.rules, &stats.features) else {
            return self.pass(&packet.src_ip, &packet.dst_ip, "no rule matched", packet.ts_ms);
        };

        let verdict = if self.mode == InlineMode::Monitor {
            Verdict::WouldDrop
        } else {
            Verdict::Drop
        };
        Self::decision(
            verdict,
            &packet.src_ip,
            &packet.dst_ip,
            Some(&rule),
            format!("{}: {}", rule.rule_name, rule.description),
            packet.ts_ms,
            false,
        )
    }

    /// Parse and evaluate a raw frame; unparseable input follows the fail policy.
    pub fn evaluate_frame(
        &mut self,
        frame: &[u8],
        link_type: LinkType,
        ts_ms: u64,
    ) -> InlineDecision {
        let parsed = match link_type {
            LinkType::Ethernet => parse_ethernet(frame, ts_ms),
            LinkType::RawIp => parse_ipv4(frame, ts_ms),
        };
        match parsed {
            Some(meta) => self.evaluate_packet(&meta),
            None => self.fail_decision(ts_ms, "unparseable packet header"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn_packet(src_ip: &str, ts_ms: u64) -> PacketMeta {
        PacketMeta {
            src_ip: src_ip.into(),
            dst_ip: "10.0.0.14".into(),
            src_port: 43000,
            dst_port: 80,
            protocol: 6,
            tcp_flags: 0x02,
            length: 60,
            ts_ms,
        }
    }

    fn flood(engine: &mut InlineVerdictEngine, src_ip: &str) -> InlineDecision {
        let mut last = engine.pass("init", "init", "init", 1);
        for i in 0..120 {
            last = engine.evaluate_packet(&syn_packet(src_ip, 1_000 + i));
        }
        last
    }

    #[test]
    fn default_passthrough_never_drops() {
        let mut engine = InlineVerdictEngine::default();
        let decision = flood(&mut engine, "203.0.113.7");
        assert_eq!(decision.verdict, Verdict::Pass);
        assert_eq!(engine.stats().mode, InlineMode::Passthrough);
    }

    #[test]
    fn monitor_simulates_and_enforce_drops_syn_flood() {
        let mut engine = InlineVerdictEngine::new(InlineMode::Monitor, FailPolicy::Open);
        let simulated = flood(&mut engine, "203.0.113.7");
        assert_eq!(simulated.verdict, Verdict::WouldDrop);
        assert_eq!(simulated.rule_id.as_deref(), Some("SYN_FLOOD"));
        assert_eq!(simulated.severity.as_deref(), Some("CRITICAL"));

        engine.set_mode(InlineMode::Enforce);
        let dropped = flood(&mut engine, "203.0.113.8");
        assert_eq!(dropped.verdict, Verdict::Drop);
        assert!(dropped.verdict.is_drop());
    }

    #[test]
    fn allowlist_and_protected_addresses_never_drop() {
        let mut engine = InlineVerdictEngine::new(InlineMode::Enforce, FailPolicy::Open);
        engine.bootstrap_protected(&["203.0.113.0/24".into()]);
        assert_eq!(flood(&mut engine, "203.0.113.7").verdict, Verdict::Pass);
        assert_eq!(flood(&mut engine, "127.0.0.1").verdict, Verdict::Pass);
    }

    #[test]
    fn kill_switch_restores_pass() {
        let mut engine = InlineVerdictEngine::new(InlineMode::Enforce, FailPolicy::Closed);
        engine.engage_kill_switch(1, "emergency");
        assert_eq!(engine.evaluate_frame(&[0u8; 4], LinkType::Ethernet, 2).verdict, Verdict::Pass);
        engine.release_kill_switch();
        assert_eq!(flood(&mut engine, "203.0.113.7").verdict, Verdict::Drop);
    }

    #[test]
    fn fail_policy_controls_unparseable_frames() {
        let mut engine = InlineVerdictEngine::new(InlineMode::Enforce, FailPolicy::Open);
        let opened = engine.evaluate_frame(&[0u8; 4], LinkType::Ethernet, 10);
        assert_eq!(opened.verdict, Verdict::Pass);
        assert!(opened.fail_policy_applied);

        engine.set_fail_policy(FailPolicy::Closed);
        let closed = engine.evaluate_frame(&[0u8; 4], LinkType::Ethernet, 11);
        assert_eq!(closed.verdict, Verdict::Drop);
        assert!(closed.fail_policy_applied);
    }

    #[test]
    fn normal_traffic_passes_under_enforce() {
        let mut engine = InlineVerdictEngine::new(InlineMode::Enforce, FailPolicy::Open);
        for i in 0..10 {
            assert_eq!(
                engine.evaluate_packet(&syn_packet("198.51.100.5", 1_000 + i)).verdict,
                Verdict::Pass
            );
        }
        assert_eq!(engine.stats().tracked_sources, 1);
    }
}
