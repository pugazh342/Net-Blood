//! The enforcement engine: evaluates detection events against policies,
//! respects mode / allowlist / kill-switch / rate cap, and produces decisions.
//!
//! It only manages *logical* block state. Applying it to an OS firewall is the
//! job of the separate `response_agent` crate.

use std::collections::VecDeque;

use crate::blocklist::{classify_target, BlockEntry, Blocklist};
use crate::error::EnforcementError;
use crate::model::*;
use crate::safety::KillSwitch;

const BLOCK_WINDOW_MS: u64 = 60_000;

pub struct EnforcementEngine {
    pub mode: IpsMode,
    pub kill_switch: KillSwitch,
    pub blocklist: Blocklist,
    pub policies: Vec<Policy>,
    pub max_blocks_per_minute: u32,
    recent_blocks_ms: VecDeque<u64>,
    next_seq: u64,
}

impl EnforcementEngine {
    pub fn new(mode: IpsMode) -> Self {
        Self {
            mode,
            kill_switch: KillSwitch::new(),
            blocklist: Blocklist::new(),
            policies: Vec::new(),
            max_blocks_per_minute: 200,
            recent_blocks_ms: VecDeque::new(),
            next_seq: 0,
        }
    }

    pub fn bootstrap_protected(&mut self, extra_allow: &[String]) {
        for pattern in extra_allow {
            self.blocklist.allow(pattern.trim().to_string());
        }
    }

    pub fn set_mode(&mut self, mode: IpsMode) {
        self.mode = mode;
    }

    pub fn engage_kill_switch(&mut self, now_ms: u64, reason: impl Into<String>) {
        self.kill_switch.engage(now_ms, reason);
    }

    pub fn release_kill_switch(&mut self) {
        self.kill_switch.release();
    }

    pub fn add_policy(&mut self, policy: Policy) {
        self.policies.retain(|existing| existing.id != policy.id);
        self.policies.push(policy);
        self.policies.sort_by_key(|policy| -policy.priority);
    }

    pub fn remove_policy(&mut self, id: &str) -> Option<Policy> {
        let index = self.policies.iter().position(|policy| policy.id == id)?;
        Some(self.policies.remove(index))
    }

    fn next_decision_id(&mut self, now_ms: u64) -> String {
        self.next_seq += 1;
        format!("dec-{now_ms}-{:06}", self.next_seq)
    }

    fn rate_budget_available(&mut self, now_ms: u64) -> bool {
        while let Some(oldest) = self.recent_blocks_ms.front() {
            if now_ms.saturating_sub(*oldest) >= BLOCK_WINDOW_MS {
                self.recent_blocks_ms.pop_front();
            } else {
                break;
            }
        }
        if self.recent_blocks_ms.len() as u32 >= self.max_blocks_per_minute {
            return false;
        }
        self.recent_blocks_ms.push_back(now_ms);
        true
    }

    /// Evaluate one detection event. Returns zero or more decisions.
    pub fn evaluate(&mut self, event: &TriggerEvent, now_ms: u64) -> Vec<IpsDecision> {
        if self.kill_switch.is_engaged() || self.mode == IpsMode::Ids || !event.is_attack {
            return Vec::new();
        }

        let Some(policy) = self
            .policies
            .iter()
            .find(|candidate| candidate.matches(event))
            .cloned()
        else {
            return Vec::new();
        };

        let Some(target) = event.src_ip.clone().filter(|value| !value.is_empty()) else {
            return Vec::new();
        };
        if self.blocklist.is_allowed(&target) {
            return Vec::new();
        }

        let ttl = policy
            .actions
            .first()
            .and_then(|spec| spec.ttl_seconds)
            .unwrap_or(policy.ttl_seconds);
        let primary = policy.primary_action();

        // Monitor mode: record what *would* happen, mutate nothing.
        if self.mode == IpsMode::Monitor {
            let id = self.next_decision_id(now_ms);
            return vec![IpsDecision {
                decision_id: id,
                event_id: event.event_id.clone(),
                ts_ms: now_ms,
                mode: self.mode,
                action: primary,
                target,
                ttl_seconds: Some(ttl),
                reason: format!("{} (monitor: would {})", policy.name, primary.as_str()),
                policy_id: policy.id.clone(),
                state: DecisionState::Simulated,
                simulated: true,
            }];
        }

        // Flood protection: shed new blocks once the per-minute cap is reached.
        if !self.rate_budget_available(now_ms) {
            return Vec::new();
        }

        let decision_id = self.next_decision_id(now_ms);
        let entry = BlockEntry {
            target: target.clone(),
            kind: classify_target(&target),
            reason: policy.name.clone(),
            source: format!("event:{}", event.event_id),
            created_ms: now_ms,
            expires_ms: Some(now_ms.saturating_add(ttl.saturating_mul(1000))),
            decision_id: Some(decision_id.clone()),
        };
        if self.blocklist.add(entry).is_err() {
            return Vec::new();
        }

        let mut decisions = vec![IpsDecision {
            decision_id: decision_id.clone(),
            event_id: event.event_id.clone(),
            ts_ms: now_ms,
            mode: self.mode,
            action: primary,
            target: target.clone(),
            ttl_seconds: Some(ttl),
            reason: format!("{} matched {}", policy.name, event.rule_id.clone().unwrap_or_default()),
            policy_id: policy.id.clone(),
            state: DecisionState::Enforced,
            simulated: false,
        }];

        // Companion actions (RST / rate-limit). Block-family actions are already
        // represented by the primary block entry.
        for spec in &policy.actions {
            if spec.action == primary
                || matches!(
                    spec.action,
                    ActionType::BlockSrc
                        | ActionType::BlockDst
                        | ActionType::Block5Tuple
                        | ActionType::Blackhole
                )
            {
                continue;
            }
            let companion_id = self.next_decision_id(now_ms);
            decisions.push(IpsDecision {
                decision_id: companion_id,
                event_id: event.event_id.clone(),
                ts_ms: now_ms,
                mode: self.mode,
                action: spec.action,
                target: target.clone(),
                ttl_seconds: spec.ttl_seconds,
                reason: format!("{} companion action", policy.name),
                policy_id: policy.id.clone(),
                state: DecisionState::Enforced,
                simulated: false,
            });
        }

        decisions
    }

    /// Operator-initiated block (from the UI/API).
    pub fn manual_block(
        &mut self,
        target: &str,
        ttl_seconds: u64,
        reason: &str,
        now_ms: u64,
    ) -> Result<IpsDecision, EnforcementError> {
        if self.blocklist.is_allowed(target) {
            return Err(EnforcementError::ProtectedTarget(target.to_string()));
        }
        let decision_id = self.next_decision_id(now_ms);
        let entry = BlockEntry {
            target: target.to_string(),
            kind: classify_target(target),
            reason: reason.to_string(),
            source: "manual".to_string(),
            created_ms: now_ms,
            expires_ms: Some(now_ms.saturating_add(ttl_seconds.saturating_mul(1000))),
            decision_id: Some(decision_id.clone()),
        };
        self.blocklist.add(entry)?;
        Ok(IpsDecision {
            decision_id,
            event_id: "manual".to_string(),
            ts_ms: now_ms,
            mode: self.mode,
            action: ActionType::BlockSrc,
            target: target.to_string(),
            ttl_seconds: Some(ttl_seconds),
            reason: reason.to_string(),
            policy_id: "manual".to_string(),
            state: DecisionState::Enforced,
            simulated: false,
        })
    }

    pub fn revoke(&mut self, target: &str) -> Option<BlockEntry> {
        self.blocklist.remove(target)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn_event() -> TriggerEvent {
        TriggerEvent {
            event_id: "evt-1".into(),
            rule_id: Some("SYN_FLOOD".into()),
            severity: "CRITICAL".into(),
            confidence: 0.99,
            is_attack: true,
            src_ip: Some("203.0.113.7".into()),
            dst_ip: Some("10.0.0.14".into()),
            src_port: Some(43000),
            dst_port: Some(80),
            protocol: Some("TCP".into()),
            ts_ms: 1_000,
        }
    }

    fn safe_policy() -> Policy {
        Policy {
            id: "p1".into(),
            name: "Edge safe".into(),
            enabled: true,
            rule_ids: vec!["SYN_FLOOD".into()],
            min_severity: "HIGH".into(),
            min_confidence: 0.0,
            ttl_seconds: 900,
            actions: vec![ActionSpec { action: ActionType::BlockSrc, ttl_seconds: Some(900), rate_pps: None }],
            priority: 10,
        }
    }

    #[test]
    fn ids_mode_produces_nothing() {
        let mut engine = EnforcementEngine::new(IpsMode::Ids);
        engine.add_policy(safe_policy());
        assert!(engine.evaluate(&syn_event(), 1_000).is_empty());
    }

    #[test]
    fn monitor_mode_simulates_without_blocking() {
        let mut engine = EnforcementEngine::new(IpsMode::Monitor);
        engine.add_policy(safe_policy());
        let decisions = engine.evaluate(&syn_event(), 1_000);
        assert_eq!(decisions.len(), 1);
        assert!(decisions[0].simulated);
        assert_eq!(decisions[0].state, DecisionState::Simulated);
        assert!(engine.blocklist.is_empty());
    }

    #[test]
    fn safe_mode_enforces_and_blocks() {
        let mut engine = EnforcementEngine::new(IpsMode::Safe);
        engine.add_policy(safe_policy());
        let decisions = engine.evaluate(&syn_event(), 1_000);
        assert_eq!(decisions[0].state, DecisionState::Enforced);
        assert!(engine.blocklist.is_blocked("203.0.113.7", 2_000));
        // TTL expiry
        assert!(!engine.blocklist.is_blocked("203.0.113.7", 1_000_000));
    }

    #[test]
    fn allowlisted_source_is_never_blocked() {
        let mut engine = EnforcementEngine::new(IpsMode::Safe);
        engine.add_policy(safe_policy());
        engine.bootstrap_protected(&["203.0.113.0/24".to_string()]);
        assert!(engine.evaluate(&syn_event(), 1_000).is_empty());
    }

    #[test]
    fn kill_switch_stops_enforcement() {
        let mut engine = EnforcementEngine::new(IpsMode::Safe);
        engine.add_policy(safe_policy());
        engine.engage_kill_switch(500, "emergency");
        assert!(engine.evaluate(&syn_event(), 1_000).is_empty());
    }

    #[test]
    fn low_severity_event_does_not_match_high_policy() {
        let mut engine = EnforcementEngine::new(IpsMode::Safe);
        engine.add_policy(safe_policy());
        let mut event = syn_event();
        event.severity = "LOW".into();
        assert!(engine.evaluate(&event, 1_000).is_empty());
    }
}
