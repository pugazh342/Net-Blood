//! Shared IPS domain model: modes, actions, triggering events, policies and decisions.

use serde::{Deserialize, Serialize};

/// Global IPS operating mode. The product ships in [`IpsMode::Ids`] by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpsMode {
    /// Detection only — no decisions are produced.
    Ids,
    /// Evaluate policy and record simulated "would-block" decisions; change nothing.
    Monitor,
    /// Enforce only policy-mapped deterministic high-confidence rules.
    Safe,
    /// Additionally enforce ML/intel-driven decisions (gated by shadow validation).
    Ai,
}

impl Default for IpsMode {
    fn default() -> Self {
        Self::Ids
    }
}

impl IpsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ids => "ids",
            Self::Monitor => "monitor",
            Self::Safe => "safe",
            Self::Ai => "ai",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "ids" => Some(Self::Ids),
            "monitor" => Some(Self::Monitor),
            "safe" => Some(Self::Safe),
            "ai" => Some(Self::Ai),
            _ => None,
        }
    }

    /// True when the mode changes system state (firewall/blocklist).
    pub fn enforces(self) -> bool {
        matches!(self, Self::Safe | Self::Ai)
    }
}

/// The concrete prevention action an agent should apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionType {
    Allow,
    Alert,
    BlockSrc,
    BlockDst,
    Block5Tuple,
    RateLimit,
    TcpRst,
    Blackhole,
    Quarantine,
}

impl ActionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Alert => "alert",
            Self::BlockSrc => "block_src",
            Self::BlockDst => "block_dst",
            Self::Block5Tuple => "block_5tuple",
            Self::RateLimit => "rate_limit",
            Self::TcpRst => "tcp_rst",
            Self::Blackhole => "blackhole",
            Self::Quarantine => "quarantine",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionSpec {
    pub action: ActionType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_pps: Option<u64>,
}

/// A detection event fed into the policy engine. Mirrors the alert/rule output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerEvent {
    pub event_id: String,
    #[serde(default)]
    pub rule_id: Option<String>,
    /// LOW | MEDIUM | HIGH | CRITICAL
    pub severity: String,
    #[serde(default)]
    pub confidence: f64,
    #[serde(default)]
    pub is_attack: bool,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    pub ts_ms: u64,
}

/// A policy maps matching detections to prevention actions.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub id: String,
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Empty list means "any rule".
    #[serde(default)]
    pub rule_ids: Vec<String>,
    /// Minimum severity rank required (inclusive).
    #[serde(default = "default_min_severity")]
    pub min_severity: String,
    #[serde(default)]
    pub min_confidence: f64,
    #[serde(default = "default_ttl")]
    pub ttl_seconds: u64,
    #[serde(default)]
    pub actions: Vec<ActionSpec>,
    /// Higher priority wins when multiple policies match.
    #[serde(default)]
    pub priority: i32,
}

fn default_true() -> bool {
    true
}
fn default_min_severity() -> String {
    "HIGH".to_string()
}
fn default_ttl() -> u64 {
    900
}

impl Policy {
    /// Whether this policy applies to the event (rule, severity and confidence gates).
    pub fn matches(&self, event: &TriggerEvent) -> bool {
        if !self.enabled || !event.is_attack {
            return false;
        }
        if !self.rule_ids.is_empty() {
            let Some(rule) = event.rule_id.as_deref() else {
                return false;
            };
            if !self.rule_ids.iter().any(|candidate| candidate == rule) {
                return false;
            }
        }
        if crate::safety::severity_rank(&event.severity)
            < crate::safety::severity_rank(&self.min_severity)
        {
            return false;
        }
        if event.confidence < self.min_confidence {
            return false;
        }
        true
    }

    /// Primary block action for this policy, defaulting to blocking the source IP.
    pub fn primary_action(&self) -> ActionType {
        self.actions
            .iter()
            .map(|spec| spec.action)
            .find(|action| {
                matches!(
                    action,
                    ActionType::BlockSrc
                        | ActionType::BlockDst
                        | ActionType::Block5Tuple
                        | ActionType::Blackhole
                )
            })
            .unwrap_or(ActionType::BlockSrc)
    }
}

/// Lifecycle state of an enforcement decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionState {
    Simulated,
    Approved,
    Enforced,
    Failed,
    Expired,
    Revoked,
    RolledBack,
}

impl DecisionState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "simulated",
            Self::Approved => "approved",
            Self::Enforced => "enforced",
            Self::Failed => "failed",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::RolledBack => "rolled_back",
        }
    }
}

/// The output of policy evaluation. In monitor mode `simulated=true` and the
/// blocklist is not mutated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpsDecision {
    pub decision_id: String,
    pub event_id: String,
    pub ts_ms: u64,
    pub mode: IpsMode,
    pub action: ActionType,
    pub target: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
    pub reason: String,
    pub policy_id: String,
    pub state: DecisionState,
    pub simulated: bool,
}
