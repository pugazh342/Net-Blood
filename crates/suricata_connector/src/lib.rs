//! Suricata inline (NFQUEUE) connector for Phase 2.
//!
//! Net-Blood acts as the AI/SOC/policy brain while Suricata performs wire-speed
//! inline PASS/DROP verdicts. This crate provides:
//! - **EVE JSON ingestion** (`eve`) — parse alerts and map high-severity events
//!   into the shared `enforcement::TriggerEvent` contract;
//! - **Rule library** (`rules`) — render/parse/stage Suricata rules, including
//!   translations of the seven Net-Blood deterministic rules;
//! - **Configuration builders** (`config`) — nftables NFQUEUE rules with
//!   `bypass` (fail-open) by default, `suricata.yaml` NFQ/EVE snippets,
//!   `suricatasc` commands and Vector/NATS pipeline config;
//! - **Inline manager** (`manager`) — joins EVE signals, allowlist precedence,
//!   kill-switch, hash-chained audit, and the Phase 1 `response_agent` adapter.
//!
//! All OS interaction goes through pure command builders or the opt-in
//! `FirewallAdapter`, so the entire connector is testable on any platform.

pub mod config;
pub mod eve;
pub mod manager;
pub mod rules;

pub use config::{
    eve_pipeline_config, nftables_inline_rules, sighup_args, suricata_nfq_yaml,
    suricatasc_command, SuricataAction,
};
pub use eve::{
    enforcement_signal, parse_line, parse_ndjson, severity_label, EveAlert, EveEvent,
    EnforcementSignal,
};
pub use manager::{InlineConfigStatus, SuricataInlineManager};
pub use rules::{
    netblood_rules, parse_rule_line, RuleAction, RuleLibrary, RuleSource, StagedUpdate,
    SuricataRule,
};
