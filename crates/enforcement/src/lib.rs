//! Net-Blood IPS enforcement domain core.
//!
//! This crate is intentionally free of OS and async dependencies so the policy,
//! blocklist, audit and safety logic can be unit-tested anywhere. The privileged
//! `response_agent` crate applies the resulting decisions to real firewalls.

pub mod audit;
pub mod blocklist;
pub mod error;
pub mod model;
pub mod policy;
pub mod safety;

pub use audit::{AuditEvent, AuditLog};
pub use blocklist::{cidr_contains, BlockEntry, Blocklist, TargetKind};
pub use error::EnforcementError;
pub use model::{
    ActionSpec, ActionType, DecisionState, IpsDecision, IpsMode, Policy, TriggerEvent,
};
pub use policy::EnforcementEngine;
pub use safety::{is_protected_address, KillSwitch};
