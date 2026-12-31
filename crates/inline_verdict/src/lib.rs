//! Optional Rust inline fast-path verdict engine (Phase 2).
//!
//! This crate is a platform-independent decision core for NFQUEUE/AF_XDP
//! integration: it parses L3/L4 header metadata, keeps a bounded rolling
//! per-source window, evaluates the seven deterministic `alert_engine` rules
//! against the same 54-feature contract, and returns a PASS / DROP verdict
//! within a microsecond-scale budget.
//!
//! It intentionally contains **no** netfilter/AF_XDP syscalls so it compiles
//! and is fully unit-tested on Linux, macOS and Windows. The Linux NFQUEUE
//! binding (Suricata or a future `nfqueue` adapter) consumes [`InlineDecision`]
//! and enforces [`Verdict::Drop`].
//!
//! Safety defaults mirror the Phase 1 IPS design:
//! - [`InlineMode::Passthrough`] by default (no packet dropping);
//! - [`FailPolicy::Open`] by default (`queue-bypass` semantics);
//! - protected/allowlisted source addresses are never dropped;
//! - the global kill-switch immediately restores PASS for all packets.

pub mod engine;
pub mod packet;
pub mod window;

pub use engine::{
    FailPolicy, InlineDecision, InlineMode, InlineVerdictEngine, InlineStats, Verdict,
};
pub use packet::{parse_ethernet, parse_ipv4, LinkType, PacketMeta};
pub use window::{RollingState, SourceFeatures};
