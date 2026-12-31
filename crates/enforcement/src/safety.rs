//! Safety primitives: severity ordering, protected targets and the global kill-switch.

use serde::{Deserialize, Serialize};

/// Numeric severity rank shared by policy thresholds.
pub fn severity_rank(severity: &str) -> u8 {
    match severity.trim().to_ascii_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

/// Addresses that must never be blocked by automation.
pub const PROTECTED_ADDRESSES: &[&str] = &["127.0.0.1", "0.0.0.0", "::1", "::"];

/// True for loopback / unspecified addresses that are always protected.
pub fn is_protected_address(value: &str) -> bool {
    let host = value.split('/').next().unwrap_or(value).trim();
    PROTECTED_ADDRESSES.contains(&host)
}

/// The global emergency stop. When engaged, no new enforcement decisions are produced.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KillSwitch {
    engaged: bool,
    engaged_at_ms: Option<u64>,
    reason: Option<String>,
}

impl KillSwitch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn engage(&mut self, now_ms: u64, reason: impl Into<String>) {
        self.engaged = true;
        self.engaged_at_ms = Some(now_ms);
        self.reason = Some(reason.into());
    }

    pub fn release(&mut self) {
        self.engaged = false;
        self.engaged_at_ms = None;
        self.reason = None;
    }

    pub fn is_engaged(&self) -> bool {
        self.engaged
    }

    pub fn reason(&self) -> Option<&str> {
        self.reason.as_deref()
    }

    pub fn engaged_at_ms(&self) -> Option<u64> {
        self.engaged_at_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn severity_ordering() {
        assert!(severity_rank("CRITICAL") > severity_rank("HIGH"));
        assert!(severity_rank("HIGH") > severity_rank("MEDIUM"));
        assert_eq!(severity_rank("nonsense"), 0);
    }

    #[test]
    fn loopback_and_unspecified_are_protected() {
        assert!(is_protected_address("127.0.0.1"));
        assert!(is_protected_address("0.0.0.0/0"));
        assert!(is_protected_address("::1"));
        assert!(!is_protected_address("203.0.113.7"));
    }

    #[test]
    fn kill_switch_lifecycle() {
        let mut ks = KillSwitch::new();
        assert!(!ks.is_engaged());
        ks.engage(100, "manual emergency");
        assert!(ks.is_engaged());
        assert_eq!(ks.reason(), Some("manual emergency"));
        ks.release();
        assert!(!ks.is_engaged());
    }
}
