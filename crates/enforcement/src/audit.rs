//! Append-only enforcement audit log with a lightweight hash chain.
//!
//! The chain is tamper-evident (not cryptographic); a production deployment
//! should additionally ship these records to WORM/central storage.

use serde::{Deserialize, Serialize};

const GENESIS: &str = "0000000000000000";

fn fnv1a64(input: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for byte in input.as_bytes() {
        hash ^= *byte as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{hash:016x}")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub ts_ms: u64,
    pub actor: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
    pub result: String,
    #[serde(default)]
    pub detail: String,
    pub prev_hash: String,
    pub hash: String,
}

#[derive(Debug, Clone, Default)]
pub struct AuditLog {
    events: Vec<AuditEvent>,
    last_hash: String,
}

impl AuditLog {
    pub fn new() -> Self {
        Self { events: Vec::new(), last_hash: GENESIS.to_string() }
    }

    fn digest(
        prev_hash: &str,
        seq: u64,
        ts_ms: u64,
        actor: &str,
        kind: &str,
        target: Option<&str>,
        decision_id: Option<&str>,
        result: &str,
        detail: &str,
    ) -> String {
        let payload = format!(
            "{prev_hash}|{seq}|{ts_ms}|{actor}|{kind}|{}|{}|{result}|{detail}",
            target.unwrap_or(""),
            decision_id.unwrap_or("")
        );
        fnv1a64(&payload)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        ts_ms: u64,
        actor: impl Into<String>,
        kind: impl Into<String>,
        target: Option<String>,
        decision_id: Option<String>,
        result: impl Into<String>,
        detail: impl Into<String>,
    ) -> &AuditEvent {
        let seq = self.events.len() as u64 + 1;
        let actor = actor.into();
        let kind = kind.into();
        let result = result.into();
        let detail = detail.into();
        let hash = Self::digest(
            &self.last_hash,
            seq,
            ts_ms,
            &actor,
            &kind,
            target.as_deref(),
            decision_id.as_deref(),
            &result,
            &detail,
        );
        let event = AuditEvent {
            seq,
            ts_ms,
            actor,
            kind,
            target,
            decision_id,
            result,
            detail,
            prev_hash: self.last_hash.clone(),
            hash: hash.clone(),
        };
        self.events.push(event);
        self.last_hash = hash;
        self.events.last().expect("audit event just inserted")
    }

    pub fn events(&self) -> &[AuditEvent] {
        &self.events
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Recompute the chain; returns false if any record was altered or removed.
    pub fn verify_chain(&self) -> bool {
        let mut previous = GENESIS.to_string();
        for event in &self.events {
            if event.prev_hash != previous {
                return false;
            }
            let expected = Self::digest(
                &event.prev_hash,
                event.seq,
                event.ts_ms,
                &event.actor,
                &event.kind,
                event.target.as_deref(),
                event.decision_id.as_deref(),
                &event.result,
                &event.detail,
            );
            if event.hash != expected {
                return false;
            }
            previous = event.hash.clone();
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_and_verify_chain() {
        let mut log = AuditLog::new();
        log.append(1, "system", "mode_change", None, None, "ok", "ids->safe");
        log.append(2, "automation", "block", Some("203.0.113.7".into()), Some("d1".into()), "enforced", "SYN_FLOOD");
        assert_eq!(log.len(), 2);
        assert!(log.verify_chain());
    }

    #[test]
    fn tampering_breaks_chain() {
        let mut log = AuditLog::new();
        log.append(1, "system", "block", Some("1.2.3.4".into()), None, "ok", "");
        log.events[0].result = "tampered".into();
        assert!(!log.verify_chain());
    }
}
