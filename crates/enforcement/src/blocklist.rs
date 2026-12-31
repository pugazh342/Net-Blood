//! TTL-aware blocklist with allowlist precedence and simple IPv4 CIDR matching.

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::error::EnforcementError;
use crate::safety::is_protected_address;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TargetKind {
    Ip,
    Cidr,
    Tuple,
}

pub fn classify_target(target: &str) -> TargetKind {
    if target.contains('/') {
        TargetKind::Cidr
    } else if target.contains('-') && target.contains(':') {
        TargetKind::Tuple
    } else {
        TargetKind::Ip
    }
}

fn ipv4_bytes(value: &str) -> Option<[u8; 4]> {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 4 {
        return None;
    }
    let mut bytes = [0u8; 4];
    for (index, part) in parts.iter().enumerate() {
        bytes[index] = part.parse().ok()?;
    }
    Some(bytes)
}

/// Returns true if `ip` is contained in an IPv4 CIDR such as `10.0.0.0/8`.
pub fn cidr_contains(cidr: &str, ip: &str) -> bool {
    let Some((network, prefix_text)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(prefix) = prefix_text.parse::<u32>() else {
        return false;
    };
    if prefix > 32 {
        return false;
    }
    let (Some(network_bytes), Some(ip_bytes)) = (ipv4_bytes(network), ipv4_bytes(ip)) else {
        return false;
    };
    if prefix == 0 {
        return true;
    }
    let mask: u32 = (!0u32) << (32 - prefix);
    let network_value = u32::from_be_bytes(network_bytes);
    let ip_value = u32::from_be_bytes(ip_bytes);
    (network_value & mask) == (ip_value & mask)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockEntry {
    pub target: String,
    pub kind: TargetKind,
    pub reason: String,
    pub source: String,
    pub created_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<String>,
}

impl BlockEntry {
    pub fn is_expired(&self, now_ms: u64) -> bool {
        self.expires_ms.map(|expiry| now_ms >= expiry).unwrap_or(false)
    }
}

/// Logical block/allow state. The OS adapters (response_agent) reconcile this
/// state into nftables / Windows Firewall rules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Blocklist {
    entries: HashMap<String, BlockEntry>,
    allow: HashSet<String>,
}

impl Blocklist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add an allowlist pattern (IP or CIDR).
    pub fn allow(&mut self, target: impl Into<String>) {
        self.allow.insert(target.into().trim().to_string());
    }

    pub fn allowlist(&self) -> impl Iterator<Item = &String> {
        self.allow.iter()
    }

    pub fn allow_remove(&mut self, target: &str) {
        self.allow.remove(target.trim());
    }

    /// Remove all logical blocks, returning them so an adapter can revoke them.
    pub fn clear(&mut self) -> Vec<BlockEntry> {
        std::mem::take(&mut self.entries).into_values().collect()
    }

    /// Allowlist wins over any block, including protected loopback addresses.
    pub fn is_allowed(&self, target: &str) -> bool {
        let target = target.trim();
        if is_protected_address(target) || self.allow.contains(target) {
            return true;
        }
        // CIDR allow patterns only apply to plain IP targets.
        if !target.contains('/') && !target.contains('-') {
            for pattern in &self.allow {
                if pattern.contains('/') && cidr_contains(pattern, target) {
                    return true;
                }
            }
        }
        false
    }

    pub fn add(&mut self, entry: BlockEntry) -> Result<(), EnforcementError> {
        if self.is_allowed(&entry.target) {
            return Err(EnforcementError::ProtectedTarget(entry.target.clone()));
        }
        self.entries.insert(entry.target.clone(), entry);
        Ok(())
    }

    pub fn remove(&mut self, target: &str) -> Option<BlockEntry> {
        self.entries.remove(target)
    }

    pub fn get(&self, target: &str) -> Option<&BlockEntry> {
        self.entries.get(target)
    }

    pub fn is_blocked(&self, target: &str, now_ms: u64) -> bool {
        if self.is_allowed(target) {
            return false;
        }
        self.entries
            .get(target)
            .map(|entry| !entry.is_expired(now_ms))
            .unwrap_or(false)
    }

    /// Remove and return expired entries so an adapter can revoke their OS rules.
    pub fn revoke_expired(&mut self, now_ms: u64) -> Vec<BlockEntry> {
        let expired: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, entry)| entry.is_expired(now_ms))
            .map(|(target, _)| target.clone())
            .collect();
        expired
            .into_iter()
            .filter_map(|target| self.entries.remove(&target))
            .collect()
    }

    pub fn active_entries(&self, now_ms: u64) -> Vec<&BlockEntry> {
        self.entries
            .values()
            .filter(|entry| !entry.is_expired(now_ms))
            .collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(target: &str, expires_ms: Option<u64>) -> BlockEntry {
        BlockEntry {
            target: target.to_string(),
            kind: classify_target(target),
            reason: "test".into(),
            source: "test".into(),
            created_ms: 0,
            expires_ms,
            decision_id: None,
        }
    }

    #[test]
    fn allowlist_overrides_block() {
        let mut list = Blocklist::new();
        list.allow("203.0.113.10");
        assert!(list.add(entry("203.0.113.10", None)).is_err());
        assert!(!list.is_blocked("203.0.113.10", 10));
    }

    #[test]
    fn cidr_allowlist_matches_hosts() {
        let mut list = Blocklist::new();
        list.allow("10.0.0.0/8");
        assert!(list.is_allowed("10.1.2.3"));
        assert!(!list.is_allowed("192.168.1.1"));
        assert!(list.add(entry("10.1.2.3", None)).is_err());
    }

    #[test]
    fn ttl_expiry_and_revocation() {
        let mut list = Blocklist::new();
        list.add(entry("198.51.100.7", Some(1_000))).unwrap();
        assert!(list.is_blocked("198.51.100.7", 500));
        assert!(!list.is_blocked("198.51.100.7", 1_500));
        let revoked = list.revoke_expired(1_500);
        assert_eq!(revoked.len(), 1);
        assert!(list.is_empty());
    }

    #[test]
    fn protected_loopback_cannot_be_blocked() {
        let mut list = Blocklist::new();
        assert!(list.add(entry("127.0.0.1", None)).is_err());
    }
}
