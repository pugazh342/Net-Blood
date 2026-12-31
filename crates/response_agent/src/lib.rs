//! Privileged response-agent adapter layer.
//!
//! The policy/blocklist/audit logic lives in the `enforcement` crate. This crate
//! knows how to translate a decision into an OS firewall action:
//! - Linux: nftables set elements (with timeouts) / ipset fallback;
//! - Windows: Windows Defender Firewall (`netsh advfirewall`) rules.
//!
//! `DryRunAdapter` is the safe default used by tests and the appliance demo; it
//! records intended actions without touching the OS. The real adapters only
//! execute when explicitly selected by a privileged agent service.

use std::process::Command;
use std::sync::Mutex;

use enforcement::{ActionType, IpsDecision};

/// A firewall backend capable of blocking and later revoking a target.
pub trait FirewallAdapter: Send + Sync {
    fn name(&self) -> &str;
    /// Apply a block and return a stable rule reference for later revocation.
    fn block(&self, target: &str, ttl_seconds: u64) -> Result<String, String>;
    /// Revoke a previously applied block by its reference.
    fn unblock(&self, reference: &str) -> Result<(), String>;
}

/// Orchestrates applying IPS decisions through a chosen firewall adapter.
pub struct ResponseAgent {
    adapter: Box<dyn FirewallAdapter>,
}

impl ResponseAgent {
    pub fn new(adapter: Box<dyn FirewallAdapter>) -> Self {
        Self { adapter }
    }

    /// Safe demo/test agent: records actions without changing the OS firewall.
    pub fn dry_run() -> Self {
        Self::new(Box::new(DryRunAdapter::new()))
    }

    pub fn adapter_name(&self) -> &str {
        self.adapter.name()
    }

    /// Revoke a previously applied firewall rule by its reference.
    pub fn unblock(&self, reference: &str) -> Result<(), String> {
        self.adapter.unblock(reference)
    }

    /// Apply an enforced decision. Block-family actions become firewall rules;
    /// companion actions such as TCP RST / rate-limit are acknowledged but not
    /// yet implemented by the OS adapters. Returns the rule reference, if any.
    pub fn apply(&self, decision: &IpsDecision) -> Result<Option<String>, String> {
        match decision.action {
            ActionType::BlockSrc
            | ActionType::BlockDst
            | ActionType::Block5Tuple
            | ActionType::Blackhole => {
                let ttl = decision.ttl_seconds.unwrap_or(900);
                let reference = self.adapter.block(&decision.target, ttl)?;
                Ok(Some(reference))
            }
            _ => Ok(None),
        }
    }
}

/// Sanitize an arbitrary target into a stable Windows rule-name suffix.
pub fn sanitize_rule_name(target: &str) -> String {
    target
        .chars()
        .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '-' })
        .collect::<String>()
        .trim_matches('-')
        .to_string()
}

// ---------------------------------------------------------------------------
// Linux nftables command construction (pure, unit-tested)
// ---------------------------------------------------------------------------

/// Build the argv for adding a timeout-bounded source block to the Net-Blood set.
pub fn nft_add_args(target: &str, ttl_seconds: u64) -> (String, Vec<String>) {
    let spec = format!("{{ {target} timeout {ttl_seconds}s }}");
    (
        "nft".to_string(),
        vec![
            "add".into(), "element".into(), "inet".into(), "netblood".into(),
            "nb_block_src".into(), spec,
        ],
    )
}

/// Build the argv for removing a source block from the Net-Blood set.
pub fn nft_delete_args(target: &str) -> (String, Vec<String>) {
    let spec = format!("{{ {target} }}");
    (
        "nft".to_string(),
        vec![
            "delete".into(), "element".into(), "inet".into(), "netblood".into(),
            "nb_block_src".into(), spec,
        ],
    )
}

pub struct NftAdapter;

impl FirewallAdapter for NftAdapter {
    fn name(&self) -> &str {
        "nftables"
    }

    fn block(&self, target: &str, ttl_seconds: u64) -> Result<String, String> {
        let (program, args) = nft_add_args(target, ttl_seconds);
        let status = Command::new(program).args(&args).status().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(format!("nft:nb_block_src:{target}"))
        } else {
            Err(format!("nft add element failed: {status}"))
        }
    }

    fn unblock(&self, reference: &str) -> Result<(), String> {
        let target = reference.rsplit(':').next().unwrap_or(reference);
        let (program, args) = nft_delete_args(target);
        let status = Command::new(program).args(&args).status().map_err(|e| e.to_string())?;
        if status.success() {
            Ok(())
        } else {
            Err(format!("nft delete element failed: {status}"))
        }
    }
}

// ---------------------------------------------------------------------------
// Windows Defender Firewall (netsh) command construction (pure, unit-tested)
// ---------------------------------------------------------------------------

pub fn netsh_rule_name(target: &str, direction: &str) -> String {
    format!("NetBlood-Block-{}-{direction}", sanitize_rule_name(target))
}

/// Build the argv for one directional Windows block rule.
pub fn netsh_add_args(target: &str, direction: &str) -> (String, Vec<String>) {
    let name = netsh_rule_name(target, direction);
    (
        "netsh".to_string(),
        vec![
            "advfirewall".into(), "firewall".into(), "add".into(), "rule".into(),
            format!("name={name}"),
            format!("dir={direction}"),
            "action=block".into(),
            format!("remoteip={target}"),
            "enable=yes".into(),
            "profile=any".into(),
        ],
    )
}

pub fn netsh_delete_args(target: &str, direction: &str) -> (String, Vec<String>) {
    let name = netsh_rule_name(target, direction);
    (
        "netsh".to_string(),
        vec![
            "advfirewall".into(), "firewall".into(), "delete".into(), "rule".into(),
            format!("name={name}"),
        ],
    )
}

pub struct WindowsFirewallAdapter;

impl FirewallAdapter for WindowsFirewallAdapter {
    fn name(&self) -> &str {
        "windows-firewall"
    }

    fn block(&self, target: &str, _ttl_seconds: u64) -> Result<String, String> {
        // Block both inbound and outbound for the remote address.
        for direction in ["in", "out"] {
            let (program, args) = netsh_add_args(target, direction);
            let status = Command::new(program).args(&args).status().map_err(|e| e.to_string())?;
            if !status.success() {
                return Err(format!("netsh add rule ({direction}) failed: {status}"));
            }
        }
        Ok(format!("winfw:{}", sanitize_rule_name(target)))
    }

    fn unblock(&self, reference: &str) -> Result<(), String> {
        let target = reference.trim_start_matches("winfw:");
        // The rule name embeds the sanitized target; delete by the known names.
        for direction in ["in", "out"] {
            let name = format!("NetBlood-Block-{target}-{direction}");
            let status = Command::new("netsh")
                .args(["advfirewall", "firewall", "delete", "rule", &format!("name={name}")])
                .status()
                .map_err(|e| e.to_string())?;
            if !status.success() {
                return Err(format!("netsh delete rule ({direction}) failed: {status}"));
            }
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Safe dry-run adapter (default for demo, tests and CI)
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
pub struct DryRunAdapter {
    applied: Mutex<Vec<(String, String)>>,
}

impl DryRunAdapter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn applied(&self) -> Vec<(String, String)> {
        self.applied.lock().map(|guard| guard.clone()).unwrap_or_default()
    }
}

impl FirewallAdapter for DryRunAdapter {
    fn name(&self) -> &str {
        "dry-run"
    }

    fn block(&self, target: &str, ttl_seconds: u64) -> Result<String, String> {
        let reference = format!("dryrun:{target}:{ttl_seconds}");
        if let Ok(mut guard) = self.applied.lock() {
            guard.push((target.to_string(), reference.clone()));
        }
        Ok(reference)
    }

    fn unblock(&self, reference: &str) -> Result<(), String> {
        if let Ok(mut guard) = self.applied.lock() {
            guard.retain(|(_, stored)| stored != reference);
        }
        Ok(())
    }
}

/// Select the platform adapter. Defaults to [`DryRunAdapter`]; real OS adapters
/// are only used when the privileged agent is configured accordingly.
pub fn default_adapter() -> DryRunAdapter {
    DryRunAdapter::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nft_commands_target_the_netblood_set() {
        let (program, args) = nft_add_args("203.0.113.7", 900);
        assert_eq!(program, "nft");
        assert!(args.windows(2).any(|w| w[0] == "nb_block_src"));
        assert!(args.last().unwrap().contains("203.0.113.7"));
        assert!(args.last().unwrap().contains("timeout 900s"));

        let (_, delete_args) = nft_delete_args("203.0.113.7");
        assert!(delete_args.last().unwrap().contains("203.0.113.7"));
    }

    #[test]
    fn netsh_commands_are_well_formed() {
        let (program, args) = netsh_add_args("203.0.113.7", "in");
        assert_eq!(program, "netsh");
        assert!(args.iter().any(|a| a == "action=block"));
        assert!(args.iter().any(|a| a == "remoteip=203.0.113.7"));
        assert!(args.iter().any(|a| a.starts_with("name=NetBlood-Block-")));

        let (_, delete) = netsh_delete_args("203.0.113.7", "in");
        assert!(delete.iter().any(|a| a.starts_with("name=NetBlood-Block-")));
    }

    #[test]
    fn dry_run_records_and_revokes() {
        let adapter = DryRunAdapter::new();
        let reference = adapter.block("198.51.100.9", 60).unwrap();
        assert_eq!(adapter.applied().len(), 1);
        adapter.unblock(&reference).unwrap();
        assert!(adapter.applied().is_empty());
    }

    #[test]
    fn rule_name_sanitization() {
        assert_eq!(sanitize_rule_name("203.0.113.7"), "203-0-113-7");
    }
}
