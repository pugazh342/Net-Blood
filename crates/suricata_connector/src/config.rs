//! Pure configuration and command builders for Linux inline deployment.
//!
//! Nothing in this module executes OS commands; it emits operator-reviewable
//! nftables / Suricata / Vector configuration and `suricatasc` argv so Phase 2
//! can be staged, diffed and rolled back safely.

use inline_verdict::FailPolicy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuricataAction {
    ReloadRules,
    RulesetStats,
    Shutdown,
}

impl SuricataAction {
    pub fn command(self) -> &'static str {
        match self {
            Self::ReloadRules => "reload-rules",
            Self::RulesetStats => "ruleset-stats",
            Self::Shutdown => "shutdown",
        }
    }
}

/// Build `suricatasc -c <command>` argv (requires the Suricata Unix socket).
pub fn suricatasc_command(action: SuricataAction) -> (String, Vec<String>) {
    (
        "suricatasc".to_string(),
        vec!["-c".into(), action.command().into()],
    )
}

/// Build `kill -HUP <pid>` argv for rule reload without `suricatasc`.
pub fn sighup_args(pid: u32) -> Vec<String> {
    vec!["-HUP".into(), pid.to_string()]
}

/// Build the `nft queue` rule argv for a given NFQUEUE number and fail policy.
pub fn nft_queue_args(queue_number: u16, fail_policy: FailPolicy) -> (String, Vec<String>) {
    let mut args = vec!["queue".into(), "num".into(), queue_number.to_string()];
    if fail_policy == FailPolicy::Open {
        args.push("bypass".into());
    }
    ("nft".to_string(), args)
}

/// Generate the nftables inline table that hands packets to Suricata NFQUEUE.
///
/// Fail-open (`bypass`) is the default: if Suricata dies or the queue fills,
/// traffic continues to flow. Fail-closed omits `bypass` and should only be
/// used with a hardware bypass / HA failover design.
pub fn nftables_inline_rules(queue_number: u16, fail_policy: FailPolicy) -> String {
    let bypass = if fail_policy == FailPolicy::Open {
        " bypass"
    } else {
        ""
    };
    let warning = if fail_policy == FailPolicy::Open {
        "# Fail-open: packets bypass NFQUEUE if Suricata is unavailable."
    } else {
        "# Fail-closed: traffic stops if NFQUEUE is unavailable (use with HA/bypass NIC)."
    };
    format!(
        r#"# Net-Blood Phase 2 inline prevention — operator-provisioned nftables table
{warning}
table inet netblood_inline {{
    chain nb_inline {{
        type filter hook forward priority filter - 20; policy accept;
        ip saddr @nb_block_src counter drop
        queue num {queue_number}{bypass}
    }}
}}
"#
    )
}

/// Generate the `suricata.yaml` NFQUEUE + EVE JSON snippet.
pub fn suricata_nfq_yaml(queue_number: u16, eve_json_path: &str) -> String {
    format!(
        r#"# Net-Blood Phase 2 Suricata inline snippet (merge into suricata.yaml)
nfq:
  mode: accept
  repeat-mark: 1
  repeat-mask: 1
  bypass-mark: 1
  bypass-mask: 1
  route-queue: 0

# Attach the NFQUEUE in nftables with `nftables_inline_rules({queue_number}, ...)`.
# Start Suricata with: suricata -q {queue_number} -c /etc/suricata/suricata.yaml

outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: {eve_json_path}
      types:
        - alert:
            tagged-packets: yes
        - flow
        - anomaly:
            enabled: yes
            types:
              decode: yes
              stream: yes
              applayer: yes
"#
    )
}

/// Generate a Vector TOML config shipping Suricata EVE JSON to NATS.
pub fn eve_pipeline_config(vector_endpoint: &str, nats_topic: &str) -> String {
    format!(
        r#"# Vector → NATS pipeline for Suricata EVE JSON → Net-Blood analytics
[sources.suricata_eve]
type = "file"
include = ["/var/log/suricata/eve.json"]
read_from = "end"

[transforms.eve_parse]
type = "remap"
inputs = ["suricata_eve"]
source = '''
  . = parse_json!(.message)
  .ingested_at = now()
'''

[sinks.nats_eve]
type = "nats"
inputs = ["eve_parse"]
subject = "{nats_topic}"
url = "{vector_endpoint}"
encoding.codec = "json"
"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_open_uses_bypass_and_fail_closed_does_not() {
        let open = nftables_inline_rules(7, FailPolicy::Open);
        assert!(open.contains("queue num 7 bypass"));
        assert!(open.contains("ip saddr @nb_block_src counter drop"));
        assert!(open.contains("Fail-open"));

        let closed = nftables_inline_rules(7, FailPolicy::Closed);
        assert!(closed.contains("queue num 7\n"));
        assert!(!closed.contains("bypass\n"));
        assert!(closed.contains("Fail-closed"));
    }

    #[test]
    fn command_builders_are_well_formed() {
        assert_eq!(suricatasc_command(SuricataAction::ReloadRules).1[1], "reload-rules");
        assert_eq!(sighup_args(1234), vec!["-HUP", "1234"]);
        assert_eq!(nft_queue_args(0, FailPolicy::Open).1, vec!["queue", "num", "0", "bypass"]);
        assert_eq!(nft_queue_args(0, FailPolicy::Closed).1, vec!["queue", "num", "0"]);
    }

    #[test]
    fn configs_include_nfq_and_eve_output() {
        let yaml = suricata_nfq_yaml(3, "/var/log/suricata/eve.json");
        assert!(yaml.contains("suricata -q 3"));
        assert!(yaml.contains("eve-log"));
        let vector = eve_pipeline_config("nats://127.0.0.1:4222", "netblood.eve.alerts");
        assert!(vector.contains("netblood.eve.alerts"));
        assert!(vector.contains("parse_json"));
    }
}
