//! Suricata EVE JSON (NDJSON) ingestion and enforcement-signal extraction.

use chrono::DateTime;
use enforcement::{cidr_contains, is_protected_address};
use serde::{Deserialize, Serialize};

/// The `alert` object inside a Suricata EVE event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EveAlert {
    #[serde(default)]
    pub signature: String,
    #[serde(default)]
    pub signature_id: u64,
    /// Suricata severity: 1 = highest, 3 = lowest (0 when absent).
    #[serde(default)]
    pub severity: u8,
    #[serde(default)]
    pub category: String,
    /// "allowed" for IDS/alert rules, "blocked" for inline DROP rules.
    #[serde(default)]
    pub action: String,
}

/// Subset of the Suricata EVE schema required by the enforcement manager.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EveEvent {
    #[serde(default)]
    pub timestamp: String,
    #[serde(default, rename = "event_type")]
    pub event_type: String,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dest_ip: Option<String>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub dest_port: Option<u16>,
    #[serde(default)]
    pub proto: Option<String>,
    #[serde(default)]
    pub flow_id: Option<u64>,
    #[serde(default)]
    pub alert: Option<EveAlert>,
}

/// An enforcement candidate derived from a high-severity EVE alert.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforcementSignal {
    pub event_id: String,
    pub rule_id: String,
    pub severity: String,
    pub confidence: f64,
    pub src_ip: String,
    pub dst_ip: Option<String>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub protocol: Option<String>,
    pub ts_ms: u64,
    pub signature: String,
}

/// Map Suricata numeric severity (1 = highest) to Net-Blood severity labels.
pub fn severity_label(severity: u8) -> &'static str {
    match severity {
        1 => "CRITICAL",
        2 => "HIGH",
        3 => "MEDIUM",
        _ => "LOW",
    }
}

/// Parse one EVE JSON line.
pub fn parse_line(line: &str) -> Result<EveEvent, String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err("empty EVE line".into());
    }
    serde_json::from_str::<EveEvent>(trimmed).map_err(|err| format!("invalid EVE JSON: {err}"))
}

/// Parse NDJSON, returning valid events and the number of discarded lines.
pub fn parse_ndjson(input: &str) -> (Vec<EveEvent>, usize) {
    let mut events = Vec::new();
    let mut invalid = 0;
    for line in input.lines() {
        if line.trim().is_empty() {
            continue;
        }
        match parse_line(line) {
            Ok(event) => events.push(event),
            Err(_) => invalid += 1,
        }
    }
    (events, invalid)
}

/// Best-effort EVE timestamp parsing (RFC3339, with or without colon in offset).
fn timestamp_ms(value: &str, fallback_ms: u64) -> u64 {
    if value.is_empty() {
        return fallback_ms;
    }
    // Suricata emits offsets like "+0000"; RFC3339 requires "+00:00".
    let normalized = if value.len() >= 5 {
        let (head, tail) = value.split_at(value.len() - 5);
        if (tail.starts_with('+') || tail.starts_with('-'))
            && !tail.contains(':')
            && tail[1..].chars().all(|c| c.is_ascii_digit())
        {
            format!("{head}{}:{}", &tail[..3], &tail[3..])
        } else {
            value.to_string()
        }
    } else {
        value.to_string()
    };
    DateTime::parse_from_rfc3339(&normalized)
        .map(|dt| dt.timestamp_millis().max(0) as u64)
        .unwrap_or(fallback_ms)
}

fn is_allowed(ip: &str, allowlist: &[String]) -> bool {
    is_protected_address(ip)
        || allowlist
            .iter()
            .any(|pattern| pattern == ip || cidr_contains(pattern, ip))
}

/// Extract a policy enforcement signal from an EVE alert event.
///
/// Only `event_type == "alert"` events with a severity at or above
/// `max_suricata_severity` (1 = critical, 2 = high) and a non-allowlisted
/// `src_ip` produce a signal.
pub fn enforcement_signal(
    event: &EveEvent,
    max_suricata_severity: u8,
    allowlist: &[String],
    fallback_ts_ms: u64,
) -> Option<EnforcementSignal> {
    if event.event_type != "alert" {
        return None;
    }
    let alert = event.alert.as_ref()?;
    if alert.severity == 0 || alert.severity > max_suricata_severity.max(1) {
        return None;
    }
    let src_ip = event.src_ip.as_deref()?.trim();
    if src_ip.is_empty() || is_allowed(src_ip, allowlist) {
        return None;
    }
    let ts_ms = timestamp_ms(&event.timestamp, fallback_ts_ms);
    let rule_id = if alert.signature_id > 0 {
        format!("SURICATA:{}", alert.signature_id)
    } else {
        "SURICATA:unknown".to_string()
    };
    let event_id = match event.flow_id {
        Some(flow_id) => format!("eve:{flow_id}:{}", alert.signature_id),
        None => format!("eve:{ts_ms}:{}", alert.signature_id),
    };
    Some(EnforcementSignal {
        event_id,
        rule_id,
        severity: severity_label(alert.severity).to_string(),
        confidence: if alert.severity <= 2 { 1.0 } else { 0.6 },
        src_ip: src_ip.to_string(),
        dst_ip: event.dest_ip.clone(),
        src_port: event.src_port,
        dst_port: event.dest_port,
        protocol: event.proto.clone(),
        ts_ms,
        signature: if alert.signature.is_empty() {
            alert.category.clone()
        } else {
            alert.signature.clone()
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALERT: &str = r#"{"timestamp":"2026-12-31T10:11:12.123456+0000","event_type":"alert","flow_id":123456,"src_ip":"203.0.113.7","dest_ip":"10.0.0.14","src_port":43000,"dest_port":80,"proto":"TCP","alert":{"signature":"ET DOS Possible SYN Flood","signature_id":2000001,"severity":1,"category":"Attempted Denial of Service","action":"allowed"}}"#;

    #[test]
    fn parses_eve_ndjson_with_bad_lines_tolerated() {
        let (events, invalid) = parse_ndjson(&format!("{ALERT}\nnot-json\n"));
        assert_eq!(events.len(), 1);
        assert_eq!(invalid, 1);
        assert_eq!(events[0].event_type, "alert");
        assert_eq!(events[0].alert.as_ref().unwrap().severity, 1);
    }

    #[test]
    fn builds_enforcement_signal_with_allowlist_precedence() {
        let events = parse_ndjson(ALERT).0;
        let allow = vec!["203.0.113.0/24".to_string()];
        assert!(enforcement_signal(&events[0], 2, &allow, 9_000).is_none());

        let signal = enforcement_signal(&events[0], 2, &[], 9_000).unwrap();
        assert_eq!(signal.src_ip, "203.0.113.7");
        assert_eq!(signal.severity, "CRITICAL");
        assert_eq!(signal.rule_id, "SURICATA:2000001");
        assert_eq!(signal.event_id, "eve:123456:2000001");
        assert!(signal.ts_ms > 1_700_000_000_000);
    }

    #[test]
    fn ignores_low_severity_and_non_alert_events() {
        let flow = r#"{"event_type":"flow","src_ip":"203.0.113.7"}"#;
        let low = r#"{"event_type":"alert","src_ip":"203.0.113.7","alert":{"severity":3,"signature_id":99}}"#;
        let (events, _) = parse_ndjson(&format!("{flow}\n{low}"));
        assert!(enforcement_signal(&events[0], 2, &[], 1).is_none());
        assert!(enforcement_signal(&events[1], 2, &[], 1).is_none());
    }
}
