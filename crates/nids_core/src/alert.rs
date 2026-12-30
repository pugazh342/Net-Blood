use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::FlowRecord;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum AlertSeverity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for AlertSeverity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let value = match self {
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
            Self::Critical => "CRITICAL",
        };
        formatter.write_str(value)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleMatch {
    pub rule_name: String,
    pub severity: AlertSeverity,
    pub score: f64,
    pub description: String,
}

impl RuleMatch {
    pub fn new(rule_name: impl Into<String>, severity: AlertSeverity, score: f64, description: impl Into<String>) -> Self {
        Self { rule_name: rule_name.into(), severity, score, description: description.into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: u64,
    pub timestamp: u64,
    pub flow_id: String,
    pub rule_name: String,
    pub severity: AlertSeverity,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub attack_type: String,
    pub confidence: f64,
    pub description: String,
    pub acknowledged: bool,
}

impl Alert {
    pub fn new(
        flow: &FlowRecord,
        rule: &RuleMatch,
        attack_type: impl Into<String>,
        confidence: f64,
    ) -> Self {
        Self {
            id: 0,
            timestamp: SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
            flow_id: flow.flow_id.clone(),
            rule_name: rule.rule_name.clone(),
            severity: rule.severity,
            src_ip: flow.src_ip.clone(),
            dst_ip: flow.dst_ip.clone(),
            src_port: flow.src_port,
            dst_port: flow.dst_port,
            attack_type: attack_type.into(),
            confidence,
            description: rule.description.clone(),
            acknowledged: false,
        }
    }
}

pub struct CompositeScorer;

impl CompositeScorer {
    /// Combine independent ML and rule signals without allowing one to hide the other.
    pub fn score(ml_confidence: f64, ml_is_attack: bool, rule_match: Option<&RuleMatch>) -> (f64, AlertSeverity) {
        let rule_score = rule_match.map(|rule| rule.score).unwrap_or(0.0);
        let ml_score = if ml_is_attack { ml_confidence } else { 0.0 };
        let composite = (ml_score * 0.7) + (rule_score * 0.3);
        let severity = match composite {
            score if score >= 0.90 => AlertSeverity::Critical,
            score if score >= 0.75 => AlertSeverity::High,
            score if score >= 0.55 => AlertSeverity::Medium,
            score if score >= 0.40 => AlertSeverity::Low,
            _ => AlertSeverity::Low,
        };
        (composite, severity)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_ml_and_rule_scores_are_critical() {
        let rule = RuleMatch::new("SYN_FLOOD", AlertSeverity::Critical, 1.0, "test");
        let (score, severity) = CompositeScorer::score(0.98, true, Some(&rule));
        assert!(score >= 0.90);
        assert_eq!(severity, AlertSeverity::Critical);
    }

    #[test]
    fn low_confidence_is_ignored() {
        let (score, _) = CompositeScorer::score(0.30, true, None);
        assert!(score < 0.40);
    }
}
