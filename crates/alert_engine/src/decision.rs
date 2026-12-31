use nids_core::{AlertSeverity, FlowFeatures, RuleMatch};

use crate::rules::{BotnetRule, BruteForceRule, DdosVolumeRule, DataExfiltrationRule, DetectionRule, PortScanRule, SlowDosRule, SynFloodRule};

#[derive(Debug, Clone)]
pub struct Decision {
    pub rule: Option<RuleMatch>,
    pub composite_score: f64,
    pub severity: AlertSeverity,
}

pub struct DecisionEngine {
    rules: Vec<Box<dyn DetectionRule>>,
}

impl Default for DecisionEngine {
    fn default() -> Self {
        Self {
            rules: vec![
                Box::new(SynFloodRule::default()),
                Box::new(PortScanRule::default()),
                Box::new(DataExfiltrationRule::default()),
                Box::new(BruteForceRule::default()),
                Box::new(DdosVolumeRule::default()),
                Box::new(SlowDosRule::default()),
                Box::new(BotnetRule),
            ],
        }
    }
}

impl DecisionEngine {
    pub fn evaluate(&self, features: &FlowFeatures, ml_confidence: f64, ml_is_attack: bool) -> Decision {
        // Rules are evaluated independently. The highest-scoring matching rule is
        // retained for the alert record while all rules still run.
        let rule = self.rules.iter().filter_map(|rule| rule.check(features)).max_by(|a, b| a.score.total_cmp(&b.score));
        let (composite_score, composite_severity) =
            nids_core::CompositeScorer::score(ml_confidence, ml_is_attack, rule.as_ref());
        // A matched deterministic rule acts as a severity floor: a CRITICAL/HIGH
        // rule must not be downgraded by a benign or uncertain ML confidence.
        let severity = match (&rule, composite_severity) {
            (Some(matched), composite) => composite.max(matched.severity),
            (None, composite) => composite,
        };
        Decision { rule, composite_score, severity }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn_features() -> FlowFeatures {
        let mut values = [0.0; 54];
        values[1] = 200.0;
        values[30] = 200.0;
        values[33] = 1.0;
        FlowFeatures::from_values(values)
    }

    #[test]
    fn ml_only_alert_uses_weighted_confidence() {
        let decision = DecisionEngine::default().evaluate(&FlowFeatures::default(), 0.98, true);
        assert!((decision.composite_score - 0.686).abs() < 1e-12);
        assert_eq!(decision.severity, AlertSeverity::Medium);
        assert!(decision.rule.is_none());
    }

    #[test]
    fn critical_rule_is_not_downgraded_by_benign_ml() {
        // ML says benign (0.97 confidence in Benign => ml_is_attack=false), but the
        // SYN flood rule fires. The numeric composite stays 0.30, yet the rule's
        // CRITICAL severity is the floor for the alert.
        let decision = DecisionEngine::default().evaluate(&syn_features(), 0.97, false);
        assert!(decision.rule.is_some());
        assert!((decision.composite_score - 0.30).abs() < 1e-12);
        assert_eq!(decision.severity, AlertSeverity::Critical);
    }

    #[test]
    fn ml_and_rule_agreement_stays_critical() {
        let decision = DecisionEngine::default().evaluate(&syn_features(), 0.96, true);
        assert_eq!(decision.severity, AlertSeverity::Critical);
    }
}
