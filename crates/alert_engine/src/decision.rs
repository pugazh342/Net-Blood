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
        let (composite_score, severity) = nids_core::CompositeScorer::score(ml_confidence, ml_is_attack, rule.as_ref());
        Decision { rule, composite_score, severity }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_only_alert_uses_weighted_confidence() {
        let decision = DecisionEngine::default().evaluate(&FlowFeatures::default(), 0.98, true);
        assert!((decision.composite_score - 0.686).abs() < 1e-12);
        assert_eq!(decision.severity, AlertSeverity::Medium);
        assert!(decision.rule.is_none());
    }
}
