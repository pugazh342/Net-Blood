use anyhow::Result;
use nids_core::{Alert, AlertSeverity, FlowRecord, RuleMatch};

use crate::decision::DecisionEngine;
use crate::storage::Database;

#[derive(Debug, Clone)]
pub struct Prediction {
    pub attack_type: String,
    pub confidence: f64,
    pub is_attack: bool,
}

pub struct AlertGenerator {
    database: Database,
    decision: DecisionEngine,
}

impl AlertGenerator {
    pub fn new(database: Database) -> Self {
        Self { database, decision: DecisionEngine::default() }
    }

    pub fn process(&self, flow: &FlowRecord, prediction: &Prediction) -> Result<Option<Alert>> {
        self.database.insert_flow(flow)?;
        let decision = self.decision.evaluate(&flow.features, prediction.confidence, prediction.is_attack);
        if !prediction.is_attack && decision.rule.is_none() {
            return Ok(None);
        }
        let rule = decision.rule.clone().unwrap_or_else(|| RuleMatch::new(
            "ML_CLASSIFICATION",
            decision.severity,
            prediction.confidence,
            format!("ML classified flow as {}", prediction.attack_type),
        ));
        let mut alert = Alert::new(flow, &rule, prediction.attack_type.clone(), prediction.confidence);
        alert.severity = if decision.severity == AlertSeverity::Low && prediction.is_attack {
            AlertSeverity::Low
        } else {
            decision.severity
        };
        self.database.insert_alert(&alert)?;
        Ok(Some(alert))
    }

    pub fn database(&self) -> &Database { &self.database }
}
