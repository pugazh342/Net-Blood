use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use alert_engine::{AlertGenerator, Database};
use anyhow::Result;
use serde::Serialize;
use serde_json::json;

#[derive(Debug, Clone, Serialize)]
pub struct StatsResponse {
    pub timestamp: u64,
    pub uptime_seconds: u64,
    pub total_flows: i64,
    pub benign_flows: i64,
    pub attack_flows: i64,
    pub threat_score: u8,
    pub packets_per_second: f64,
    pub bytes_per_second: f64,
    pub active_alerts: i64,
    pub capture_status: String,
    pub capture_mode: String,
    pub data_source: String,
    pub model_source: String,
    pub chart_data: Vec<f64>,
    pub attack_breakdown: serde_json::Value,
}

pub struct AppState {
    pub generator: AlertGenerator,
    pub capturing: AtomicBool,
    pub started_at: Instant,
    pub chart_data: Mutex<Vec<f64>>,
}

impl AppState {
    pub fn new(database_path: &str) -> Result<Self> {
        Ok(Self {
            generator: AlertGenerator::new(Database::new(database_path)?),
            capturing: AtomicBool::new(true),
            started_at: Instant::now(),
            chart_data: Mutex::new(vec![0.0; 60]),
        })
    }

    pub fn stats(&self) -> StatsResponse {
        let now_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;

        let database = self
            .generator
            .database()
            .get_statistics()
            .unwrap_or_else(|_| json!({"total_flows": 0, "benign_flows": 0, "attack_flows": 0, "active_alerts": 0}));
        let total = database["total_flows"].as_i64().unwrap_or(0);
        let attacks = database["attack_flows"].as_i64().unwrap_or(0);
        let active = database["active_alerts"].as_i64().unwrap_or(0);
        let critical = self.generator.database().critical_unack_count().unwrap_or(0);
        let capturing = self.capturing.load(Ordering::Relaxed);

        // Real throughput from flows persisted in the last 60 s (mirrors the
        // Python reference store), rather than synthetic constants.
        let (packets_60s, bytes_60s) = self
            .generator
            .database()
            .flow_volume_since(now_ms as i64 - 60_000)
            .unwrap_or((0, 0));
        let packets_per_second = packets_60s as f64 / 60.0;
        let bytes_per_second = bytes_60s as f64 / 60.0;

        let chart_data = match self.chart_data.lock() {
            Ok(mut chart) => {
                chart.remove(0);
                chart.push(packets_per_second);
                chart.clone()
            }
            Err(_) => vec![0.0; 60],
        };
        let breakdown = self.generator.database().get_attack_breakdown().unwrap_or_default();
        let mut attack_breakdown = serde_json::Map::new();
        for name in nids_core::CLASS_NAMES {
            let count = breakdown
                .iter()
                .find(|(label, _)| label.as_str() == name)
                .map(|(_, count)| *count)
                .unwrap_or(if name == "Benign" { total - attacks } else { 0 });
            attack_breakdown.insert(name.to_string(), json!(count));
        }

        let threat_score = (18 + active * 4 + critical * 3).min(96) as u8;

        StatsResponse {
            timestamp: now_ms,
            uptime_seconds: self.started_at.elapsed().as_secs(),
            total_flows: total,
            benign_flows: total - attacks,
            attack_flows: attacks,
            threat_score,
            packets_per_second,
            bytes_per_second,
            active_alerts: active,
            capture_status: if capturing { "active" } else { "stopped" }.to_string(),
            capture_mode: "api".to_string(),
            data_source: "api".to_string(),
            model_source: std::env::var("AI_NIDS_MODEL_SOURCE").unwrap_or_else(|_| "python-api".to_string()),
            chart_data,
            attack_breakdown: serde_json::Value::Object(attack_breakdown),
        }
    }
}
