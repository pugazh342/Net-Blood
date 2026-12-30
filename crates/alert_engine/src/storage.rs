use std::sync::Mutex;

use anyhow::Result;
use nids_core::{Alert, AlertSeverity, FlowRecord};
use rusqlite::{params, Connection, OptionalExtension};
use serde_json::json;

pub struct Database {
    connection: Mutex<Connection>,
}

impl Database {
    pub fn new(path: &str) -> Result<Self> {
        let connection = Connection::open(path)?;
        connection.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=NORMAL;
             PRAGMA cache_size=10000;
             PRAGMA temp_store=MEMORY;",
        )?;
        connection.execute_batch(include_str!("schema.sql"))?;
        Ok(Self { connection: Mutex::new(connection) })
    }

    pub fn insert_flow(&self, flow: &FlowRecord) -> Result<i64> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        connection.execute(
            "INSERT INTO flows (timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
             flow_duration, bytes_total, packets_total, label, confidence, threat_level, features)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)",
            params![
                flow.timestamp as i64, flow.src_ip.as_str(), flow.dst_ip.as_str(), flow.src_port, flow.dst_port,
                flow.protocol.as_str(), flow.features.get(0) as i64, flow.features.total_bytes() as i64,
                flow.features.total_packets() as i64, flow.label.as_deref(), flow.confidence,
                flow.threat_level.as_deref(), serde_json::to_string(&flow.features.values)?,
            ],
        )?;
        Ok(connection.last_insert_rowid())
    }

    pub fn insert_alert(&self, alert: &Alert) -> Result<i64> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        connection.execute(
            "INSERT INTO alerts (timestamp, flow_id, rule_name, severity, src_ip, dst_ip,
             src_port, dst_port, attack_type, confidence, description, acknowledged)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
            params![
                alert.timestamp as i64, alert.flow_id.as_str(), alert.rule_name.as_str(), alert.severity.to_string(),
                alert.src_ip.as_str(), alert.dst_ip.as_str(), alert.src_port, alert.dst_port, alert.attack_type.as_str(),
                alert.confidence, alert.description.as_str(), alert.acknowledged,
            ],
        )?;
        Ok(connection.last_insert_rowid())
    }

    pub fn get_recent_alerts(&self, limit: usize) -> Result<Vec<Alert>> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let mut statement = connection.prepare("SELECT * FROM alerts ORDER BY timestamp DESC LIMIT ?1")?;
        let rows = statement.query_map(params![limit as i64], row_to_alert)?.collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_alert(&self, id: u64) -> Result<Option<Alert>> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let alert = connection.query_row("SELECT * FROM alerts WHERE id = ?1", params![id as i64], row_to_alert).optional()?;
        Ok(alert)
    }

    pub fn acknowledge_alert(&self, id: u64) -> Result<bool> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        Ok(connection.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?1", params![id as i64])? > 0)
    }

    pub fn acknowledge_all(&self) -> Result<usize> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        Ok(connection.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0", [])?)
    }

    pub fn get_attack_breakdown(&self) -> Result<Vec<(String, i64)>> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let mut statement = connection.prepare("SELECT label, COUNT(*) FROM flows WHERE label IS NOT NULL GROUP BY label")?;
        let rows = statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn get_statistics(&self) -> Result<serde_json::Value> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let total: i64 = connection.query_row("SELECT COUNT(*) FROM flows", [], |row| row.get(0))?;
        let attacks: i64 = connection.query_row("SELECT COUNT(*) FROM flows WHERE label IS NOT NULL AND label != 'Benign'", [], |row| row.get(0))?;
        let unacknowledged: i64 = connection.query_row("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0", [], |row| row.get(0))?;
        Ok(json!({
            "total_flows": total,
            "attack_flows": attacks,
            "benign_flows": total - attacks,
            "active_alerts": unacknowledged,
        }))
    }
}

fn row_to_alert(row: &rusqlite::Row<'_>) -> rusqlite::Result<Alert> {
    let severity: String = row.get("severity")?;
    let severity = match severity.as_str() {
        "CRITICAL" => AlertSeverity::Critical,
        "HIGH" => AlertSeverity::High,
        "MEDIUM" => AlertSeverity::Medium,
        _ => AlertSeverity::Low,
    };
    Ok(Alert {
        id: row.get::<_, i64>("id")? as u64,
        timestamp: row.get::<_, i64>("timestamp")? as u64,
        flow_id: row.get("flow_id")?,
        rule_name: row.get("rule_name")?,
        severity,
        src_ip: row.get("src_ip")?,
        dst_ip: row.get("dst_ip")?,
        src_port: row.get("src_port")?,
        dst_port: row.get("dst_port")?,
        attack_type: row.get("attack_type")?,
        confidence: row.get("confidence")?,
        description: row.get("description")?,
        acknowledged: row.get::<_, i64>("acknowledged")? != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_memory_database_has_expected_schema() {
        let database = Database::new(":memory:").unwrap();
        let statistics = database.get_statistics().unwrap();
        assert_eq!(statistics["total_flows"], 0);
    }
}
