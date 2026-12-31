use std::sync::Mutex;

use anyhow::Result;
use nids_core::{Alert, AlertSeverity, FlowRecord};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::json;

pub struct Database {
    connection: Mutex<Connection>,
}

/// Python/React-compatible flow representation. The Python service returns the
/// raw columns plus `attack_type`/`packets`/`bytes`/`duration` aliases; this row
/// mirrors that shape (including a bare JSON feature array) so both backends
/// drive the same dashboard.
#[derive(Debug, Serialize)]
pub struct FlowRow {
    pub id: i64,
    pub flow_id: String,
    pub timestamp: i64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: i64,
    pub dst_port: i64,
    pub protocol: String,
    pub flow_duration: i64,
    pub bytes_total: i64,
    pub packets_total: i64,
    pub label: Option<String>,
    pub confidence: Option<f64>,
    pub threat_level: Option<String>,
    pub features: Vec<f64>,
    // Aliases consumed by the React dashboard and CSV export.
    pub attack_type: Option<String>,
    pub packets: i64,
    pub bytes: i64,
    pub duration: i64,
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

        // Backfill the optional flow_id column for databases created by older
        // Rust builds (the original schema omitted it; the Python store has it).
        let mut columns = Vec::new();
        {
            let mut statement = connection.prepare("PRAGMA table_info(flows)")?;
            let rows = statement.query_map([], |row| row.get::<_, String>(1))?;
            for column in rows {
                columns.push(column?);
            }
        }
        if !columns.iter().any(|column| column == "flow_id") {
            connection.execute_batch("ALTER TABLE flows ADD COLUMN flow_id TEXT;")?;
        }

        Ok(Self { connection: Mutex::new(connection) })
    }

    pub fn insert_flow(&self, flow: &FlowRecord) -> Result<i64> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        connection.execute(
            "INSERT INTO flows (timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
             flow_duration, bytes_total, packets_total, label, confidence, threat_level, features, flow_id)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
            params![
                flow.timestamp as i64, flow.src_ip.as_str(), flow.dst_ip.as_str(), flow.src_port, flow.dst_port,
                flow.protocol.as_str(), flow.features.get(0) as i64, flow.features.total_bytes() as i64,
                flow.features.total_packets() as i64, flow.label.as_deref(), flow.confidence,
                flow.threat_level.as_deref(), serde_json::to_string(&flow.features.values)?,
                flow.flow_id.as_str(),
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
        let mut statement = connection.prepare("SELECT * FROM alerts ORDER BY timestamp DESC, id DESC LIMIT ?1")?;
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

    pub fn critical_unack_count(&self) -> Result<i64> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        Ok(connection.query_row(
            "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0 AND severity = 'CRITICAL'",
            [],
            |row| row.get(0),
        )?)
    }

    /// Sum packets/bytes for flows at or after `since_ms` (dashboard throughput window).
    pub fn flow_volume_since(&self, since_ms: i64) -> Result<(i64, i64)> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let (packets, bytes) = connection.query_row(
            "SELECT COALESCE(SUM(packets_total), 0), COALESCE(SUM(bytes_total), 0)
             FROM flows WHERE timestamp >= ?1",
            params![since_ms],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((packets, bytes))
    }

    pub fn get_recent_flows(&self, limit: usize, offset: usize, label: Option<&str>) -> Result<Vec<FlowRow>> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        let mut flows = Vec::new();
        match label {
            Some(label) if label != "All" => {
                let mut statement = connection.prepare(
                    "SELECT * FROM flows WHERE label = ?1 ORDER BY timestamp DESC, id DESC LIMIT ?2 OFFSET ?3",
                )?;
                let rows = statement.query_map(
                    params![label, limit as i64, offset as i64],
                    row_to_flow,
                )?;
                for row in rows {
                    flows.push(row?);
                }
            }
            _ => {
                let mut statement = connection.prepare(
                    "SELECT * FROM flows ORDER BY timestamp DESC, id DESC LIMIT ?1 OFFSET ?2",
                )?;
                let rows = statement.query_map(params![limit as i64, offset as i64], row_to_flow)?;
                for row in rows {
                    flows.push(row?);
                }
            }
        }
        Ok(flows)
    }

    pub fn get_flow(&self, id_or_flow_id: &str) -> Result<Option<FlowRow>> {
        let connection = self.connection.lock().map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
        if let Some(flow) = connection
            .query_row(
                "SELECT * FROM flows WHERE flow_id = ?1 ORDER BY id DESC LIMIT 1",
                params![id_or_flow_id],
                row_to_flow,
            )
            .optional()?
        {
            return Ok(Some(flow));
        }
        if let Ok(id) = id_or_flow_id.parse::<i64>() {
            return Ok(connection
                .query_row("SELECT * FROM flows WHERE id = ?1", params![id], row_to_flow)
                .optional()?);
        }
        Ok(None)
    }
}

fn row_to_flow(row: &rusqlite::Row<'_>) -> rusqlite::Result<FlowRow> {
    let id: i64 = row.get("id")?;
    let stored_flow_id: Option<String> = row.get("flow_id")?;
    let flow_id = stored_flow_id.unwrap_or_else(|| id.to_string());
    let packets_total: i64 = row.get("packets_total")?;
    let bytes_total: i64 = row.get("bytes_total")?;
    let flow_duration: i64 = row.get("flow_duration")?;
    let label: Option<String> = row.get("label")?;
    let features_json: String = row.get("features")?;
    let features: Vec<f64> = serde_json::from_str(&features_json).unwrap_or_default();

    Ok(FlowRow {
        id,
        flow_id,
        timestamp: row.get("timestamp")?,
        src_ip: row.get("src_ip")?,
        dst_ip: row.get("dst_ip")?,
        src_port: row.get("src_port")?,
        dst_port: row.get("dst_port")?,
        protocol: row.get("protocol")?,
        flow_duration,
        bytes_total,
        packets_total,
        label: label.clone(),
        confidence: row.get("confidence")?,
        threat_level: row.get("threat_level")?,
        features,
        attack_type: label,
        packets: packets_total,
        bytes: bytes_total,
        duration: flow_duration,
    })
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
