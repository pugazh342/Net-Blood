use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;

use actix_web::{get, post, web, HttpResponse};
use serde::Deserialize;

use alert_engine::Prediction;
use nids_core::{FlowFeatures, FlowKey, FlowRecord};

use crate::ml_client::{BatchPredictRequest, MlClient, PredictRequest, PredictionResponse};
use crate::state::AppState;

fn default_limit() -> usize {
    100
}

#[derive(Debug, Deserialize)]
pub struct Pagination {
    #[serde(default = "default_limit")]
    pub limit: usize,
    #[serde(default)]
    pub offset: usize,
    pub label: Option<String>,
    pub severity: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReportQuery {
    pub start: Option<String>,
    pub end: Option<String>,
    pub format: Option<String>,
}

fn report_date_bound(value: Option<&String>, end: bool) -> Result<Option<i64>, String> {
    let Some(value) = value else { return Ok(None) };
    let date = chrono::NaiveDate::parse_from_str(value, "%Y-%m-%d")
        .map_err(|_| "Report dates must use YYYY-MM-DD".to_string())?;
    let datetime = if end {
        date.and_hms_milli_opt(23, 59, 59, 999)
    } else {
        date.and_hms_opt(0, 0, 0)
    }
    .ok_or_else(|| "Invalid report date".to_string())?;
    Ok(Some(datetime.and_utc().timestamp_millis()))
}

fn parse_ip(value: Option<&String>) -> Result<[u8; 4], String> {
    match value {
        Some(value) => value.parse::<Ipv4Addr>().map(|ip| ip.octets()).map_err(|_| format!("Invalid IPv4 address: {value}")),
        None => Ok([0, 0, 0, 0]),
    }
}

fn protocol_number(value: Option<&String>) -> u8 {
    match value.map(|value| value.to_ascii_uppercase()) {
        Some(value) if value == "UDP" => 17,
        Some(value) if value == "ICMP" => 1,
        _ => 6,
    }
}

fn configured_interface() -> Option<String> {
    std::env::var("AI_NIDS_INTERFACE")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .or_else(|| std::env::var("NIDS_INTERFACE").ok().filter(|value| !value.trim().is_empty()))
}

fn flow_from_prediction(request: &PredictRequest, prediction: &PredictionResponse) -> Result<FlowRecord, String> {
    let features = FlowFeatures::from_vec(request.features.clone())?;
    let src_ip = parse_ip(request.src_ip.as_ref())?;
    let dst_ip = parse_ip(request.dst_ip.as_ref())?;
    let src_port = request.src_port.unwrap_or(0);
    let dst_port = request.dst_port.unwrap_or(0);
    let protocol = protocol_number(request.protocol.as_ref());
    let key = FlowKey::new(src_ip, dst_ip, src_port, dst_port, protocol);
    let timestamp = request.timestamp.unwrap_or_else(|| {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
    });
    let original_src_ip = request.src_ip.clone().unwrap_or_else(|| FlowKey::ip_string(&src_ip));
    let original_dst_ip = request.dst_ip.clone().unwrap_or_else(|| FlowKey::ip_string(&dst_ip));
    let original_protocol = request.protocol.clone().unwrap_or_else(|| match protocol {
        17 => "UDP".to_string(),
        1 => "ICMP".to_string(),
        _ => "TCP".to_string(),
    });
    let mut record = FlowRecord::from_key(&key, features, timestamp);
    record.flow_id = request.flow_id.clone();
    record.src_ip = original_src_ip;
    record.dst_ip = original_dst_ip;
    record.src_port = src_port;
    record.dst_port = dst_port;
    record.protocol = original_protocol;
    record.label = Some(prediction.attack_type.clone());
    record.confidence = Some(prediction.confidence);
    record.threat_level = Some(prediction.threat_level.clone());
    Ok(record)
}

fn persist_prediction(state: &AppState, request: &PredictRequest, prediction: &PredictionResponse) -> Result<(), String> {
    let record = flow_from_prediction(request, prediction)?;
    let ml_prediction = Prediction {
        attack_type: prediction.attack_type.clone(),
        confidence: prediction.confidence,
        is_attack: prediction.is_attack,
    };
    state.generator.process(&record, &ml_prediction).map_err(|error| error.to_string())?;
    Ok(())
}

fn csv_cell(value: &str) -> String {
    if value.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

#[get("/api/health")]
pub async fn health(state: web::Data<AppState>) -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({
        "status": "healthy",
        "version": "1.1.0",
        "engine": "ai-nids-rust-bridge",
        "capture_status": if state.capturing.load(Ordering::Relaxed) { "active" } else { "stopped" },
        "model_source": std::env::var("AI_NIDS_MODEL_SOURCE").unwrap_or_else(|_| "python-api".to_string()),
    }))
}

#[get("/api/interfaces")]
pub async fn interfaces() -> HttpResponse {
    match configured_interface() {
        Some(name) => HttpResponse::Ok().json(serde_json::json!([
            {"name": name, "status": "up", "type": "Configured capture interface", "speed": "N/A"}
        ])),
        // The bridge process does not own a capture device; the capture_engine does.
        None => HttpResponse::Ok().json(serde_json::json!([])),
    }
}

#[post("/api/start")]
pub async fn start_capture(state: web::Data<AppState>) -> HttpResponse {
    state.capturing.store(true, Ordering::Relaxed);
    let interface = configured_interface().unwrap_or_else(|| "unmanaged".to_string());
    HttpResponse::Ok().json(serde_json::json!({"status": "started", "capture_status": "active", "interface": interface}))
}

#[post("/api/stop")]
pub async fn stop_capture(state: web::Data<AppState>) -> HttpResponse {
    state.capturing.store(false, Ordering::Relaxed);
    let interface = configured_interface().unwrap_or_else(|| "unmanaged".to_string());
    HttpResponse::Ok().json(serde_json::json!({"status": "stopped", "capture_status": "stopped", "interface": interface}))
}

#[get("/api/stats")]
pub async fn stats(state: web::Data<AppState>) -> HttpResponse {
    HttpResponse::Ok().json(state.stats())
}

#[get("/api/stats/live")]
pub async fn live_stats(state: web::Data<AppState>) -> HttpResponse {
    HttpResponse::Ok().json(state.stats())
}

#[get("/api/flows/recent")]
pub async fn recent_flows(state: web::Data<AppState>, query: web::Query<Pagination>) -> HttpResponse {
    match state.generator.database().get_recent_flows(query.limit.min(1000), query.offset, None) {
        Ok(flows) => HttpResponse::Ok().json(flows),
        Err(error) => HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    }
}

#[get("/api/flows")]
pub async fn list_flows(state: web::Data<AppState>, query: web::Query<Pagination>) -> HttpResponse {
    let label = query.label.as_deref();
    match state.generator.database().get_recent_flows(query.limit.min(1000), query.offset, label) {
        Ok(flows) => HttpResponse::Ok().json(flows),
        Err(error) => HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    }
}

#[get("/api/flows/{id}")]
pub async fn flow_by_id(state: web::Data<AppState>, id: web::Path<String>) -> HttpResponse {
    match state.generator.database().get_flow(id.as_str()) {
        Ok(Some(flow)) => HttpResponse::Ok().json(flow),
        Ok(None) => HttpResponse::NotFound().json(serde_json::json!({"detail": "Flow not found"})),
        Err(error) => HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    }
}

#[get("/api/alerts/recent")]
pub async fn recent_alerts(state: web::Data<AppState>, query: web::Query<Pagination>) -> HttpResponse {
    match state.generator.database().get_recent_alerts(query.limit.min(1000)) {
        Ok(alerts) => HttpResponse::Ok().json(alerts),
        Err(error) => HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    }
}

#[get("/api/alerts")]
pub async fn list_alerts(state: web::Data<AppState>, query: web::Query<Pagination>) -> HttpResponse {
    // The shared store returns the recent alert window; severity filtering and
    // pagination are applied at the API edge.
    let mut alerts = match state.generator.database().get_recent_alerts(10_000) {
        Ok(alerts) => alerts,
        Err(error) => return HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    };
    if let Some(severity) = query.severity.as_ref().filter(|severity| severity.as_str() != "ALL") {
        alerts.retain(|alert| alert.severity.to_string() == severity.as_str());
    }
    let alerts: Vec<_> = alerts.into_iter().skip(query.offset).take(query.limit.min(1000)).collect();
    HttpResponse::Ok().json(alerts)
}

#[get("/api/alerts/{id}")]
pub async fn alert_by_id(state: web::Data<AppState>, id: web::Path<u64>) -> HttpResponse {
    match state.generator.database().get_alert(*id) {
        Ok(Some(alert)) => HttpResponse::Ok().json(alert),
        Ok(None) => HttpResponse::NotFound().json(serde_json::json!({"detail": "Alert not found"})),
        Err(error) => HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    }
}

#[post("/api/alerts/{id}/ack")]
pub async fn acknowledge_alert(state: web::Data<AppState>, id: web::Path<u64>) -> HttpResponse {
    match state.generator.database().acknowledge_alert(*id) {
        Ok(true) => match state.generator.database().get_alert(*id) {
            Ok(Some(alert)) => HttpResponse::Ok().json(alert),
            _ => HttpResponse::InternalServerError().json(serde_json::json!({"detail": "Could not read acknowledged alert"})),
        },
        Ok(false) => HttpResponse::NotFound().json(serde_json::json!({"detail": "Alert not found"})),
        Err(error) => HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    }
}

#[post("/api/alerts/ack-all")]
pub async fn acknowledge_all(state: web::Data<AppState>) -> HttpResponse {
    match state.generator.database().acknowledge_all() {
        Ok(acknowledged) => HttpResponse::Ok().json(serde_json::json!({"acknowledged": acknowledged})),
        Err(error) => HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    }
}

#[post("/api/predict")]
pub async fn predict_single(
    state: web::Data<AppState>,
    client: web::Data<MlClient>,
    request: web::Json<PredictRequest>,
) -> HttpResponse {
    if request.features.len() != nids_core::FEATURE_COUNT {
        return HttpResponse::BadRequest().json(serde_json::json!({
            "detail": format!("Expected {} features", nids_core::FEATURE_COUNT)
        }));
    }
    let prediction = match client.predict(&request).await {
        Ok(prediction) => prediction,
        Err(error) => return HttpResponse::BadGateway().json(serde_json::json!({"detail": error.to_string()})),
    };
    if let Err(error) = persist_prediction(&state, &request, &prediction) {
        return HttpResponse::BadRequest().json(serde_json::json!({"detail": error}));
    }
    HttpResponse::Ok().json(prediction)
}

#[post("/api/predict/batch")]
pub async fn predict_batch(
    state: web::Data<AppState>,
    client: web::Data<MlClient>,
    request: web::Json<BatchPredictRequest>,
) -> HttpResponse {
    if request.flows.is_empty() || request.flows.iter().any(|flow| flow.features.len() != nids_core::FEATURE_COUNT) {
        return HttpResponse::BadRequest().json(serde_json::json!({"detail": "Batch requires non-empty 54-feature flows"}));
    }
    let predictions = match client.predict_batch(&request).await {
        Ok(predictions) => predictions,
        Err(error) => return HttpResponse::BadGateway().json(serde_json::json!({"detail": error.to_string()})),
    };
    if predictions.len() != request.flows.len() {
        return HttpResponse::BadGateway().json(serde_json::json!({"detail": "ML engine returned a different batch size"}));
    }
    for (flow, prediction) in request.flows.iter().zip(predictions.iter()) {
        if let Err(error) = persist_prediction(&state, flow, prediction) {
            return HttpResponse::BadRequest().json(serde_json::json!({"detail": error}));
        }
    }
    HttpResponse::Ok().json(predictions)
}

#[get("/api/model")]
pub async fn model_info() -> HttpResponse {
    HttpResponse::Ok().json(serde_json::json!({
        "model_source": std::env::var("AI_NIDS_MODEL_SOURCE").unwrap_or_else(|_| "python-api".to_string()),
        "inference_engine_url": std::env::var("AI_ENGINE_URL").unwrap_or_else(|_| "http://127.0.0.1:8001".to_string()),
        "bridge": "rust-actix",
        "note": "Model artifacts are loaded by the Python inference service; the bridge forwards the 54-feature vector.",
    }))
}

#[post("/api/capture/pcap")]
pub async fn capture_pcap_unavailable() -> HttpResponse {
    HttpResponse::NotImplemented().json(serde_json::json!({
        "detail": "PCAP upload is served by the Python inference service at /api/capture/pcap. The Rust bridge ingests extracted 54-feature flows via /api/predict; use capture_engine for live/Npcap or offline PCAP capture."
    }))
}

#[get("/api/report")]
pub async fn report(state: web::Data<AppState>, query: web::Query<ReportQuery>) -> HttpResponse {
    if query.format.as_deref().is_some_and(|format| format != "csv") {
        return HttpResponse::BadRequest().json(serde_json::json!({"detail": "Only CSV reports are supported"}));
    }
    let start = match report_date_bound(query.start.as_ref(), false) {
        Ok(value) => value,
        Err(error) => return HttpResponse::BadRequest().json(serde_json::json!({"detail": error})),
    };
    let end = match report_date_bound(query.end.as_ref(), true) {
        Ok(value) => value,
        Err(error) => return HttpResponse::BadRequest().json(serde_json::json!({"detail": error})),
    };
    if start.zip(end).is_some_and(|(start, end)| start > end) {
        return HttpResponse::BadRequest().json(serde_json::json!({"detail": "Report start date must not be after end date"}));
    }
    let alerts = match state.generator.database().get_recent_alerts(100_000) {
        Ok(alerts) => alerts,
        Err(error) => return HttpResponse::InternalServerError().json(serde_json::json!({"detail": error.to_string()})),
    };
    let mut csv = String::from("id,timestamp,severity,source,destination,attack_type,confidence,acknowledged\n");
    for alert in alerts.into_iter().filter(|alert| {
        start.map_or(true, |start| alert.timestamp >= start as u64)
            && end.map_or(true, |end| alert.timestamp <= end as u64)
    }) {
        let destination = format!("{}:{}", alert.dst_ip, alert.dst_port);
        csv.push_str(&format!(
            "{},{},{},{},{},{},{},{}\n",
            alert.id,
            alert.timestamp,
            csv_cell(&alert.severity.to_string()),
            csv_cell(&alert.src_ip),
            csv_cell(&destination),
            csv_cell(&alert.attack_type),
            alert.confidence,
            alert.acknowledged
        ));
    }
    HttpResponse::Ok()
        .content_type("text/csv")
        .append_header(("Content-Disposition", "attachment; filename=ai-nids-report.csv"))
        .body(csv)
}
