mod ml_client;
mod routes;
mod state;

use std::path::Path;

use actix_cors::Cors;
use actix_web::body::MessageBody;
use actix_web::dev::{ServiceRequest, ServiceResponse};
use actix_web::middleware::{from_fn, Logger, Next};
use actix_web::{web, App, Error, HttpServer, HttpResponse};
use anyhow::{Context, Result};
use ml_client::MlClient;
use state::AppState;
use tracing::info;

/// Opt-in shared-secret gate. It is a no-op unless AI_NIDS_API_KEY is set, in
/// which case every /api route except /api/health requires X-API-Key or a
/// Bearer token. The bridge also sends this same secret to the Python engine.
async fn api_key_middleware(
    req: ServiceRequest,
    next: Next<impl MessageBody + 'static>,
) -> Result<ServiceResponse<impl MessageBody>, Error> {
    let is_options = req.method() == actix_web::http::Method::OPTIONS;
    let expected = std::env::var("AI_NIDS_API_KEY").unwrap_or_default();
    let expected = expected.trim().to_string();
    let path = req.path().to_string();

    let authorized = is_options
        || expected.is_empty()
        || !path.starts_with("/api")
        || path == "/api/health"
        || {
            let header_key = req
                .headers()
                .get("x-api-key")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_string();
            let authorization = req
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
                .to_string();
            let mut token = header_key;
            if let Some(bearer) = authorization
                .strip_prefix("Bearer ")
                .or_else(|| authorization.strip_prefix("bearer "))
            {
                token = bearer.trim().to_string();
            }
            token == expected
        };

    if !authorized {
        let response = HttpResponse::Unauthorized().json(serde_json::json!({
            "detail": "Invalid or missing API key"
        }));
        return Ok(req.into_response(response).map_into_right_body());
    }

    let response = next.call(req).await?;
    Ok(response.map_into_left_body())
}

#[actix_web::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "api_server=info,actix_web=warn".into()),
        )
        .with_target(false)
        .compact()
        .init();

    let database_path = std::env::var("AI_NIDS_DB").unwrap_or_else(|_| "data/ai_nids.db".to_string());
    if let Some(parent) = Path::new(&database_path).parent().filter(|parent| !parent.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent).with_context(|| format!("creating database directory {}", parent.display()))?;
    }
    let state = web::Data::new(AppState::new(&database_path)?);
    let ml_url = std::env::var("AI_ENGINE_URL").unwrap_or_else(|_| "http://127.0.0.1:8001".to_string());
    let api_key = std::env::var("AI_NIDS_API_KEY").ok();
    let ml_client = web::Data::new(MlClient::new(ml_url, api_key));

    info!("AI-NIDS API Server starting on 0.0.0.0:8080");
    HttpServer::new(move || {
        let mut cors = Cors::default()
            .allow_any_method()
            .allow_any_header()
            .max_age(3600);
        let origins = std::env::var("AI_NIDS_CORS_ORIGINS").unwrap_or_else(|_| "*".to_string());
        let origin_list: Vec<&str> = origins.split(',').map(str::trim).filter(|value| !value.is_empty()).collect();
        if origin_list.is_empty() || origin_list.iter().any(|origin| *origin == "*") {
            cors = cors.allow_any_origin();
        } else {
            for origin in origin_list {
                cors = cors.allowed_origin(origin);
            }
        }

        App::new()
            .app_data(state.clone())
            .app_data(ml_client.clone())
            .wrap(cors)
            .wrap(Logger::default())
            .wrap(from_fn(api_key_middleware))
            .service(routes::health)
            .service(routes::interfaces)
            .service(routes::start_capture)
            .service(routes::stop_capture)
            .service(routes::stats)
            .service(routes::live_stats)
            .service(routes::recent_flows)
            .service(routes::list_flows)
            .service(routes::flow_by_id)
            .service(routes::recent_alerts)
            .service(routes::list_alerts)
            .service(routes::alert_by_id)
            .service(routes::acknowledge_alert)
            .service(routes::acknowledge_all)
            .service(routes::predict_single)
            .service(routes::predict_batch)
            .service(routes::model_info)
            .service(routes::capture_pcap_unavailable)
            .service(routes::report)
    })
    .bind(("0.0.0.0", 8080))?
    .workers(std::thread::available_parallelism().map(|value| value.get()).unwrap_or(4))
    .run()
    .await?;
    Ok(())
}
