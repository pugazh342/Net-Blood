mod ml_client;
mod routes;
mod state;

use std::path::Path;

use actix_cors::Cors;
use actix_web::middleware::Logger;
use actix_web::{web, App, HttpServer};
use anyhow::{Context, Result};
use ml_client::MlClient;
use state::AppState;
use tracing::info;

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
        let cors = Cors::default()
            .allow_any_origin()
            .allow_any_method()
            .allow_any_header()
            .max_age(3600);
        App::new()
            .app_data(state.clone())
            .app_data(ml_client.clone())
            .wrap(cors)
            .wrap(Logger::default())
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
            .service(routes::predict_single)
            .service(routes::predict_batch)
            .service(routes::report)
    })
    .bind(("0.0.0.0", 8080))?
    .workers(std::thread::available_parallelism().map(|value| value.get()).unwrap_or(4))
    .run()
    .await?;
    Ok(())
}
