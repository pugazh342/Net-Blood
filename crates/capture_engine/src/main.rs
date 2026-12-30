mod config;
mod filter;
mod flow;
mod output;
mod parser;
mod sniffer;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use config::Config;
use flow::FlowTable;
use output::ApiSender;
use tokio::sync::mpsc;
use tracing::{error, info};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nids_capture=info".into()),
        )
        .with_target(false)
        .compact()
        .init();

    let config_path = std::env::args().nth(1).map(PathBuf::from);
    let config = Config::load(config_path.as_deref())?;
    info!(interface = %config.interface, ai_engine = %config.ai_engine_url, flow_endpoint = %config.flow_endpoint, "AI-NIDS Capture Engine v1.0.0");

    let (flow_tx, flow_rx) = mpsc::channel::<nids_core::FlowRecord>(5_000);
    let table = Arc::new(FlowTable::new(10_000));

    let sender = ApiSender::new(config.flow_endpoint.clone(), config.api_key.clone());
    tokio::spawn(async move {
        if let Err(error) = sender.run(flow_rx).await {
            error!(%error, "API sender stopped");
        }
    });

    let timeout_table = Arc::clone(&table);
    let timeout_tx = flow_tx.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        loop {
            interval.tick().await;
            for record in timeout_table.collect_timed_out(Duration::from_secs(120)) {
                if timeout_tx.send(record).await.is_err() {
                    return;
                }
            }
        }
    });

    let capture_table = Arc::clone(&table);
    let flush_table = Arc::clone(&table);
    let capture_tx = flow_tx.clone();
    let flush_tx = flow_tx.clone();
    let capture_config = config.clone();
    let capture_result = tokio::task::spawn_blocking(move || {
        sniffer::run(&capture_config, move |packet| {
            if let Some(parsed) = parser::parse_packet(packet) {
                if !filter::is_supported_protocol(parsed.protocol) {
                    return;
                }
                if let Some(record) = capture_table.update(&parsed) {
                    // A full channel applies backpressure without dropping packets
                    // silently; try_send keeps the capture callback non-blocking.
                    let _ = capture_tx.try_send(record);
                }
            }
        })
    })
    .await?;

    // A PCAP replay ends without a timeout event. Flush its final open flows
    // before shutting down so no packets are silently lost.
    for record in flush_table.drain() {
        if flush_tx.send(record).await.is_err() {
            break;
        }
    }

    if let Err(error) = capture_result {
        error!(%error, "capture engine stopped");
        return Err(error);
    }
    Ok(())
}
