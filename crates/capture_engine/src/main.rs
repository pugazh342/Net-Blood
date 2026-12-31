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
    info!(interface = %config.interface, ai_engine = %config.ai_engine_url, flow_endpoint = %config.flow_endpoint, "AI-NIDS Capture Engine v1.1.0");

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
        let mut ticks: u64 = 0;
        loop {
            interval.tick().await;
            ticks += 1;
            // 120 s idle timeout, 300 s absolute active lifetime.
            for record in timeout_table.collect_timed_out(Duration::from_secs(120), Duration::from_secs(300)) {
                if timeout_tx.send(record).await.is_err() {
                    return;
                }
            }
            if ticks % 60 == 0 {
                info!(active_flows = timeout_table.active_count(), "flow table status");
            }
        }
    });

    let capture_table = Arc::clone(&table);
    let capture_tx = flow_tx.clone();
    let capture_config = config.clone();
    let capture_result = tokio::task::spawn_blocking(move || {
        let mut dropped_flows: u64 = 0;
        sniffer::run(&capture_config, move |frame| {
            let Some(parsed) = parser::parse_packet(frame.data, frame.linktype) else {
                return;
            };
            if !filter::is_supported_protocol(parsed.protocol) {
                return;
            }
            if let Some(record) = capture_table.update(&parsed, frame.ts_us) {
                // try_send is intentionally non-blocking for the capture callback.
                // A full channel sheds the completed flow rather than stalling
                // packet capture; log periodically instead of silently ignoring it.
                if let Err(error) = capture_tx.try_send(record) {
                    dropped_flows += 1;
                    if dropped_flows == 1 || dropped_flows % 1_000 == 0 {
                        tracing::warn!(
                            dropped_flows,
                            %error,
                            "flow channel full; dropping completed flow (load shedding)"
                        );
                    }
                }
            }
        })
    })
    .await?;

    // A PCAP replay ends without a timeout event. Flush its final open flows
    // before shutting down so no packets are silently lost.
    for record in table.drain() {
        if flow_tx.send(record).await.is_err() {
            break;
        }
    }

    if let Err(error) = capture_result {
        error!(%error, "capture engine stopped");
        return Err(error);
    }
    Ok(())
}
