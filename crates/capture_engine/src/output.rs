use anyhow::Result;
use nids_core::FlowRecord;
use tokio::sync::mpsc;

pub struct ApiSender {
    client: reqwest::Client,
    endpoint: String,
    api_key: Option<String>,
}

impl ApiSender {
    pub fn new(endpoint: String, api_key: Option<String>) -> Self {
        Self {
            client: reqwest::Client::new(),
            endpoint,
            api_key,
        }
    }

    pub async fn run(self, mut receiver: mpsc::Receiver<FlowRecord>) -> Result<()> {
        while let Some(record) = receiver.recv().await {
            let body = serde_json::json!({
                "flow_id": record.flow_id.as_str(),
                "features": record.features.values.as_slice(),
                "src_ip": record.src_ip.as_str(),
                "dst_ip": record.dst_ip.as_str(),
                "src_port": record.src_port,
                "dst_port": record.dst_port,
                "protocol": record.protocol.as_str(),
                "timestamp": record.timestamp,
            });
            let mut request = self.client.post(&self.endpoint).json(&body);
            if let Some(key) = &self.api_key {
                request = request.header("X-API-Key", key);
            }
            match request.send().await {
                Ok(response) if response.status().is_success() => {
                    tracing::debug!(flow_id = %record.flow_id, "flow classified");
                }
                Ok(response) => tracing::warn!(status = %response.status(), "AI engine rejected flow"),
                Err(error) => tracing::warn!(%error, "AI engine request failed"),
            }
        }
        Ok(())
    }
}
