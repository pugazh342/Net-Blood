use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredictRequest {
    pub flow_id: String,
    pub features: Vec<f64>,
    #[serde(default)]
    pub src_ip: Option<String>,
    #[serde(default)]
    pub dst_ip: Option<String>,
    #[serde(default)]
    pub src_port: Option<u16>,
    #[serde(default)]
    pub dst_port: Option<u16>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub timestamp: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchPredictRequest {
    pub flows: Vec<PredictRequest>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PredictionResponse {
    pub flow_id: String,
    pub attack_type: String,
    pub confidence: f64,
    pub threat_level: String,
    pub is_attack: bool,
    pub probabilities: std::collections::HashMap<String, f64>,
    #[serde(default)]
    pub model_source: Option<String>,
}

pub struct MlClient {
    client: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
}

impl MlClient {
    pub fn new(base_url: String, api_key: Option<String>) -> Self {
        Self { client: reqwest::Client::new(), base_url: base_url.trim_end_matches('/').to_string(), api_key }
    }

    /// The Python inference engine mounts every route under `/api`.
    fn predict_url(&self) -> String {
        format!("{}/api/predict", self.base_url)
    }

    fn predict_batch_url(&self) -> String {
        format!("{}/api/predict/batch", self.base_url)
    }

    pub async fn predict(&self, request: &PredictRequest) -> Result<PredictionResponse, reqwest::Error> {
        let mut builder = self.client.post(self.predict_url()).json(request);
        if let Some(key) = &self.api_key {
            builder = builder.header("X-API-Key", key);
        }
        builder.send().await?.error_for_status()?.json().await
    }

    pub async fn predict_batch(&self, request: &BatchPredictRequest) -> Result<Vec<PredictionResponse>, reqwest::Error> {
        let mut builder = self.client.post(self.predict_batch_url()).json(request);
        if let Some(key) = &self.api_key {
            builder = builder.header("X-API-Key", key);
        }
        builder.send().await?.error_for_status()?.json().await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prediction_urls_use_the_api_prefix() {
        let client = MlClient::new("http://127.0.0.1:8001/".to_string(), None);
        assert_eq!(client.predict_url(), "http://127.0.0.1:8001/api/predict");
        assert_eq!(client.predict_batch_url(), "http://127.0.0.1:8001/api/predict/batch");
    }
}
