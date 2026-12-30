use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub interface: String,
    pub ai_engine_url: String,
    pub flow_endpoint: String,
    pub api_key: Option<String>,
    pub offline_file: Option<PathBuf>,
    pub bpf: Option<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interface: "eth0".to_string(),
            ai_engine_url: "http://127.0.0.1:8001".to_string(),
            flow_endpoint: "http://127.0.0.1:8080/api/predict".to_string(),
            api_key: None,
            offline_file: None,
            bpf: None,
        }
    }
}

impl Config {
    pub fn load(path: Option<&Path>) -> Result<Self> {
        let mut config = Self::default();
        if let Some(path) = path.filter(|path| path.exists()) {
            let contents = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
            config = toml::from_str(&contents).with_context(|| format!("parsing {}", path.display()))?;
        }
        if let Ok(interface) = std::env::var("NIDS_INTERFACE") {
            config.interface = interface;
        }
        if let Ok(url) = std::env::var("AI_ENGINE_URL") {
            config.ai_engine_url = url;
        }
        if let Ok(endpoint) = std::env::var("NIDS_FLOW_ENDPOINT") {
            config.flow_endpoint = endpoint;
        }
        if let Ok(key) = std::env::var("AI_NIDS_API_KEY") {
            config.api_key = Some(key);
        }
        if let Ok(file) = std::env::var("NIDS_PCAP_FILE") {
            config.offline_file = Some(PathBuf::from(file));
        }
        if let Ok(filter) = std::env::var("NIDS_BPF") {
            config.bpf = Some(filter);
        }
        Ok(config)
    }
}
