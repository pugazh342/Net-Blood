use serde::{Deserialize, Serialize};

use crate::FEATURE_COUNT;

/// A bidirectional transport-flow key. The lower endpoint is always stored first.
#[derive(Debug, Clone, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlowKey {
    pub src_ip: [u8; 4],
    pub dst_ip: [u8; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: u8,
}

impl FlowKey {
    pub fn new(src_ip: [u8; 4], dst_ip: [u8; 4], src_port: u16, dst_port: u16, protocol: u8) -> Self {
        let forward = (src_ip, src_port) <= (dst_ip, dst_port);
        if forward {
            Self { src_ip, dst_ip, src_port, dst_port, protocol }
        } else {
            Self { src_ip: dst_ip, dst_ip: src_ip, src_port: dst_port, dst_port: src_port, protocol }
        }
    }

    pub fn bidirectional(&self) -> Self {
        Self::new(self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol)
    }

    pub fn ip_string(ip: &[u8; 4]) -> String {
        format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
    }
}

/// The stable 54-value vector shared by Rust, Python, and the REST API.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlowFeatures {
    pub values: Vec<f64>,
}

impl Default for FlowFeatures {
    fn default() -> Self {
        Self { values: vec![0.0; FEATURE_COUNT] }
    }
}

impl FlowFeatures {
    pub fn from_values(values: [f64; FEATURE_COUNT]) -> Self {
        Self { values: values.to_vec() }
    }

    pub fn from_vec(values: Vec<f64>) -> Result<Self, String> {
        if values.len() != FEATURE_COUNT {
            return Err(format!("Expected {} features, received {}", FEATURE_COUNT, values.len()));
        }
        if values.iter().any(|value| !value.is_finite()) {
            return Err("All feature values must be finite".to_string());
        }
        Ok(Self { values })
    }

    pub fn get(&self, index: usize) -> f64 {
        self.values.get(index).copied().unwrap_or(0.0)
    }

    pub fn packets_per_second(&self) -> f64 {
        self.get(14)
    }

    pub fn bytes_per_second(&self) -> f64 {
        self.get(13)
    }

    pub fn total_packets(&self) -> u64 {
        (self.get(1) + self.get(2)).max(0.0) as u64
    }

    pub fn total_bytes(&self) -> u64 {
        (self.get(3) + self.get(4)).max(0.0) as u64
    }
}

/// Metadata needed by the alert store and API responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FlowRecord {
    pub flow_id: String,
    pub timestamp: u64,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub protocol: String,
    pub features: FlowFeatures,
    pub label: Option<String>,
    pub confidence: Option<f64>,
    pub threat_level: Option<String>,
}

impl FlowRecord {
    pub fn from_key(key: &FlowKey, features: FlowFeatures, timestamp: u64) -> Self {
        Self {
            flow_id: format!("{}:{}-{}:{}", FlowKey::ip_string(&key.src_ip), key.src_port, FlowKey::ip_string(&key.dst_ip), key.dst_port),
            timestamp,
            src_ip: FlowKey::ip_string(&key.src_ip),
            dst_ip: FlowKey::ip_string(&key.dst_ip),
            src_port: key.src_port,
            dst_port: key.dst_port,
            protocol: match key.protocol {
                6 => "TCP".to_string(),
                17 => "UDP".to_string(),
                1 => "ICMP".to_string(),
                other => other.to_string(),
            },
            features,
            label: None,
            confidence: None,
            threat_level: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_key_is_bidirectional() {
        let first = FlowKey::new([192, 168, 1, 1], [10, 0, 0, 1], 1234, 80, 6);
        let second = FlowKey::new([10, 0, 0, 1], [192, 168, 1, 1], 80, 1234, 6);
        assert_eq!(first, second);
    }

    #[test]
    fn feature_vector_has_stable_size() {
        let features = FlowFeatures::default();
        assert_eq!(features.values.len(), 54);
        assert_eq!(features.packets_per_second(), 0.0);
    }
}
