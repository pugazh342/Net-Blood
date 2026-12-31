//! Bounded rolling per-source window producing the shared 54-feature vector.
//!
//! Only packets *from* the tracked source IP are counted as forward packets;
//! this models the initiator direction required by the seven deterministic
//! Net-Blood rules without requiring bidirectional flow reassembly in the
//! inline fast path. All state is time-bounded and memory-capped.

use std::collections::{HashMap, VecDeque};

use nids_core::FlowFeatures;

use crate::packet::PacketMeta;

const MAX_SAMPLES_PER_SOURCE: usize = 50_000;
const MAX_SOURCES: usize = 20_000;

#[derive(Debug, Clone)]
struct PacketSample {
    ts_ms: u64,
    bytes: u64,
    syn: bool,
    rst: bool,
    ack: bool,
}

#[derive(Debug, Clone)]
struct SourceWindow {
    samples: VecDeque<PacketSample>,
    last_seen_ms: u64,
}

/// Aggregated rolling features for one source address.
#[derive(Debug, Clone)]
pub struct SourceFeatures {
    pub features: FlowFeatures,
    pub packets: usize,
    pub bytes: u64,
    pub first_ts_ms: u64,
    pub last_ts_ms: u64,
}

/// Sliding window keyed by source IP.
#[derive(Debug, Clone)]
pub struct RollingState {
    window_ms: u64,
    sources: HashMap<String, SourceWindow>,
}

impl RollingState {
    pub fn new(window_ms: u64) -> Self {
        Self {
            window_ms: window_ms.max(1),
            sources: HashMap::new(),
        }
    }

    pub fn window_ms(&self) -> u64 {
        self.window_ms
    }

    pub fn source_count(&self) -> usize {
        self.sources.len()
    }

    pub fn clear(&mut self) {
        self.sources.clear();
    }

    fn evict(&mut self, now_ms: u64) {
        let cutoff = now_ms.saturating_sub(self.window_ms);
        for window in self.sources.values_mut() {
            while window.samples.front().is_some_and(|s| s.ts_ms < cutoff) {
                window.samples.pop_front();
            }
        }
        self.sources.retain(|_, window| !window.samples.is_empty());
    }

    fn enforce_source_cap(&mut self) {
        if self.sources.len() <= MAX_SOURCES {
            return;
        }
        let Some(oldest) = self
            .sources
            .iter()
            .min_by_key(|(_, window)| window.last_seen_ms)
            .map(|(ip, _)| ip.clone())
        else {
            return;
        };
        self.sources.remove(&oldest);
    }

    /// Record one packet and return the current rolling feature vector for its source.
    pub fn observe(&mut self, packet: &PacketMeta) -> SourceFeatures {
        self.evict(packet.ts_ms);
        let window = self
            .sources
            .entry(packet.src_ip.clone())
            .or_insert_with(|| SourceWindow {
                samples: VecDeque::new(),
                last_seen_ms: packet.ts_ms,
            });
        window.last_seen_ms = packet.ts_ms;
        if window.samples.len() >= MAX_SAMPLES_PER_SOURCE {
            window.samples.pop_front();
        }
        window.samples.push_back(PacketSample {
            ts_ms: packet.ts_ms,
            bytes: packet.length as u64,
            syn: packet.is_syn(),
            rst: packet.is_rst(),
            ack: packet.is_ack(),
        });
        self.enforce_source_cap();
        self.features_for(&packet.src_ip)
    }

    /// Current rolling features for a source (without recording a new packet).
    pub fn features_for(&self, src_ip: &str) -> SourceFeatures {
        let Some(window) = self.sources.get(src_ip) else {
            return SourceFeatures {
                features: FlowFeatures::default(),
                packets: 0,
                bytes: 0,
                first_ts_ms: 0,
                last_ts_ms: 0,
            };
        };
        let packets = window.samples.len();
        let mut bytes: u64 = 0;
        let mut syn: u64 = 0;
        let mut rst: u64 = 0;
        let mut ack: u64 = 0;
        for sample in &window.samples {
            bytes += sample.bytes;
            syn += u64::from(sample.syn);
            rst += u64::from(sample.rst);
            ack += u64::from(sample.ack);
        }
        let first_ts_ms = window.samples.front().map(|s| s.ts_ms).unwrap_or(0);
        let last_ts_ms = window.samples.back().map(|s| s.ts_ms).unwrap_or(0);
        let duration_ms = last_ts_ms.saturating_sub(first_ts_ms).max(1);
        let seconds = duration_ms as f64 / 1_000.0;
        let mut values = [0.0f64; nids_core::FEATURE_COUNT];
        values[0] = (duration_ms as f64) * 1_000.0; // duration in microseconds
        values[1] = packets as f64; // forward packets
        values[3] = bytes as f64; // forward bytes
        values[13] = bytes as f64 / seconds; // bytes per second
        values[14] = packets as f64 / seconds; // packets per second
        values[30] = syn as f64; // SYN flag count
        values[31] = rst as f64; // RST flag count
        values[33] = ack as f64; // ACK flag count
        values[37] = 0.0; // down/up ratio (no reverse traffic in source window)
        values[38] = if packets > 0 {
            bytes as f64 / packets as f64
        } else {
            0.0
        };
        SourceFeatures {
            features: FlowFeatures::from_values(values),
            packets,
            bytes,
            first_ts_ms,
            last_ts_ms,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn syn(ip: &str, ts_ms: u64) -> PacketMeta {
        PacketMeta {
            src_ip: ip.into(),
            dst_ip: "10.0.0.14".into(),
            src_port: 43000,
            dst_port: 80,
            protocol: 6,
            tcp_flags: 0x02,
            length: 60,
            ts_ms,
        }
    }

    #[test]
    fn rolling_window_accumulates_and_expires() {
        let mut state = RollingState::new(1_000);
        for ts in 0..60 {
            state.observe(&syn("203.0.113.7", ts));
        }
        let stats = state.features_for("203.0.113.7");
        assert_eq!(stats.packets, 60);
        assert_eq!(stats.features.get(30), 60.0);
        assert_eq!(stats.features.get(38), 60.0);

        // At t=5_000 all earlier samples are outside the 1 s window.
        state.observe(&syn("203.0.113.7", 5_000));
        let stats = state.features_for("203.0.113.7");
        assert_eq!(stats.packets, 1);
        assert_eq!(state.source_count(), 1);
    }

    #[test]
    fn empty_features_are_safe() {
        let state = RollingState::new(1_000);
        let stats = state.features_for("203.0.113.7");
        assert_eq!(stats.packets, 0);
        assert_eq!(stats.features.values.len(), 54);
    }
}
