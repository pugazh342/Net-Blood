use nids_core::{AlertSeverity, FlowFeatures, RuleMatch};

pub trait DetectionRule: Send + Sync {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch>;
}

pub struct SynFloodRule {
    pub syn_threshold: u64,
    pub ack_threshold: u64,
    pub packet_threshold: u64,
}

impl Default for SynFloodRule {
    fn default() -> Self { Self { syn_threshold: 50, ack_threshold: 5, packet_threshold: 100 } }
}

impl DetectionRule for SynFloodRule {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch> {
        let syn = features.get(30) as u64;
        let ack = features.get(33) as u64;
        let packets = features.total_packets();
        (syn > self.syn_threshold && ack < self.ack_threshold && packets > self.packet_threshold).then(||
            RuleMatch::new("SYN_FLOOD", AlertSeverity::Critical, 1.0, "SYN flood pattern: high SYN count with few ACK flags")
        )
    }
}

pub struct PortScanRule {
    pub packet_size_threshold: f64,
    pub rst_threshold: u64,
    pub pps_threshold: f64,
}

impl Default for PortScanRule {
    fn default() -> Self { Self { packet_size_threshold: 60.0, rst_threshold: 5, pps_threshold: 100.0 } }
}

impl DetectionRule for PortScanRule {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch> {
        let small_packets = features.get(38) > 0.0 && features.get(38) < self.packet_size_threshold;
        let resets = features.get(31) as u64 > self.rst_threshold;
        let fast = features.packets_per_second() > self.pps_threshold;
        (small_packets && resets && fast).then(||
            RuleMatch::new("PORT_SCAN", AlertSeverity::High, 0.8, "Small-packet, reset-heavy scan pattern detected")
        )
    }
}

pub struct DataExfiltrationRule {
    pub ratio_threshold: f64,
    pub byte_threshold: u64,
}

impl Default for DataExfiltrationRule {
    fn default() -> Self { Self { ratio_threshold: 0.1, byte_threshold: 10_000_000 } }
}

impl DetectionRule for DataExfiltrationRule {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch> {
        let ratio = features.get(37);
        let forward_bytes = features.get(3) as u64;
        (ratio < self.ratio_threshold && forward_bytes > self.byte_threshold).then(||
            RuleMatch::new("DATA_EXFILTRATION", AlertSeverity::Critical, 1.0, "Unusually large outbound flow with minimal return traffic")
        )
    }
}

pub struct BruteForceRule {
    pub rst_threshold: u64,
    pub pps_threshold: f64,
}

impl Default for BruteForceRule {
    fn default() -> Self { Self { rst_threshold: 5, pps_threshold: 100.0 } }
}

impl DetectionRule for BruteForceRule {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch> {
        (features.get(31) as u64 > self.rst_threshold && features.packets_per_second() > self.pps_threshold).then(||
            RuleMatch::new("BRUTE_FORCE", AlertSeverity::High, 0.8, "Repeated connection attempts and reset responses detected")
        )
    }
}

pub struct DdosVolumeRule {
    pub bytes_per_second_threshold: f64,
}

impl Default for DdosVolumeRule {
    fn default() -> Self { Self { bytes_per_second_threshold: 100_000_000.0 } }
}

impl DetectionRule for DdosVolumeRule {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch> {
        (features.bytes_per_second() > self.bytes_per_second_threshold).then(||
            RuleMatch::new("DDoS_VOLUME", AlertSeverity::Critical, 1.0, "Sustained high-volume traffic threshold exceeded")
        )
    }
}

pub struct SlowDosRule {
    pub pps_threshold: f64,
    pub duration_threshold: f64,
}

impl Default for SlowDosRule {
    fn default() -> Self { Self { pps_threshold: 2.0, duration_threshold: 30.0 } }
}

impl DetectionRule for SlowDosRule {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch> {
        (features.packets_per_second() > 0.0 && features.packets_per_second() < self.pps_threshold && features.get(0) > self.duration_threshold * 1_000_000.0).then(||
            RuleMatch::new("SLOW_DOS", AlertSeverity::Medium, 0.6, "Low-rate, long-duration connection pattern detected")
        )
    }
}

pub struct BotnetRule;

impl DetectionRule for BotnetRule {
    fn check(&self, features: &FlowFeatures) -> Option<RuleMatch> {
        let forward = features.get(1);
        let backward = features.get(2);
        (forward > 0.0 && backward > forward * 4.0 && features.packets_per_second() > 20.0).then(||
            RuleMatch::new("BOTNET_BEACON", AlertSeverity::High, 0.8, "Asymmetric beacon-like traffic pattern detected")
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn features() -> FlowFeatures { FlowFeatures::default() }

    #[test]
    fn syn_flood_rule_fires() {
        let mut values = [0.0; 54];
        values[1] = 200.0;
        values[30] = 200.0;
        values[33] = 1.0;
        let rule = SynFloodRule::default();
        assert!(rule.check(&FlowFeatures::from_values(values)).is_some());
    }

    #[test]
    fn normal_traffic_does_not_fire() {
        let rule = SynFloodRule::default();
        assert!(rule.check(&features()).is_none());
    }
}
