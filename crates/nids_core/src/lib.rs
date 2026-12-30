pub mod alert;
pub mod flow;

pub use alert::{Alert, AlertSeverity, CompositeScorer, RuleMatch};
pub use flow::{FlowFeatures, FlowKey, FlowRecord};

pub const FEATURE_COUNT: usize = 54;
pub const CLASS_NAMES: [&str; 8] = [
    "Benign", "DoS", "DDoS", "PortScan", "BruteForce", "WebAttack", "Botnet", "ZeroDay",
];
