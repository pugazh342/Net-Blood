use thiserror::Error;

#[derive(Debug, Error)]
pub enum EnforcementError {
    #[error("invalid policy: {0}")]
    InvalidPolicy(String),
    #[error("target is protected or allowlisted: {0}")]
    ProtectedTarget(String),
    #[error("enforcement adapter error: {0}")]
    Adapter(String),
    #[error("enforcement is disabled by the kill-switch")]
    KillSwitchEngaged,
}
