use thiserror::Error;

/// Structured failures of the firewall engine. Recoverable from the trait's
/// `anyhow::Error` with `downcast_ref::<FirewallError>()`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum FirewallError {
    #[error("invalid firewall rule: {0}")]
    InvalidRule(String),
    #[error("firewall rule {0} not found")]
    RuleNotFound(String),
    #[error("ask-to-connect prompt {0} not found or already resolved")]
    PromptNotFound(String),
    #[error("invalid decision scope {0:?}, expected \"app\" or \"endpoint\"")]
    InvalidScope(String),
    #[error("{operation} failed with 0x{code:08X}: {message}")]
    Wfp {
        operation: &'static str,
        code: u32,
        message: String,
    },
    #[error("the Windows Filtering Platform is only available on Windows")]
    Unsupported,
}

impl FirewallError {
    /// True when the WFP session itself is gone (e.g. the Base Filtering Engine restarted),
    /// so every filter it owned is gone too and the session must be reopened.
    pub(crate) fn is_session_lost(&self) -> bool {
        const FWP_E_SESSION_ABORTED: u32 = 0x8032_0010;
        const ERROR_INVALID_HANDLE: u32 = 6;
        const RPC_S_INVALID_BINDING: u32 = 1702;
        const RPC_S_SERVER_UNAVAILABLE: u32 = 1722;
        const RPC_S_CALL_FAILED: u32 = 1726;
        const RPC_S_CALL_FAILED_DNE: u32 = 1727;
        matches!(
            self,
            Self::Wfp {
                code: FWP_E_SESSION_ABORTED
                    | ERROR_INVALID_HANDLE
                    | RPC_S_INVALID_BINDING
                    | RPC_S_SERVER_UNAVAILABLE
                    | RPC_S_CALL_FAILED
                    | RPC_S_CALL_FAILED_DNE,
                ..
            }
        )
    }
}
