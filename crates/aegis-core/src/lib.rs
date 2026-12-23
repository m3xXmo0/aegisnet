//! AegisNet Core Telemetry, DNS Correlation, GeoIP, and Anomaly Detection Engine.
//!
//! Owned by: Claude Code (Opus 5.6) — see `TASK_OPUS_CORE.md`.

use aegis_types::{
    AegisSettings, AnomalyAlert, ConnectionRecord, GeoInfo, ProcessInfo, ThroughputSample,
};
use anyhow::Result;

/// Trait representing the live Windows telemetry engine (ETW + IP Helper + DNS + GeoIP + Anomalies).
#[async_trait::async_trait]
pub trait TelemetryEngine: Send + Sync {
    async fn start(&self) -> Result<()>;
    async fn stop(&self) -> Result<()>;
    fn is_elevated(&self) -> bool;
    fn active_connections(&self) -> Vec<ConnectionRecord>;
    fn latest_sample(&self) -> Option<ThroughputSample>;
    fn resolve_geo(&self, ip: &str) -> Option<GeoInfo>;
    fn resolve_process(&self, pid: u32) -> Option<ProcessInfo>;
    fn update_settings(&self, settings: AegisSettings);
    fn drain_alerts(&self) -> Vec<AnomalyAlert>;
}

/// Placeholder helper checking whether the current process has Administrator privileges.
/// Opus 5.6: replace with proper Win32 `OpenProcessToken` + `GetTokenInformation(TokenElevation)`.
pub fn is_process_elevated() -> bool {
    false
}
