//! AegisNet Core Telemetry, DNS Correlation, GeoIP, and Anomaly Detection Engine.
//!
//! Owned by: Claude Code (Opus 5.6) — see `TASK_OPUS_CORE.md`.

use std::sync::{Mutex, MutexGuard, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use aegis_types::{
    AegisSettings, AnomalyAlert, ConnectionRecord, GeoInfo, ProcessInfo, ThroughputSample,
};
use anyhow::Result;

pub mod anomaly;
mod authenticode;
pub mod collector;
pub mod dns;
mod elevation;
mod engine;
pub mod flow_table;
pub mod geoip;
mod handle;
pub mod iphelper;
pub mod process;

pub use elevation::is_process_elevated;
pub use engine::WindowsTelemetryEngine;

use flow_table::IntervalSample;

/// Trait representing the live Windows telemetry engine (ETW + IP Helper + DNS + GeoIP + Anomalies).
#[async_trait::async_trait]
pub trait TelemetryEngine: Send + Sync {
    async fn start(&self) -> Result<()>;
    async fn stop(&self) -> Result<()>;
    fn is_elevated(&self) -> bool;
    /// Active connections plus those closed within the last minute (`is_active: false`), so that
    /// callers see final byte counts.
    fn active_connections(&self) -> Vec<ConnectionRecord>;
    fn latest_sample(&self) -> Option<ThroughputSample>;
    /// Every sample since the previous call, oldest first, so that a late caller misses nothing.
    /// Those of the last hour are kept. Engines without a queue have none.
    fn drain_samples(&self) -> Vec<IntervalSample> {
        Vec::new()
    }
    fn resolve_geo(&self, ip: &str) -> Option<GeoInfo>;
    fn resolve_process(&self, pid: u32) -> Option<ProcessInfo>;
    /// Describes a program by its path alone, for callers without a PID. The PID is 0.
    fn describe_program(&self, exe_path: &str) -> ProcessInfo;
    /// The name that DNS last answered with `ip`.
    fn resolve_domain(&self, ip: &str) -> Option<String>;
    fn update_settings(&self, settings: AegisSettings);
    fn drain_alerts(&self) -> Vec<AnomalyAlert>;
}

// A panic elsewhere must not take telemetry down with it, and no critical section in this crate
// leaves its data half-updated, so poisoning is ignored.

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn read<T>(lock: &RwLock<T>) -> RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(PoisonError::into_inner)
}

fn write<T>(lock: &RwLock<T>) -> RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(PoisonError::into_inner)
}
