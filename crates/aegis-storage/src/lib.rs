//! AegisNet SQLite WAL Time-Series & Forensics Storage Engine.
//!
//! Stores long-term connection history, bandwidth rollups (per minute/hour/day),
//! firewall rules, anomaly alerts, and settings.
//!
//! Owned by: Claude Code (Opus 5.6) — see `TASK_OPUS_CORE.md`.

use std::path::Path;

use aegis_types::{
    AegisSettings, AnomalyAlert, AppTrafficSummary, ConnectionQuery, ConnectionRecord,
    FirewallRule, GeoMapNode, ThroughputSample, TimeRange,
};
use anyhow::Result;
use rusqlite::Connection;

/// SQLite-backed repository for AegisNet telemetry and configuration.
pub struct AegisStore {
    conn: Connection,
}

impl AegisStore {
    /// Opens (or creates) the SQLite database in WAL mode and runs migrations.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    /// Opens an in-memory SQLite database (useful for unit tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.migrate()?;
        Ok(store)
    }

    fn migrate(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS settings (
                key TEXT PRIMARY KEY,
                value_json TEXT NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    pub fn query_connections(&self, _query: &ConnectionQuery) -> Result<Vec<ConnectionRecord>> {
        Ok(Vec::new())
    }

    pub fn query_app_summaries(&self, _range: TimeRange) -> Result<Vec<AppTrafficSummary>> {
        Ok(Vec::new())
    }

    pub fn query_geo_nodes(&self, _range: TimeRange) -> Result<Vec<GeoMapNode>> {
        Ok(Vec::new())
    }

    pub fn query_throughput_series(&self, _range: TimeRange) -> Result<Vec<ThroughputSample>> {
        Ok(Vec::new())
    }

    pub fn list_anomalies(&self, _limit: u32) -> Result<Vec<AnomalyAlert>> {
        Ok(Vec::new())
    }

    pub fn list_rules(&self) -> Result<Vec<FirewallRule>> {
        Ok(Vec::new())
    }

    pub fn load_settings(&self) -> Result<AegisSettings> {
        Ok(AegisSettings::default())
    }
}
