//! AegisNet SQLite WAL Time-Series & Forensics Storage Engine.
//!
//! Stores connection history, throughput samples, bandwidth rollups, firewall rules,
//! anomaly alerts, the anomaly detector's baseline, and settings.

mod migrations;
mod queries;
mod rules;
mod writer;

#[cfg(test)]
mod tests;

use std::path::Path;
use std::sync::{Mutex, MutexGuard, PoisonError};

use aegis_types::TimeRange;
use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use serde::{de::DeserializeOwned, Serialize};

pub use queries::{GeoBreakdownRow, HostAppUsage, HostReport};
pub use rules::app_firewall_status;
pub use writer::RollupDelta;

/// `GeoInfo::country_code` used for private, link-local and other non-internet addresses.
///
/// `aegis-core` produces it, the storage layer keeps such traffic out of country statistics.
pub const LOCAL_COUNTRY_CODE: &str = "LAN";

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const DAY_MS: i64 = 24 * HOUR_MS;

/// SQLite-backed repository for AegisNet telemetry and configuration.
///
/// Calls on one instance are serialized. Open a second, read-only instance for concurrent
/// reads: WAL mode lets it run alongside the writer.
pub struct AegisStore {
    conn: Mutex<Connection>,
}

impl AegisStore {
    /// Opens (or creates) the SQLite database in WAL mode and runs migrations.
    pub fn open<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open(path)
            .with_context(|| format!("cannot open database {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        Self::migrated(conn)
    }

    /// Opens an existing database without write access and without migrating it.
    pub fn open_read_only<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("cannot open database {}", path.display()))?;
        migrations::ensure_current(&conn)?;
        Ok(Self::from_connection(conn))
    }

    /// Opens an in-memory SQLite database (useful for unit tests).
    pub fn open_in_memory() -> Result<Self> {
        Self::migrated(Connection::open_in_memory()?)
    }

    fn migrated(mut conn: Connection) -> Result<Self> {
        migrations::migrate(&mut conn)?;
        Ok(Self::from_connection(conn))
    }

    fn from_connection(conn: Connection) -> Self {
        conn.set_prepared_statement_cache_capacity(64);
        Self {
            conn: Mutex::new(conn),
        }
    }

    /// A panic in another thread cannot leave SQLite half-written: its transaction rolls back.
    fn conn(&self) -> MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Start of the time window; `0` for [`TimeRange::All`].
fn cutoff_ms(range: TimeRange) -> i64 {
    let span = match range {
        TimeRange::Last15Min => 15 * MINUTE_MS,
        TimeRange::Last1Hour => HOUR_MS,
        TimeRange::Last24Hours => DAY_MS,
        TimeRange::Last7Days => 7 * DAY_MS,
        TimeRange::Last30Days => 30 * DAY_MS,
        TimeRange::All => return 0,
    };
    now_ms() - span
}

fn bucket_start(timestamp_ms: i64, width_ms: i64) -> i64 {
    timestamp_ms - timestamp_ms.rem_euclid(width_ms)
}

/// Stores contract enums under the same names they have in JSON.
fn enum_to_text<T: Serialize>(value: &T) -> Result<String> {
    match serde_json::to_value(value)? {
        serde_json::Value::String(text) => Ok(text),
        other => anyhow::bail!("expected a string enum, got {other}"),
    }
}

/// Reads a contract enum column inside a rusqlite row mapper.
fn enum_from_row<T: DeserializeOwned>(row: &rusqlite::Row, idx: usize) -> rusqlite::Result<T> {
    enum_from_text(idx, row.get(idx)?)
}

fn enum_from_text<T: DeserializeOwned>(idx: usize, text: String) -> rusqlite::Result<T> {
    serde_json::from_value(serde_json::Value::String(text)).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(idx, rusqlite::types::Type::Text, Box::new(e))
    })
}

/// SQLite integers are signed 64-bit; saturate instead of failing the whole batch.
fn to_db(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn from_db(value: i64) -> u64 {
    u64::try_from(value).unwrap_or(0)
}

fn count(value: i64) -> u32 {
    u32::try_from(value).unwrap_or(if value < 0 { 0 } else { u32::MAX })
}
