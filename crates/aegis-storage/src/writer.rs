//! Transactional batch writes, retention, and the anomaly detector's persisted baseline.

use std::collections::{HashMap, HashSet};

use aegis_types::{ConnectionRecord, Direction, RuleAction, ThroughputSample};
use anyhow::Result;
use rusqlite::{params, Connection, OptionalExtension};

use crate::{
    bucket_start, enum_to_text, now_ms, to_db, AegisStore, DAY_MS, HOUR_MS, LOCAL_COUNTRY_CODE,
    MINUTE_MS,
};

/// Assumed for a sample whose predecessor is missing.
const SAMPLE_INTERVAL_MS: i64 = 1_000;
/// After a longer gap AegisNet was not running, and the sample does not cover it.
const MAX_SAMPLE_GAP_MS: i64 = 10_000;

const ADD_COUNTERS: &str = "bytes_sent = bytes_sent + excluded.bytes_sent,
    bytes_received = bytes_received + excluded.bytes_received,
    connection_count = connection_count + excluded.connection_count,
    blocked_count = blocked_count + excluded.blocked_count";

/// Traffic to add to one rollup bucket. `None` means "unknown".
#[derive(Debug, Clone, Copy, Default)]
pub struct RollupDelta<'a> {
    pub timestamp_ms: i64,
    pub exe_path: &'a str,
    pub domain: Option<&'a str>,
    pub country_code: Option<&'a str>,
    pub city: Option<&'a str>,
    pub asn: Option<u32>,
    pub org: Option<&'a str>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connection_count: u32,
    pub blocked_count: u32,
}

impl AegisStore {
    /// Inserts or updates connections atomically and feeds their traffic growth into the rollups.
    ///
    /// Records carry cumulative byte counters; the difference to the stored row is what gets
    /// added to the bucket of `last_seen_ms`.
    pub fn upsert_connections_batch(&self, records: &[ConnectionRecord]) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        for record in records {
            upsert_connection(&tx, record)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Stores a sample and adds the bytes it stands for to its minute bucket: its rates, applied to
    /// the time since the previous sample.
    pub fn insert_throughput_sample(&self, sample: &ThroughputSample) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        let inserted = tx
            .prepare_cached("INSERT OR IGNORE INTO throughput_samples VALUES (?1, ?2, ?3, ?4, ?5)")?
            .execute(params![
                sample.timestamp_ms,
                to_db(sample.upload_bps),
                to_db(sample.download_bps),
                sample.active_connections,
                sample.blocked_count
            ])?;
        // A duplicate timestamp must not be counted twice in the minute bucket.
        if inserted == 1 {
            let previous: Option<i64> = tx
                .prepare_cached(
                    "SELECT MAX(timestamp_ms) FROM throughput_samples WHERE timestamp_ms < ?1",
                )?
                .query_row([sample.timestamp_ms], |row| row.get(0))?;
            let interval_ms = previous
                .map(|previous| sample.timestamp_ms - previous)
                .filter(|gap| *gap <= MAX_SAMPLE_GAP_MS)
                .unwrap_or(SAMPLE_INTERVAL_MS);
            let bytes = |bps: u64| to_db(bps.saturating_mul(interval_ms.unsigned_abs()) / 1_000);
            tx.prepare_cached(
                "INSERT INTO throughput_minutely VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                 ON CONFLICT(bucket_start_ms) DO UPDATE SET
                    bytes_sent = bytes_sent + excluded.bytes_sent,
                    bytes_received = bytes_received + excluded.bytes_received,
                    duration_ms = duration_ms + excluded.duration_ms,
                    active_connections = MAX(active_connections, excluded.active_connections),
                    blocked_count = blocked_count + excluded.blocked_count",
            )?
            .execute(params![
                bucket_start(sample.timestamp_ms, MINUTE_MS),
                bytes(sample.upload_bps),
                bytes(sample.download_bps),
                interval_ms,
                sample.active_connections,
                sample.blocked_count
            ])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Adds traffic that has no connection row of its own to the rollups.
    pub fn record_hourly_rollup(&self, delta: &RollupDelta) -> Result<()> {
        let mut conn = self.conn();
        let tx = conn.transaction()?;
        add_to_rollups(&tx, delta)?;
        tx.commit()?;
        Ok(())
    }

    /// Marks every connection closed. Call once at startup: whatever was active when the
    /// previous run ended is no longer tracked.
    pub fn close_stale_connections(&self) -> Result<usize> {
        let sql = "UPDATE connections SET is_active = 0 WHERE is_active = 1";
        Ok(self.conn().execute(sql, [])?)
    }

    /// Deletes data older than `retention_days` (at least one day).
    ///
    /// Expired daily rollups are merged into per-app/per-country totals without domain, city or
    /// network owner, so all-time statistics survive but the browsing history does not.
    pub fn prune_old_data(&self, retention_days: u32) -> Result<()> {
        let now = now_ms();
        let cutoff = now - i64::from(retention_days.max(1)) * DAY_MS;

        let mut conn = self.conn();
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM connections WHERE last_seen_ms < ?1 AND is_active = 0",
            [cutoff],
        )?;
        // Charts read raw samples for the last hour only.
        tx.execute(
            "DELETE FROM throughput_samples WHERE timestamp_ms < ?1",
            [cutoff.max(now - 2 * DAY_MS)],
        )?;
        tx.execute(
            "DELETE FROM throughput_minutely WHERE bucket_start_ms < ?1",
            [cutoff],
        )?;
        tx.execute(
            "DELETE FROM bandwidth_rollups_minutely WHERE bucket_start_ms < ?1",
            [now - 2 * HOUR_MS],
        )?;
        tx.execute(
            "DELETE FROM anomaly_alerts WHERE timestamp_ms < ?1 AND acknowledged = 1",
            [cutoff],
        )?;
        tx.execute(
            "DELETE FROM bandwidth_rollups_hourly WHERE bucket_start_ms < ?1",
            [cutoff],
        )?;
        let expired =
            "bucket_start_ms < ?1 AND (domain <> '' OR city <> '' OR asn <> 0 OR org <> '')";
        tx.execute(
            &format!(
                "INSERT INTO bandwidth_rollups_daily
                 SELECT bucket_start_ms, exe_path, '', country_code, '', 0, '',
                        SUM(bytes_sent), SUM(bytes_received), SUM(connection_count), SUM(blocked_count)
                 FROM bandwidth_rollups_daily WHERE {expired}
                 GROUP BY bucket_start_ms, exe_path, country_code
                 ON CONFLICT DO UPDATE SET {ADD_COUNTERS}"
            ),
            [cutoff - DAY_MS],
        )?;
        tx.execute(
            &format!("DELETE FROM bandwidth_rollups_daily WHERE {expired}"),
            [cutoff - DAY_MS],
        )?;
        tx.commit()?;
        conn.execute_batch("PRAGMA optimize")?;
        Ok(())
    }

    /// Apps that contacted the internet before, with the countries each of them reached.
    ///
    /// Keys are lowercase because Windows paths are case-insensitive.
    pub fn load_baseline(&self) -> Result<HashMap<String, HashSet<String>>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT a.exe_path, c.country_code FROM known_apps a
             LEFT JOIN known_app_countries c ON c.exe_path = a.exe_path
             WHERE a.contacted_internet = 1",
        )?;
        let mut baseline: HashMap<String, HashSet<String>> = HashMap::new();
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let exe: String = row.get(0)?;
            let countries = baseline.entry(exe.to_lowercase()).or_default();
            countries.extend(row.get::<_, Option<String>>(1)?);
        }
        Ok(baseline)
    }
}

fn upsert_connection(conn: &Connection, record: &ConnectionRecord) -> Result<()> {
    let previous: Option<(i64, i64)> = conn
        .prepare_cached("SELECT bytes_sent, bytes_received FROM connections WHERE id = ?1")?
        .query_row([&record.id], |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;

    let geo = record.geo.as_ref();
    let process = &record.process;
    let (sent, received) = (to_db(record.bytes_sent), to_db(record.bytes_received));
    conn.prepare_cached(
        "INSERT INTO connections VALUES
            (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18,
             ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26)
         ON CONFLICT(id) DO UPDATE SET
            direction = excluded.direction,
            domain = COALESCE(excluded.domain, domain),
            country_code = COALESCE(excluded.country_code, country_code),
            country_name = COALESCE(excluded.country_name, country_name),
            city = COALESCE(excluded.city, city),
            latitude = COALESCE(excluded.latitude, latitude),
            longitude = COALESCE(excluded.longitude, longitude),
            asn = COALESCE(excluded.asn, asn),
            org = COALESCE(excluded.org, org),
            bytes_sent = excluded.bytes_sent,
            bytes_received = excluded.bytes_received,
            action = excluded.action,
            last_seen_ms = excluded.last_seen_ms,
            is_active = excluded.is_active",
    )?
    .execute(params![
        record.id,
        process.pid,
        process.exe_path,
        process.name,
        process.publisher,
        process.is_signed,
        enum_to_text(&record.protocol)?,
        enum_to_text(&record.direction)?,
        record.local_ip,
        record.local_port,
        record.remote_ip,
        record.remote_port,
        record.domain,
        geo.map(|g| &g.country_code),
        geo.map(|g| &g.country_name),
        geo.and_then(|g| g.city.as_ref()),
        geo.map(|g| g.latitude),
        geo.map(|g| g.longitude),
        geo.and_then(|g| g.asn),
        geo.and_then(|g| g.org.as_ref()),
        sent,
        received,
        enum_to_text(&record.action)?,
        record.first_seen_ms,
        record.last_seen_ms,
        record.is_active,
    ])?;

    let (old_sent, old_received) = previous.unwrap_or_default();
    let is_new = previous.is_none();
    add_to_rollups(
        conn,
        &RollupDelta {
            timestamp_ms: record.last_seen_ms,
            exe_path: &process.exe_path,
            domain: record.domain.as_deref(),
            country_code: geo.map(|g| g.country_code.as_str()),
            city: geo.and_then(|g| g.city.as_deref()),
            asn: geo.and_then(|g| g.asn),
            org: geo.and_then(|g| g.org.as_deref()),
            bytes_sent: u64::try_from(sent - old_sent).unwrap_or(0),
            bytes_received: u64::try_from(received - old_received).unwrap_or(0),
            connection_count: u32::from(is_new),
            blocked_count: u32::from(is_new && record.action == RuleAction::Block),
        },
    )?;

    if let Some(geo) = geo.filter(|_| is_new) {
        conn.prepare_cached("INSERT OR REPLACE INTO geo_places VALUES (?1, ?2, ?3, ?4, ?5)")?
            .execute(params![
                geo.country_code,
                geo.city.as_deref().unwrap_or(""),
                geo.country_name,
                geo.latitude,
                geo.longitude
            ])?;
    }
    remember_app(conn, record)
}

fn add_to_rollups(conn: &Connection, delta: &RollupDelta) -> Result<()> {
    for (table, width) in [
        ("bandwidth_rollups_minutely", MINUTE_MS),
        ("bandwidth_rollups_hourly", HOUR_MS),
        ("bandwidth_rollups_daily", DAY_MS),
    ] {
        conn.prepare_cached(&format!(
            "INSERT INTO {table} VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT DO UPDATE SET {ADD_COUNTERS}"
        ))?
        .execute(params![
            bucket_start(delta.timestamp_ms, width),
            delta.exe_path,
            delta.domain.unwrap_or(""),
            delta.country_code.unwrap_or(""),
            delta.city.unwrap_or(""),
            delta.asn.unwrap_or(0),
            delta.org.unwrap_or(""),
            to_db(delta.bytes_sent),
            to_db(delta.bytes_received),
            delta.connection_count,
            delta.blocked_count,
        ])?;
    }
    Ok(())
}

fn remember_app(conn: &Connection, record: &ConnectionRecord) -> Result<()> {
    let process = &record.process;
    let country = record.geo.as_ref().map(|g| g.country_code.as_str());
    let external = record.direction == Direction::Outbound
        && country != Some(LOCAL_COUNTRY_CODE)
        && record.action != RuleAction::Block;
    conn.prepare_cached(
        "INSERT INTO known_apps VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(exe_path) DO UPDATE SET
            app_name = excluded.app_name,
            publisher = excluded.publisher,
            is_signed = excluded.is_signed,
            contacted_internet = MAX(contacted_internet, excluded.contacted_internet),
            last_seen_ms = MAX(last_seen_ms, excluded.last_seen_ms)",
    )?
    .execute(params![
        process.exe_path,
        process.name,
        process.publisher,
        process.is_signed,
        external,
        record.first_seen_ms,
        record.last_seen_ms
    ])?;
    if let Some(country) = country.filter(|_| external) {
        conn.prepare_cached("INSERT OR IGNORE INTO known_app_countries VALUES (?1, ?2, ?3)")?
            .execute(params![process.exe_path, country, record.first_seen_ms])?;
    }
    Ok(())
}
