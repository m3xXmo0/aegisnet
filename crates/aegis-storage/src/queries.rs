//! Analytical read queries behind the dashboard and the MCP tools.

use std::collections::HashMap;

use aegis_types::{
    AnomalyAlert, AppTrafficSummary, ConnectionQuery, ConnectionRecord, EnforcementState, GeoInfo,
    GeoMapNode, OverviewSnapshot, ProcessInfo, ThroughputSample, TimeRange,
};
use anyhow::Result;
use rusqlite::{params, params_from_iter, types::Value, Row};
use serde::Serialize;

use crate::rules::{anomaly_from_row, app_firewall_status};
use crate::{
    bucket_start, count, cutoff_ms, enum_from_row, enum_to_text, from_db, now_ms, AegisStore,
    DAY_MS, HOUR_MS, LOCAL_COUNTRY_CODE, MINUTE_MS,
};

const CHART_POINTS: i64 = 240;
const DEFAULT_PAGE: u32 = 200;
const TOP_N: usize = 5;

/// Traffic and distinct apps per country and network owner. The counts are of connections opened
/// within the queried window.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoBreakdownRow {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub asn: Option<u32>,
    pub org: Option<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connection_count: u32,
    pub blocked_count: u32,
    pub unique_apps: u32,
}

/// One app's history with a host, see [`AegisStore::explain_host`].
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostAppUsage {
    pub exe_path: String,
    pub app_name: String,
    pub publisher: Option<String>,
    pub is_signed: bool,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connection_count: u32,
    pub blocked_count: u32,
    pub first_seen_ms: i64,
    pub last_seen_ms: i64,
}

/// Everything known about one remote IP address or domain.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostReport {
    pub host: String,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connection_count: u32,
    pub apps: Vec<HostAppUsage>,
    pub domains: Vec<String>,
    pub remote_ips: Vec<String>,
    pub networks: Vec<GeoInfo>,
    pub anomalies: Vec<AnomalyAlert>,
}

impl AegisStore {
    /// Connections seen in the requested window, most recent first.
    ///
    /// Returns fewer rows than `limit` only at the end of the list, so `offset` can step through
    /// all of it.
    ///
    /// `exe_path` also accepts a bare program name such as `chrome.exe`.
    pub fn query_connections(&self, query: &ConnectionQuery) -> Result<Vec<ConnectionRecord>> {
        let mut conditions = vec!["last_seen_ms >= ?".to_owned()];
        let mut values = vec![Value::from(cutoff_ms(
            query.range.unwrap_or(TimeRange::All),
        ))];

        if let Some(search) = query
            .search
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let fields = ["app_name", "exe_path", "domain", "remote_ip"];
            let likes = fields.map(|field| format!("{field} LIKE ? ESCAPE '^'"));
            conditions.push(format!("({})", likes.join(" OR ")));
            let pattern = Value::from(format!("%{}%", escape_like(search)));
            values.extend(std::iter::repeat_n(pattern, fields.len()));
        }
        if let Some(exe) = &query.exe_path {
            let column = if exe.contains('\\') {
                "exe_path"
            } else {
                "app_name"
            };
            conditions.push(format!("{column} = ?"));
            values.push(exe.clone().into());
        }
        if let Some(country) = &query.country_code {
            conditions.push("country_code = ?".into());
            values.push(country.clone().into());
        }
        if let Some(action) = &query.action {
            conditions.push("action = ?".into());
            values.push(enum_to_text(action)?.into());
        }
        // Without the hint SQLite walks all history by time, looking for the few active rows.
        let source = if query.active_only == Some(true) {
            conditions.push("is_active = 1".into());
            "connections INDEXED BY idx_connections_active"
        } else {
            "connections"
        };
        values.push(i64::from(query.limit.unwrap_or(DEFAULT_PAGE)).into());
        values.push(i64::from(query.offset.unwrap_or(0)).into());

        let sql = format!(
            "SELECT * FROM {source} WHERE {} ORDER BY last_seen_ms DESC, id LIMIT ? OFFSET ?",
            conditions.join(" AND ")
        );
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(&sql)?;
        let records = stmt.query_map(params_from_iter(values), connection_from_row)?;
        Ok(records.collect::<rusqlite::Result<_>>()?)
    }

    /// Per-app totals, busiest first. Live speeds are zero here; the caller overlays them.
    ///
    /// The firewall status reflects saved rules and settings. A caller that knows of session rules
    /// overlays it with [`app_firewall_status`].
    pub fn query_app_summaries(&self, range: TimeRange) -> Result<Vec<AppTrafficSummary>> {
        let rules = self.list_rules()?;
        let settings = self.load_settings()?;
        let (table, from) = rollup_source(range);
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT r.exe_path, COALESCE(k.app_name, r.exe_path), k.publisher,
                    COALESCE(k.is_signed, 0), r.sent, r.received,
                    COALESCE(a.active, 0),
                    r.domains, r.countries, COALESCE(k.last_seen_ms, 0)
             FROM (SELECT exe_path, SUM(bytes_sent) AS sent, SUM(bytes_received) AS received,
                          COUNT(DISTINCT NULLIF(domain, '')) AS domains,
                          COUNT(DISTINCT CASE WHEN country_code NOT IN ('', ?2)
                                              THEN country_code END) AS countries
                   FROM {table} WHERE bucket_start_ms >= ?1 GROUP BY exe_path) r
             LEFT JOIN known_apps k ON k.exe_path = r.exe_path
             LEFT JOIN (SELECT exe_path, COUNT(*) AS active
                        FROM connections INDEXED BY idx_connections_active
                        WHERE is_active = 1 GROUP BY exe_path) a ON a.exe_path = r.exe_path
             ORDER BY r.sent + r.received DESC, r.exe_path"
        ))?;
        let summaries = stmt.query_map(params![from, LOCAL_COUNTRY_CODE], |row| {
            let exe_path: String = row.get(0)?;
            Ok(AppTrafficSummary {
                firewall_status: app_firewall_status(&exe_path, &settings, &rules, &[]),
                exe_path,
                name: row.get(1)?,
                publisher: row.get(2)?,
                is_signed: row.get(3)?,
                icon_base64: None,
                bytes_sent: from_db(row.get(4)?),
                bytes_received: from_db(row.get(5)?),
                current_upload_bps: 0,
                current_download_bps: 0,
                active_connections: count(row.get(6)?),
                unique_domains: count(row.get(7)?),
                unique_countries: count(row.get(8)?),
                last_seen_ms: row.get(9)?,
            })
        })?;
        Ok(summaries.collect::<rusqlite::Result<_>>()?)
    }

    /// Destinations for the world map. Local and unlocated traffic has no place on it.
    pub fn query_geo_nodes(&self, range: TimeRange) -> Result<Vec<GeoMapNode>> {
        #[derive(Default)]
        struct Tally {
            domains: HashMap<String, u64>,
            apps: HashMap<String, u64>,
        }

        let (table, from) = rollup_source(range);
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT g.country_code, g.country_name, g.city, g.latitude, g.longitude,
                    r.sent, r.received, r.connections, r.blocked, r.domain,
                    COALESCE(k.app_name, r.exe_path)
             FROM (SELECT country_code, city, exe_path, domain, SUM(bytes_sent) AS sent,
                          SUM(bytes_received) AS received, SUM(connection_count) AS connections,
                          SUM(blocked_count) AS blocked
                   FROM {table}
                   WHERE bucket_start_ms >= ?1 AND country_code NOT IN ('', ?2)
                   GROUP BY country_code, city, exe_path, domain) r
             JOIN geo_places g ON g.country_code = r.country_code AND g.city = r.city
             LEFT JOIN known_apps k ON k.exe_path = r.exe_path"
        ))?;
        let mut nodes: HashMap<(String, Option<String>), (GeoMapNode, Tally)> = HashMap::new();
        let mut rows = stmt.query(params![from, LOCAL_COUNTRY_CODE])?;
        while let Some(row) = rows.next()? {
            let country_code: String = row.get(0)?;
            let city = Some(row.get::<_, String>(2)?).filter(|city| !city.is_empty());
            let (sent, received) = (from_db(row.get(5)?), from_db(row.get(6)?));
            let connections = count(row.get(7)?);
            let key = (country_code.clone(), city.clone());
            let (country_name, latitude, longitude) = (row.get(1)?, row.get(3)?, row.get(4)?);
            let (node, tally) = nodes.entry(key).or_insert_with(|| {
                let node = GeoMapNode {
                    country_code,
                    country_name,
                    city,
                    latitude,
                    longitude,
                    bytes_sent: 0,
                    bytes_received: 0,
                    connection_count: 0,
                    blocked_count: 0,
                    top_domains: Vec::new(),
                    top_apps: Vec::new(),
                };
                (node, Tally::default())
            });
            node.bytes_sent += sent;
            node.bytes_received += received;
            node.connection_count += connections;
            node.blocked_count += count(row.get(8)?);
            // The connection count breaks ties when no byte counters are available.
            let weight = sent + received + u64::from(connections);
            let domain: String = row.get(9)?;
            if !domain.is_empty() {
                *tally.domains.entry(domain).or_default() += weight;
            }
            *tally.apps.entry(row.get(10)?).or_default() += weight;
        }

        let mut nodes: Vec<GeoMapNode> = nodes
            .into_values()
            .map(|(mut node, tally)| {
                node.top_domains = top_names(tally.domains);
                node.top_apps = top_names(tally.apps);
                node
            })
            .collect();
        nodes.sort_by_key(|n| {
            let weight = n.bytes_sent + n.bytes_received + u64::from(n.connection_count);
            std::cmp::Reverse(weight)
        });
        Ok(nodes)
    }

    /// Chart points, averaged down to at most about [`CHART_POINTS`].
    pub fn query_throughput_series(&self, range: TimeRange) -> Result<Vec<ThroughputSample>> {
        let raw = matches!(range, TimeRange::Last15Min | TimeRange::Last1Hour);
        let (table, time, sent, received, duration_ms, width) = if raw {
            (
                "throughput_samples",
                "timestamp_ms",
                "upload_bps",
                "download_bps",
                "1000",
                1_000,
            )
        } else {
            (
                "throughput_minutely",
                "bucket_start_ms",
                "bytes_sent",
                "bytes_received",
                "duration_ms",
                MINUTE_MS,
            )
        };
        let conn = self.conn();
        let from = match range {
            TimeRange::All => conn.query_row(
                "SELECT COALESCE(MIN(bucket_start_ms), 0) FROM throughput_minutely",
                [],
                |row| row.get(0),
            )?,
            _ => cutoff_ms(range),
        };
        // A step below the source resolution would leave holes in the chart.
        let step = ((now_ms() - from) / CHART_POINTS).max(width);
        let step = (step + width - 1) / width * width;
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT {time} - {time} % ?2, SUM({sent}) * 1000 / SUM({duration_ms}),
                    SUM({received}) * 1000 / SUM({duration_ms}), MAX(active_connections),
                    SUM(blocked_count)
             FROM {table} WHERE {time} >= ?1 GROUP BY 1 ORDER BY 1"
        ))?;
        let points = stmt.query_map([from, step], |row| {
            Ok(ThroughputSample {
                timestamp_ms: row.get(0)?,
                upload_bps: from_db(row.get(1)?),
                download_bps: from_db(row.get(2)?),
                active_connections: count(row.get(3)?),
                blocked_count: count(row.get(4)?),
            })
        })?;
        Ok(points.collect::<rusqlite::Result<_>>()?)
    }

    /// Dashboard snapshot from stored data. Live fields (`current_*`, `is_elevated` and all about
    /// enforcement) stay unset; the app overwrites them with engine state.
    pub fn query_overview(&self, range: TimeRange) -> Result<OverviewSnapshot> {
        let settings = self.load_settings()?;
        let series = self.query_throughput_series(range)?;
        let mut top_apps = self.query_app_summaries(range)?;
        let unique_apps = count(top_apps.len() as i64);
        top_apps.truncate(10);

        let (table, from) = rollup_source(range);
        let conn = self.conn();
        let (sent, received) = conn.query_row(
            "SELECT COALESCE(SUM(bytes_sent), 0), COALESCE(SUM(bytes_received), 0)
             FROM throughput_minutely WHERE bucket_start_ms >= ?1",
            [bucket_start(from, MINUTE_MS)],
            |row| Ok((from_db(row.get(0)?), from_db(row.get(1)?))),
        )?;
        let blocked = conn.query_row(
            &format!(
                "SELECT COALESCE(SUM(blocked_count), 0) FROM {table} WHERE bucket_start_ms >= ?1"
            ),
            [from],
            |row| row.get(0),
        )?;
        let active = conn.query_row(
            "SELECT COUNT(*) FROM connections WHERE is_active = 1",
            [],
            |row| row.get(0),
        )?;
        let unread = conn.query_row(
            "SELECT COUNT(*) FROM anomaly_alerts WHERE acknowledged = 0",
            [],
            |row| row.get(0),
        )?;
        Ok(OverviewSnapshot {
            total_bytes_sent: sent,
            total_bytes_received: received,
            current_upload_bps: 0,
            current_download_bps: 0,
            active_connections: count(active),
            unique_apps,
            blocked_connections: count(blocked),
            unread_anomalies: count(unread),
            firewall_enabled: settings.firewall_enabled,
            ask_to_connect_enabled: settings.ask_to_connect_enabled,
            is_elevated: false,
            is_mock_mode: false,
            enforcement_status: EnforcementState::Unavailable,
            enforcement_error: None,
            skipped_rules: Vec::new(),
            series,
            top_apps,
        })
    }

    /// Traffic grouped by country and autonomous system, busiest first. Adds up to the same bytes as
    /// [`Self::query_app_summaries`].
    pub fn query_geo_breakdown(&self, range: TimeRange) -> Result<Vec<GeoBreakdownRow>> {
        let (table, from) = rollup_source(range);
        let conn = self.conn();
        let mut stmt = conn.prepare_cached(&format!(
            "SELECT NULLIF(r.country_code, ''),
                    (SELECT MAX(country_name) FROM geo_places g
                     WHERE g.country_code = r.country_code),
                    NULLIF(r.asn, 0), NULLIF(r.org, ''), SUM(r.bytes_sent), SUM(r.bytes_received),
                    SUM(r.connection_count), SUM(r.blocked_count), COUNT(DISTINCT r.exe_path)
             FROM {table} r WHERE r.bucket_start_ms >= ?1 GROUP BY r.country_code, r.asn, r.org
             ORDER BY SUM(r.bytes_sent + r.bytes_received) DESC, SUM(r.connection_count) DESC"
        ))?;
        let rows = stmt.query_map([from], |row| {
            Ok(GeoBreakdownRow {
                country_code: row.get(0)?,
                country_name: row.get(1)?,
                asn: row.get(2)?,
                org: row.get(3)?,
                bytes_sent: from_db(row.get(4)?),
                bytes_received: from_db(row.get(5)?),
                connection_count: count(row.get(6)?),
                blocked_count: count(row.get(7)?),
                unique_apps: count(row.get(8)?),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Aggregates every app that ever contacted an IP address or a domain (subdomains included).
    pub fn explain_host(&self, host: &str) -> Result<HostReport> {
        const MATCHES: &str = "(remote_ip = ?1 OR domain IN (SELECT value FROM json_each(?2)))";
        let host = host.trim().trim_end_matches('.');
        let conn = self.conn();
        // Resolved up front: a leading-wildcard LIKE inside the queries below would defeat
        // their indexes and scan the whole table four times.
        let domains: Vec<String> = conn
            .prepare(
                "SELECT domain FROM connections WHERE domain = ?1 OR domain LIKE ?2 ESCAPE '^'
                 UNION
                 SELECT domain FROM anomaly_alerts WHERE domain = ?1 OR domain LIKE ?2 ESCAPE '^'",
            )?
            .query_map([host, &format!("%.{}", escape_like(host))], |row| {
                row.get(0)
            })?
            .collect::<rusqlite::Result<_>>()?;
        let domains = serde_json::to_string(&domains)?;
        let args = params![host, domains];

        let apps: Vec<HostAppUsage> = conn
            .prepare(&format!(
                "SELECT exe_path, app_name, MAX(publisher), MAX(is_signed), SUM(bytes_sent),
                        SUM(bytes_received), COUNT(*), SUM(action = 'block'), MIN(first_seen_ms),
                        MAX(last_seen_ms)
                 FROM connections WHERE {MATCHES} GROUP BY exe_path
                 ORDER BY SUM(bytes_sent + bytes_received) DESC, COUNT(*) DESC"
            ))?
            .query_map(args, |row| {
                Ok(HostAppUsage {
                    exe_path: row.get(0)?,
                    app_name: row.get(1)?,
                    publisher: row.get(2)?,
                    is_signed: row.get(3)?,
                    bytes_sent: from_db(row.get(4)?),
                    bytes_received: from_db(row.get(5)?),
                    connection_count: count(row.get(6)?),
                    blocked_count: count(row.get(7)?),
                    first_seen_ms: row.get(8)?,
                    last_seen_ms: row.get(9)?,
                })
            })?
            .collect::<rusqlite::Result<_>>()?;

        let distinct = |column: &str| -> rusqlite::Result<Vec<String>> {
            conn.prepare(&format!(
                "SELECT {column} FROM connections WHERE {MATCHES} AND {column} IS NOT NULL
                 GROUP BY {column} ORDER BY COUNT(*) DESC LIMIT 50"
            ))?
            .query_map(args, |row| row.get(0))?
            .collect()
        };

        let networks = conn
            .prepare(&format!(
                "SELECT country_code, country_name, city, latitude, longitude, asn, org
                 FROM connections WHERE {MATCHES} AND country_code IS NOT NULL
                 GROUP BY country_code, city, asn, org LIMIT 50"
            ))?
            .query_map(args, |row| geo_from_row(row, 0))?
            .filter_map(Result::transpose)
            .collect::<rusqlite::Result<_>>()?;

        let anomalies = conn
            .prepare(&format!(
                "SELECT * FROM anomaly_alerts WHERE {MATCHES} ORDER BY timestamp_ms DESC LIMIT 50"
            ))?
            .query_map(args, anomaly_from_row)?
            .collect::<rusqlite::Result<_>>()?;

        Ok(HostReport {
            host: host.to_owned(),
            bytes_sent: apps.iter().map(|a| a.bytes_sent).sum(),
            bytes_received: apps.iter().map(|a| a.bytes_received).sum(),
            connection_count: apps.iter().map(|a| a.connection_count).sum(),
            domains: distinct("domain")?,
            remote_ips: distinct("remote_ip")?,
            apps,
            networks,
            anomalies,
        })
    }
}

/// Rollup table and first bucket for a range. The bucket containing the cutoff is included.
fn rollup_source(range: TimeRange) -> (&'static str, i64) {
    let cutoff = cutoff_ms(range);
    match range {
        TimeRange::Last15Min | TimeRange::Last1Hour => (
            "bandwidth_rollups_minutely",
            bucket_start(cutoff, MINUTE_MS),
        ),
        TimeRange::Last24Hours | TimeRange::Last7Days => {
            ("bandwidth_rollups_hourly", bucket_start(cutoff, HOUR_MS))
        }
        TimeRange::Last30Days | TimeRange::All => {
            ("bandwidth_rollups_daily", bucket_start(cutoff, DAY_MS))
        }
    }
}

fn escape_like(text: &str) -> String {
    text.replace('^', "^^")
        .replace('%', "^%")
        .replace('_', "^_")
}

fn top_names(tally: HashMap<String, u64>) -> Vec<String> {
    let mut entries: Vec<(String, u64)> = tally.into_iter().collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    entries
        .into_iter()
        .take(TOP_N)
        .map(|(name, _)| name)
        .collect()
}

/// Reads seven consecutive geo columns; `None` if the connection was never located.
fn geo_from_row(row: &Row, first: usize) -> rusqlite::Result<Option<GeoInfo>> {
    let Some(country_code) = row.get(first)? else {
        return Ok(None);
    };
    Ok(Some(GeoInfo {
        country_code,
        country_name: row.get(first + 1)?,
        city: row.get(first + 2)?,
        latitude: row.get(first + 3)?,
        longitude: row.get(first + 4)?,
        asn: row.get(first + 5)?,
        org: row.get(first + 6)?,
    }))
}

fn connection_from_row(row: &Row) -> rusqlite::Result<ConnectionRecord> {
    Ok(ConnectionRecord {
        id: row.get(0)?,
        process: ProcessInfo {
            pid: row.get(1)?,
            exe_path: row.get(2)?,
            name: row.get(3)?,
            publisher: row.get(4)?,
            is_signed: row.get(5)?,
            icon_base64: None,
        },
        protocol: enum_from_row(row, 6)?,
        direction: enum_from_row(row, 7)?,
        local_ip: row.get(8)?,
        local_port: row.get(9)?,
        remote_ip: row.get(10)?,
        remote_port: row.get(11)?,
        domain: row.get(12)?,
        geo: geo_from_row(row, 13)?,
        bytes_sent: from_db(row.get(20)?),
        bytes_received: from_db(row.get(21)?),
        upload_bps: 0,
        download_bps: 0,
        action: enum_from_row(row, 22)?,
        first_seen_ms: row.get(23)?,
        last_seen_ms: row.get(24)?,
        is_active: row.get(25)?,
    })
}
