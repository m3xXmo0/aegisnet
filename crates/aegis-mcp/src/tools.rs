//! The forensic tools: schema, argument validation and mapping onto [`AegisStore`] queries.

use std::cmp::Reverse;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use aegis_storage::AegisStore;
use aegis_types::{AppTrafficSummary, ConnectionQuery, RuleAction, TimeRange};
use anyhow::{ensure, Result};
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{json, Value};

const MAX_ROWS: usize = 500;
const DEFAULT_ROWS: usize = 50;
const DEFAULT_APPS: usize = 10;

/// Contract fields that only the running app can fill. The database has zeros and nulls there,
/// which a model would report as facts.
const LIVE_FIELDS: [&str; 5] = [
    "currentUploadBps",
    "currentDownloadBps",
    "uploadBps",
    "downloadBps",
    "iconBase64",
];

struct Tool {
    name: &'static str,
    description: &'static str,
    /// JSON Schema per argument. Defaults belong in the description: Gemini-based clients are
    /// reported to reject the `default` keyword.
    arguments: fn() -> Value,
    required: &'static [&'static str],
    run: fn(&AegisStore, Value) -> Result<Value>,
}

const TOOLS: [Tool; 7] = [
    Tool {
        name: "get_network_overview",
        description: "Summary of this PC's network activity: bytes uploaded and downloaded, \
            active and blocked connections, number of apps, unread anomalies, firewall state. \
            activeConnections and unreadAnomalies ignore the range: they are as of the last time \
            the AegisNet app was running.",
        arguments: || json!({ "range": range_schema() }),
        required: &[],
        run: get_network_overview,
    },
    Tool {
        name: "get_top_bandwidth_apps",
        description: "Apps ranked by traffic, with publisher, signature state, firewall status, \
            and the number of domains and countries each one contacted.",
        arguments: || {
            json!({
                "range": range_schema(),
                "limit": limit_schema(DEFAULT_APPS),
                "sort_by": {
                    "type": "string",
                    "enum": ["total", "upload", "download"],
                    "description": "Ranking criterion. Defaults to total.",
                },
            })
        },
        required: &[],
        run: get_top_bandwidth_apps,
    },
    Tool {
        name: "query_connections",
        description: "Search recorded connections, newest first, with process, remote endpoint, \
            domain, GeoIP location, network owner, byte totals and firewall action. \
            All filters are optional and combined with AND.",
        arguments: || {
            json!({
                "range": range_schema(),
                "search": {
                    "type": "string",
                    "description": "Text contained in the app name, exe path, domain or remote IP.",
                },
                "app_name": {
                    "type": "string",
                    "description": "Exact program file name such as chrome.exe, or a full exe path.",
                },
                "country_code": {
                    "type": "string",
                    "description": "Two-letter ISO country code such as DE, or LAN for local traffic.",
                },
                "action": {
                    "type": "string",
                    "enum": ["allow", "block", "ask"],
                    "description": "Firewall decision applied to the connection.",
                },
                "limit": limit_schema(DEFAULT_ROWS),
                "offset": offset_schema(),
            })
        },
        required: &[],
        run: query_connections,
    },
    Tool {
        name: "get_geo_breakdown",
        description: "Traffic, newly opened and blocked connections and number of distinct apps \
            within the range, grouped by country and network owner (ASN), busiest first. Adds up \
            to the same bytes as get_top_bandwidth_apps.",
        arguments: || json!({ "range": range_schema() }),
        required: &[],
        run: get_geo_breakdown,
    },
    Tool {
        name: "list_anomalies",
        description:
            "Security and telemetry alerts, newest first: new apps, new countries, upload \
            spikes, unsigned apps, suspicious ports, high DNS volume.",
        arguments: || {
            json!({
                "limit": limit_schema(DEFAULT_ROWS),
                "offset": offset_schema(),
                "unacknowledged_only": {
                    "type": "boolean",
                    "description": "Only alerts the user has not acknowledged. Defaults to false.",
                },
            })
        },
        required: &[],
        run: list_anomalies,
    },
    Tool {
        name: "list_firewall_rules",
        description: "Stored firewall rules, highest priority first, with target, action, hit \
            count and expiry.",
        arguments: || {
            json!({
                "enabled_only": {
                    "type": "boolean",
                    "description": "Only rules in force: enabled and not expired. Defaults to false.",
                },
            })
        },
        required: &[],
        run: list_firewall_rules,
    },
    Tool {
        name: "explain_host",
        description: "Everything recorded about one remote host: each local app that ever \
            contacted it, bytes exchanged, first and last contact, related domains and IPs, \
            countries, network owners and anomalies.",
        arguments: || {
            json!({
                "host_or_ip": {
                    "type": "string",
                    "description": "IP address, or domain such as example.com (includes subdomains).",
                },
            })
        },
        required: &["host_or_ip"],
        run: explain_host,
    },
];

pub fn definitions() -> Vec<Value> {
    TOOLS
        .iter()
        .map(|tool| {
            json!({
                "name": tool.name,
                "description": tool.description,
                "inputSchema": {
                    "type": "object",
                    "properties": (tool.arguments)(),
                    "required": tool.required,
                },
                "annotations": { "readOnlyHint": true, "openWorldHint": false },
            })
        })
        .collect()
}

/// Runs a tool with an `arguments` object. `None` if there is no such tool.
///
/// The database is opened per call, so the server may start before the app ever ran and it
/// notices schema upgrades and changed settings.
pub fn call(db: &Path, name: &str, arguments: Value) -> Option<Result<Value>> {
    let tool = TOOLS.iter().find(|tool| tool.name == name)?;
    Some(open(db).and_then(|store| (tool.run)(&store, arguments)))
}

fn open(db: &Path) -> Result<AegisStore> {
    let store = AegisStore::open_read_only(db)?;
    ensure!(
        store.load_settings()?.mcp_server_enabled,
        "MCP access is turned off in the AegisNet settings"
    );
    Ok(store)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RangeArgs {
    range: Option<TimeRange>,
}

fn get_network_overview(store: &AegisStore, arguments: Value) -> Result<Value> {
    let args: RangeArgs = serde_json::from_value(arguments)?;
    let range = args.range.unwrap_or(TimeRange::Last24Hours);
    let overview = store.query_overview(range)?;
    Ok(json!({
        "range": range,
        "totalBytesSent": overview.total_bytes_sent,
        "totalBytesReceived": overview.total_bytes_received,
        "activeConnections": overview.active_connections,
        "blockedConnections": overview.blocked_connections,
        "uniqueApps": overview.unique_apps,
        "unreadAnomalies": overview.unread_anomalies,
        "firewallEnabled": overview.firewall_enabled,
        "askToConnectEnabled": overview.ask_to_connect_enabled,
    }))
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum SortBy {
    #[default]
    Total,
    Upload,
    Download,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TopAppsArgs {
    range: Option<TimeRange>,
    #[serde(default, deserialize_with = "row_limit")]
    limit: Option<usize>,
    sort_by: Option<SortBy>,
}

fn get_top_bandwidth_apps(store: &AegisStore, arguments: Value) -> Result<Value> {
    let args: TopAppsArgs = serde_json::from_value(arguments)?;
    let range = args.range.unwrap_or(TimeRange::Last24Hours);
    let sort_by = args.sort_by.unwrap_or_default();
    let mut apps = store.query_app_summaries(range)?;
    apps.sort_by_key(|app: &AppTrafficSummary| {
        Reverse(match sort_by {
            SortBy::Total => app.bytes_sent + app.bytes_received,
            SortBy::Upload => app.bytes_sent,
            SortBy::Download => app.bytes_received,
        })
    });
    Ok(with_range(
        page("apps", apps, args.limit.unwrap_or(DEFAULT_APPS)),
        range,
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConnectionArgs {
    range: Option<TimeRange>,
    search: Option<String>,
    app_name: Option<String>,
    country_code: Option<String>,
    action: Option<RuleAction>,
    #[serde(default, deserialize_with = "row_limit")]
    limit: Option<usize>,
    #[serde(default, deserialize_with = "row_offset")]
    offset: Option<u32>,
}

fn query_connections(store: &AegisStore, arguments: Value) -> Result<Value> {
    let args: ConnectionArgs = serde_json::from_value(arguments)?;
    let range = args.range.unwrap_or(TimeRange::Last24Hours);
    let limit = args.limit.unwrap_or(DEFAULT_ROWS);
    let connections = store.query_connections(&ConnectionQuery {
        range: Some(range),
        search: args.search,
        exe_path: non_blank(args.app_name),
        country_code: non_blank(args.country_code),
        action: args.action,
        active_only: None,
        limit: Some(one_more_than(limit)),
        offset: args.offset,
    })?;
    Ok(with_range(page("connections", connections, limit), range))
}

fn get_geo_breakdown(store: &AegisStore, arguments: Value) -> Result<Value> {
    let args: RangeArgs = serde_json::from_value(arguments)?;
    let range = args.range.unwrap_or(TimeRange::Last24Hours);
    let networks = store.query_geo_breakdown(range)?;
    Ok(with_range(page("networks", networks, MAX_ROWS), range))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AnomalyArgs {
    #[serde(default, deserialize_with = "row_limit")]
    limit: Option<usize>,
    #[serde(default, deserialize_with = "row_offset")]
    offset: Option<u32>,
    unacknowledged_only: Option<bool>,
}

fn list_anomalies(store: &AegisStore, arguments: Value) -> Result<Value> {
    let args: AnomalyArgs = serde_json::from_value(arguments)?;
    let limit = args.limit.unwrap_or(DEFAULT_ROWS);
    let unacknowledged_only = args.unacknowledged_only.unwrap_or(false);
    let offset = args.offset.unwrap_or(0);
    let anomalies = store.query_anomalies(one_more_than(limit), offset, unacknowledged_only)?;
    Ok(page("anomalies", anomalies, limit))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleArgs {
    enabled_only: Option<bool>,
}

fn list_firewall_rules(store: &AegisStore, arguments: Value) -> Result<Value> {
    let args: RuleArgs = serde_json::from_value(arguments)?;
    let mut rules = store.list_rules()?;
    if args.enabled_only.unwrap_or(false) {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_millis() as i64;
        rules.retain(|rule| rule.enabled && rule.expires_at_ms.is_none_or(|expiry| expiry > now));
    }
    Ok(page("rules", rules, MAX_ROWS))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HostArgs {
    host_or_ip: String,
}

fn explain_host(store: &AegisStore, arguments: Value) -> Result<Value> {
    let args: HostArgs = serde_json::from_value(arguments)?;
    ensure!(
        !args.host_or_ip.trim().is_empty(),
        "host_or_ip must not be empty"
    );
    Ok(serde_json::to_value(store.explain_host(&args.host_or_ip)?)?)
}

fn range_schema() -> Value {
    json!({
        "type": "string",
        "enum": ["15m", "1h", "24h", "7d", "30d", "all"],
        "description": "Time window ending now. Defaults to 24h.",
    })
}

fn limit_schema(default: usize) -> Value {
    json!({
        "type": "integer",
        "minimum": 1,
        "maximum": MAX_ROWS,
        "description": format!("Maximum number of rows. Defaults to {default}."),
    })
}

fn offset_schema() -> Value {
    json!({
        "type": "integer",
        "minimum": 0,
        "maximum": u32::MAX,
        "description": "Number of rows to skip, for reading on after a truncated result. \
            Defaults to 0.",
    })
}

fn row_limit<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<usize>, D::Error> {
    let limit = whole_number(deserializer, "limit", 1, MAX_ROWS as u32)?;
    Ok(limit.map(|limit| limit as usize))
}

fn row_offset<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u32>, D::Error> {
    whole_number(deserializer, "offset", 0, u32::MAX)
}

/// JSON Schema counts `10.0` as an integer, so clients may send it that way.
fn whole_number<'de, D: Deserializer<'de>>(
    deserializer: D,
    name: &str,
    min: u32,
    max: u32,
) -> Result<Option<u32>, D::Error> {
    match Option::<f64>::deserialize(deserializer)? {
        None => Ok(None),
        Some(n) if n.fract() == 0.0 && (f64::from(min)..=f64::from(max)).contains(&n) => {
            Ok(Some(n as u32))
        }
        Some(n) => Err(D::Error::custom(format!(
            "{name} must be an integer between {min} and {max}, got {n}"
        ))),
    }
}

/// Models tend to fill optional text arguments with an empty string.
fn non_blank(text: Option<String>) -> Option<String> {
    text.filter(|text| !text.trim().is_empty())
}

/// Row count to query so that [`page`] can tell a full page from a cut-off one.
fn one_more_than(limit: usize) -> u32 {
    limit as u32 + 1
}

/// Wraps at most `limit` rows and says whether there were more.
fn page<T: Serialize>(key: &str, mut rows: Vec<T>, limit: usize) -> Value {
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    let returned = rows.len();
    let mut rows = json!(rows);
    remove_live_fields(&mut rows);
    json!({ "returned": returned, "truncated": truncated, key: rows })
}

fn with_range(mut result: Value, range: TimeRange) -> Value {
    result["range"] = json!(range);
    result
}

fn remove_live_fields(value: &mut Value) {
    match value {
        Value::Object(fields) => {
            fields.retain(|key, _| !LIVE_FIELDS.contains(&key.as_str()));
            fields.values_mut().for_each(remove_live_fields);
        }
        Value::Array(items) => items.iter_mut().for_each(remove_live_fields),
        _ => {}
    }
}
