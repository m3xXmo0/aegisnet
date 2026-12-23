//! Shared domain models, IPC payloads, firewall rules, alerts, and event contracts
//! for AegisNet.
//!
//! IMPORTANT: All structs serialized over Tauri IPC and MCP MUST use `#[serde(rename_all = "camelCase")]`
//! and remain strictly in sync with `ui/src/types/ipc.ts`.

use serde::{Deserialize, Deserializer, Serialize};

/// Transport protocol for a network flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
    Other,
}

/// Direction of a network connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    Outbound,
    Inbound,
}

/// Enforcement decision applied to a connection or rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Block,
    Ask,
}

/// High-level time window for historical analytics queries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TimeRange {
    #[serde(rename = "15m")]
    Last15Min,
    #[serde(rename = "1h")]
    Last1Hour,
    #[serde(rename = "24h")]
    Last24Hours,
    #[serde(rename = "7d")]
    Last7Days,
    #[serde(rename = "30d")]
    Last30Days,
    #[serde(rename = "all")]
    All,
}

/// Geographic & network ownership metadata resolved from an offline GeoIP/ASN database.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoInfo {
    pub country_code: String,
    pub country_name: String,
    pub city: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub asn: Option<u32>,
    pub org: Option<String>,
}

/// Identity & signing metadata for a Windows process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub exe_path: String,
    pub publisher: Option<String>,
    pub is_signed: bool,
    /// Optional base64-encoded PNG icon extracted from the executable.
    pub icon_base64: Option<String>,
}

/// A live or recently observed network connection/flow.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionRecord {
    pub id: String,
    pub process: ProcessInfo,
    pub protocol: Protocol,
    pub direction: Direction,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: String,
    pub remote_port: u16,
    /// Resolved DNS hostname correlated via ETW DNS-Client or reverse lookup.
    pub domain: Option<String>,
    pub geo: Option<GeoInfo>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub action: RuleAction,
    /// Unix timestamp in milliseconds.
    pub first_seen_ms: i64,
    /// Unix timestamp in milliseconds.
    pub last_seen_ms: i64,
    pub is_active: bool,
}

/// Per-second global throughput point streamed to the live chart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThroughputSample {
    pub timestamp_ms: i64,
    pub upload_bps: u64,
    pub download_bps: u64,
    pub active_connections: u32,
    pub blocked_count: u32,
}

/// Aggregated summary for a single application over a selected time range.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppTrafficSummary {
    pub exe_path: String,
    pub name: String,
    pub publisher: Option<String>,
    pub is_signed: bool,
    pub icon_base64: Option<String>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub current_upload_bps: u64,
    pub current_download_bps: u64,
    pub active_connections: u32,
    pub unique_domains: u32,
    pub unique_countries: u32,
    pub firewall_status: RuleAction,
    pub last_seen_ms: i64,
}

/// Aggregated destination node for the interactive GeoIP world map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GeoMapNode {
    pub country_code: String,
    pub country_name: String,
    pub city: Option<String>,
    pub latitude: f64,
    pub longitude: f64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub connection_count: u32,
    pub blocked_count: u32,
    pub top_domains: Vec<String>,
    pub top_apps: Vec<String>,
}

/// Whether firewall rules really take effect, and if not, why.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnforcementState {
    /// Enforced, except for the skipped rules.
    Active,
    /// Switched off by the user.
    Disabled,
    /// Rules are only evaluated until AegisNet runs as Administrator.
    NotElevated,
    /// The Windows filter engine cannot be used, see `enforcement_error`.
    Unavailable,
}

/// A firewall rule that is switched on but has no effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedFirewallRule {
    pub id: String,
    pub name: String,
    /// Human-readable.
    pub reason: String,
}

/// High-level dashboard overview snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OverviewSnapshot {
    pub total_bytes_sent: u64,
    pub total_bytes_received: u64,
    pub current_upload_bps: u64,
    pub current_download_bps: u64,
    pub active_connections: u32,
    pub unique_apps: u32,
    pub blocked_connections: u32,
    pub unread_anomalies: u32,
    pub firewall_enabled: bool,
    pub ask_to_connect_enabled: bool,
    pub is_elevated: bool,
    pub is_mock_mode: bool,
    /// What `firewall_enabled` alone does not tell: whether the rules are enforced right now.
    pub enforcement_status: EnforcementState,
    /// Set if `enforcement_status` is `unavailable`.
    pub enforcement_error: Option<String>,
    pub skipped_rules: Vec<SkippedFirewallRule>,
    pub series: Vec<ThroughputSample>,
    pub top_apps: Vec<AppTrafficSummary>,
}

/// Matching scope for a WFP firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRuleTarget {
    pub exe_path: Option<String>,
    pub remote_ip: Option<String>,
    pub remote_cidr: Option<String>,
    pub domain: Option<String>,
    pub remote_port: Option<u16>,
    pub protocol: Option<Protocol>,
    pub direction: Option<Direction>,
}

/// Persisted firewall rule managed via User-Mode Windows Filtering Platform (WFP).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FirewallRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: RuleAction,
    pub target: FirewallRuleTarget,
    pub priority: u16,
    pub notes: Option<String>,
    pub hit_count: u64,
    pub created_at_ms: i64,
    pub expires_at_ms: Option<i64>,
}

/// Request payload to create a new firewall rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateFirewallRuleRequest {
    pub name: String,
    pub action: RuleAction,
    pub target: FirewallRuleTarget,
    pub priority: Option<u16>,
    pub notes: Option<String>,
    pub expires_at_ms: Option<i64>,
}

/// One-click decision about a program, an address, or a program's traffic to an address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickRuleRequest {
    /// `Allow` or `Block`.
    pub action: RuleAction,
    /// At least one of `exe_path` and `remote_ip` is required.
    pub exe_path: Option<String>,
    pub remote_ip: Option<String>,
}

/// Pending Ask-to-Connect decision emitted when an unknown app requests network access.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskToConnectPrompt {
    pub prompt_id: String,
    pub process: ProcessInfo,
    pub protocol: Protocol,
    pub remote_ip: String,
    pub remote_port: u16,
    pub domain: Option<String>,
    pub geo: Option<GeoInfo>,
    pub created_at_ms: i64,
}

/// User decision responding to an Ask-to-Connect prompt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AskToConnectDecision {
    pub prompt_id: String,
    pub action: RuleAction,
    /// If true, persist as a permanent rule; if false, allow/block for this session only.
    pub remember: bool,
    /// Scope: "app" (entire executable) or "endpoint" (specific IP/domain + port).
    pub scope: String,
}

/// Severity level for anomaly detection alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AlertSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

/// Category of anomaly detected by the local heuristic engine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnomalyKind {
    NewAppFirstSeen,
    NewCountryContacted,
    UploadSpike,
    UnsignedAppNetwork,
    SuspiciousPort,
    HighDnsVolume,
}

/// Security or telemetry anomaly alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AnomalyAlert {
    pub id: String,
    pub kind: AnomalyKind,
    pub severity: AlertSeverity,
    pub title: String,
    pub description: String,
    pub app_name: String,
    pub exe_path: String,
    pub remote_ip: Option<String>,
    pub domain: Option<String>,
    pub country_code: Option<String>,
    pub timestamp_ms: i64,
    pub acknowledged: bool,
}

/// Query filter for historical/live connection listings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionQuery {
    pub range: Option<TimeRange>,
    pub search: Option<String>,
    pub exe_path: Option<String>,
    pub country_code: Option<String>,
    pub action: Option<RuleAction>,
    pub active_only: Option<bool>,
    pub limit: Option<u32>,
    pub offset: Option<u32>,
}

/// Runtime settings persisted locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AegisSettings {
    /// Counts the changes. Missing in databases from before it existed.
    #[serde(default)]
    pub settings_version: u64,
    pub firewall_enabled: bool,
    pub ask_to_connect_enabled: bool,
    pub default_outbound_action: RuleAction,
    pub history_retention_days: u32,
    pub upload_spike_threshold_mb_per_min: u32,
    pub alert_on_new_app: bool,
    pub alert_on_new_country: bool,
    pub mcp_server_enabled: bool,
    pub geoip_db_path: Option<String>,
}

impl Default for AegisSettings {
    fn default() -> Self {
        Self {
            settings_version: 0,
            firewall_enabled: true,
            ask_to_connect_enabled: false,
            default_outbound_action: RuleAction::Allow,
            history_retention_days: 90,
            upload_spike_threshold_mb_per_min: 50,
            alert_on_new_app: true,
            alert_on_new_country: true,
            mcp_server_enabled: true,
            geoip_db_path: None,
        }
    }
}

/// The settings to change. Those left out keep their value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct AegisSettingsPatch {
    pub firewall_enabled: Option<bool>,
    pub ask_to_connect_enabled: Option<bool>,
    pub default_outbound_action: Option<RuleAction>,
    pub history_retention_days: Option<u32>,
    pub upload_spike_threshold_mb_per_min: Option<u32>,
    pub alert_on_new_app: Option<bool>,
    pub alert_on_new_country: Option<bool>,
    pub mcp_server_enabled: Option<bool>,
    /// `Some(None)`, which is `null` in JSON, clears the path.
    #[serde(deserialize_with = "present")]
    pub geoip_db_path: Option<Option<String>>,
}

/// Tells `null` from a missing field.
fn present<'de, D: Deserializer<'de>>(value: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(value).map(Some)
}

impl AegisSettingsPatch {
    pub fn apply(self, settings: &mut AegisSettings) {
        fn set<T>(field: &mut T, new: Option<T>) {
            if let Some(new) = new {
                *field = new;
            }
        }
        let s = settings;
        set(&mut s.firewall_enabled, self.firewall_enabled);
        set(&mut s.ask_to_connect_enabled, self.ask_to_connect_enabled);
        set(&mut s.default_outbound_action, self.default_outbound_action);
        set(&mut s.history_retention_days, self.history_retention_days);
        set(
            &mut s.upload_spike_threshold_mb_per_min,
            self.upload_spike_threshold_mb_per_min,
        );
        set(&mut s.alert_on_new_app, self.alert_on_new_app);
        set(&mut s.alert_on_new_country, self.alert_on_new_country);
        set(&mut s.mcp_server_enabled, self.mcp_server_enabled);
        set(&mut s.geoip_db_path, self.geoip_db_path);
    }
}

/// What the UI can react to without parsing messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum IpcErrorCode {
    /// The prompt has been answered or settled by a rule. Drop it.
    PromptNotFound,
    /// Somebody else changed the settings since they were read. Load them again.
    SettingsConflict,
    /// Anything else, see the message.
    Internal,
}

/// The rejection of every Tauri command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IpcError {
    pub code: IpcErrorCode,
    pub message: String,
}

impl std::fmt::Display for IpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for IpcError {}

/// Tauri event channel names shared between Rust backend and TypeScript frontend.
pub mod events {
    pub const THROUGHPUT_TICK: &str = "aegis://throughput-tick";
    pub const CONNECTION_UPSERT: &str = "aegis://connection-upsert";
    pub const ANOMALY_ALERT: &str = "aegis://anomaly-alert";
    pub const ASK_TO_CONNECT: &str = "aegis://ask-to-connect";
    /// Carries the new `AegisSettings`, whether the dashboard or the tray changed them.
    pub const SETTINGS_CHANGED: &str = "aegis://settings-changed";
}
