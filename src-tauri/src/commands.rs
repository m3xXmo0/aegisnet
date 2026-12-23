//! Thin Tauri IPC bridge exposing AegisNet backend commands to the React UI.
//!
//! All command names and payload types match `ui/src/api/client.ts` and `ui/src/types/ipc.ts`.

use std::sync::{Arc, RwLock};

use aegis_types::{
    AegisSettings, AnomalyAlert, AppTrafficSummary, AskToConnectDecision, ConnectionQuery,
    ConnectionRecord, CreateFirewallRuleRequest, FirewallRule, GeoMapNode, OverviewSnapshot,
    TimeRange,
};
use tauri::State;
use uuid::Uuid;

pub struct AppState {
    settings: RwLock<AegisSettings>,
    rules: RwLock<Vec<FirewallRule>>,
}

impl AppState {
    /// Minimal scaffold state until Opus 5.6 wires live `aegis-core`, `aegis-firewall`,
    /// and `aegis-storage` engines into `AppState`.
    pub fn new_scaffold() -> Self {
        Self {
            settings: RwLock::new(AegisSettings::default()),
            rules: RwLock::new(Vec::new()),
        }
    }
}

#[tauri::command]
pub async fn get_overview(
    _range: TimeRange,
    state: State<'_, Arc<AppState>>,
) -> Result<OverviewSnapshot, String> {
    let settings = state.settings.read().map_err(|e| e.to_string())?.clone();
    Ok(OverviewSnapshot {
        total_bytes_sent: 0,
        total_bytes_received: 0,
        current_upload_bps: 0,
        current_download_bps: 0,
        active_connections: 0,
        unique_apps: 0,
        blocked_connections: 0,
        unread_anomalies: 0,
        firewall_enabled: settings.firewall_enabled,
        ask_to_connect_enabled: settings.ask_to_connect_enabled,
        is_elevated: aegis_core::is_process_elevated(),
        is_mock_mode: true,
        series: Vec::new(),
        top_apps: Vec::new(),
    })
}

#[tauri::command]
pub async fn get_connections(
    _query: ConnectionQuery,
    _state: State<'_, Arc<AppState>>,
) -> Result<Vec<ConnectionRecord>, String> {
    Ok(Vec::new())
}

#[tauri::command]
pub async fn get_app_summaries(
    _range: TimeRange,
    _state: State<'_, Arc<AppState>>,
) -> Result<Vec<AppTrafficSummary>, String> {
    Ok(Vec::new())
}

#[tauri::command]
pub async fn get_geo_nodes(
    _range: TimeRange,
    _state: State<'_, Arc<AppState>>,
) -> Result<Vec<GeoMapNode>, String> {
    Ok(Vec::new())
}

#[tauri::command]
pub async fn list_firewall_rules(
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<FirewallRule>, String> {
    let rules = state.rules.read().map_err(|e| e.to_string())?;
    Ok(rules.clone())
}

#[tauri::command]
pub async fn create_firewall_rule(
    request: CreateFirewallRuleRequest,
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallRule, String> {
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);

    let rule = FirewallRule {
        id: Uuid::new_v4().to_string(),
        name: request.name,
        enabled: true,
        action: request.action,
        target: request.target,
        priority: request.priority.unwrap_or(100),
        notes: request.notes,
        hit_count: 0,
        created_at_ms: now_ms,
        expires_at_ms: request.expires_at_ms,
    };

    state
        .rules
        .write()
        .map_err(|e| e.to_string())?
        .push(rule.clone());

    Ok(rule)
}

#[tauri::command]
pub async fn toggle_firewall_rule(
    rule_id: String,
    enabled: bool,
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallRule, String> {
    let mut rules = state.rules.write().map_err(|e| e.to_string())?;
    let rule = rules
        .iter_mut()
        .find(|r| r.id == rule_id)
        .ok_or_else(|| format!("Rule {rule_id} not found"))?;
    rule.enabled = enabled;
    Ok(rule.clone())
}

#[tauri::command]
pub async fn delete_firewall_rule(
    rule_id: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    let mut rules = state.rules.write().map_err(|e| e.to_string())?;
    rules.retain(|r| r.id != rule_id);
    Ok(())
}

#[tauri::command]
pub async fn list_anomalies(
    _limit: Option<u32>,
    _state: State<'_, Arc<AppState>>,
) -> Result<Vec<AnomalyAlert>, String> {
    Ok(Vec::new())
}

#[tauri::command]
pub async fn acknowledge_anomaly(
    _alert_id: String,
    _state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    Ok(())
}

#[tauri::command]
pub async fn respond_ask_to_connect(
    _decision: AskToConnectDecision,
    _state: State<'_, Arc<AppState>>,
) -> Result<Option<FirewallRule>, String> {
    Ok(None)
}

#[tauri::command]
pub async fn get_settings(state: State<'_, Arc<AppState>>) -> Result<AegisSettings, String> {
    let settings = state.settings.read().map_err(|e| e.to_string())?;
    Ok(settings.clone())
}

#[tauri::command]
pub async fn update_settings(
    settings: AegisSettings,
    state: State<'_, Arc<AppState>>,
) -> Result<AegisSettings, String> {
    let mut guard = state.settings.write().map_err(|e| e.to_string())?;
    *guard = settings.clone();
    Ok(settings)
}
