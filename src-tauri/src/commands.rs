//! Thin Tauri IPC bridge exposing AegisNet backend commands to the React UI.
//!
//! All command names and payload types match `ui/src/api/client.ts` and `ui/src/types/ipc.ts`.

use std::sync::Arc;

use aegis_types::{
    AegisSettings, AnomalyAlert, AppTrafficSummary, AskToConnectDecision, ConnectionQuery,
    ConnectionRecord, CreateFirewallRuleRequest, FirewallRule, GeoMapNode, OverviewSnapshot,
    TimeRange,
};
use tauri::{AppHandle, Builder, Runtime, State};

use crate::state::AppState;
use crate::tray;

/// Registers all commands.
pub fn register<R: Runtime>(builder: Builder<R>) -> Builder<R> {
    builder.invoke_handler(tauri::generate_handler![
        get_overview,
        get_connections,
        get_app_summaries,
        get_geo_nodes,
        list_firewall_rules,
        create_firewall_rule,
        toggle_firewall_rule,
        delete_firewall_rule,
        list_anomalies,
        acknowledge_anomaly,
        respond_ask_to_connect,
        get_settings,
        update_settings,
    ])
}

/// Runs a task off the async runtime, because SQLite and the Windows filter engine block.
async fn blocking<T: Send + 'static>(
    state: State<'_, Arc<AppState>>,
    task: impl FnOnce(&AppState) -> anyhow::Result<T> + Send + 'static,
) -> Result<T, String> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || task(&state))
        .await
        .map_err(|error| error.to_string())?
        .map_err(|error| format!("{error:#}"))
}

#[tauri::command]
async fn get_overview(
    range: TimeRange,
    state: State<'_, Arc<AppState>>,
) -> Result<OverviewSnapshot, String> {
    blocking(state, move |state| state.overview(range)).await
}

#[tauri::command]
async fn get_connections(
    query: ConnectionQuery,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ConnectionRecord>, String> {
    blocking(state, move |state| state.connections(&query)).await
}

#[tauri::command]
async fn get_app_summaries(
    range: TimeRange,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AppTrafficSummary>, String> {
    blocking(state, move |state| state.app_summaries(range)).await
}

#[tauri::command]
async fn get_geo_nodes(
    range: TimeRange,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<GeoMapNode>, String> {
    blocking(state, move |state| state.geo_nodes(range)).await
}

#[tauri::command]
async fn list_firewall_rules(state: State<'_, Arc<AppState>>) -> Result<Vec<FirewallRule>, String> {
    blocking(state, |state| Ok(state.rules())).await
}

#[tauri::command]
async fn create_firewall_rule(
    request: CreateFirewallRuleRequest,
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallRule, String> {
    blocking(state, move |state| state.create_rule(request)).await
}

#[tauri::command]
async fn toggle_firewall_rule(
    rule_id: String,
    enabled: bool,
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallRule, String> {
    blocking(state, move |state| state.toggle_rule(&rule_id, enabled)).await
}

#[tauri::command]
async fn delete_firewall_rule(
    rule_id: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    blocking(state, move |state| state.delete_rule(&rule_id)).await
}

#[tauri::command]
async fn list_anomalies(
    limit: Option<u32>,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AnomalyAlert>, String> {
    blocking(state, move |state| state.anomalies(limit)).await
}

#[tauri::command]
async fn acknowledge_anomaly(
    alert_id: String,
    state: State<'_, Arc<AppState>>,
) -> Result<(), String> {
    blocking(state, move |state| state.acknowledge_anomaly(&alert_id)).await
}

#[tauri::command]
async fn respond_ask_to_connect(
    decision: AskToConnectDecision,
    state: State<'_, Arc<AppState>>,
) -> Result<Option<FirewallRule>, String> {
    blocking(state, move |state| state.answer_prompt(decision)).await
}

#[tauri::command]
async fn get_settings(state: State<'_, Arc<AppState>>) -> Result<AegisSettings, String> {
    Ok(state.settings())
}

#[tauri::command]
async fn update_settings<R: Runtime>(
    settings: AegisSettings,
    app: AppHandle<R>,
    state: State<'_, Arc<AppState>>,
) -> Result<AegisSettings, String> {
    let new = blocking(state, move |state| {
        state.change_settings(|current| *current = settings)
    })
    .await?;
    tray::sync(&app, &new);
    Ok(new)
}
