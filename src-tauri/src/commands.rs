//! Thin Tauri IPC bridge exposing AegisNet backend commands to the React UI.
//!
//! All command names and payload types match `ui/src/api/client.ts` and `ui/src/types/ipc.ts`.

use std::sync::Arc;

use aegis_firewall::FirewallError;
use aegis_types::{
    AegisSettings, AegisSettingsPatch, AnomalyAlert, AppTrafficSummary, AskToConnectDecision,
    AskToConnectPrompt, ConnectionQuery, ConnectionRecord, CreateFirewallRuleRequest, FirewallRule,
    GeoMapNode, IpcError, IpcErrorCode, OverviewSnapshot, QuickRuleRequest, TimeRange,
};
use tauri::{AppHandle, Builder, Runtime, State};

use crate::announce_settings;
use crate::state::AppState;

type Result<T> = std::result::Result<T, IpcError>;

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
        apply_quick_rule,
        list_anomalies,
        acknowledge_anomaly,
        list_pending_prompts,
        respond_ask_to_connect,
        get_settings,
        update_settings,
        patch_settings,
    ])
}

/// Runs a task off the async runtime, because SQLite and the Windows filter engine block.
async fn blocking<T: Send + 'static>(
    state: State<'_, Arc<AppState>>,
    task: impl FnOnce(&AppState) -> anyhow::Result<T> + Send + 'static,
) -> Result<T> {
    let state = Arc::clone(&state);
    tauri::async_runtime::spawn_blocking(move || task(&state))
        .await
        .map_err(|error| ipc_error(error.into()))?
        .map_err(ipc_error)
}

fn ipc_error(error: anyhow::Error) -> IpcError {
    if let Some(error) = error.downcast_ref::<IpcError>() {
        return error.clone();
    }
    let code = match error.downcast_ref() {
        Some(FirewallError::PromptNotFound(_)) => IpcErrorCode::PromptNotFound,
        _ => IpcErrorCode::Internal,
    };
    let message = format!("{error:#}");
    IpcError { code, message }
}

#[tauri::command]
async fn get_overview(
    range: TimeRange,
    state: State<'_, Arc<AppState>>,
) -> Result<OverviewSnapshot> {
    blocking(state, move |state| state.overview(range)).await
}

#[tauri::command]
async fn get_connections(
    query: ConnectionQuery,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<ConnectionRecord>> {
    blocking(state, move |state| state.connections(&query)).await
}

#[tauri::command]
async fn get_app_summaries(
    range: TimeRange,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AppTrafficSummary>> {
    blocking(state, move |state| state.app_summaries(range)).await
}

#[tauri::command]
async fn get_geo_nodes(
    range: TimeRange,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<GeoMapNode>> {
    blocking(state, move |state| state.geo_nodes(range)).await
}

#[tauri::command]
async fn list_firewall_rules(state: State<'_, Arc<AppState>>) -> Result<Vec<FirewallRule>> {
    blocking(state, |state| Ok(state.rules())).await
}

#[tauri::command]
async fn create_firewall_rule(
    request: CreateFirewallRuleRequest,
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallRule> {
    blocking(state, move |state| state.create_rule(request)).await
}

#[tauri::command]
async fn toggle_firewall_rule(
    rule_id: String,
    enabled: bool,
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallRule> {
    blocking(state, move |state| state.toggle_rule(&rule_id, enabled)).await
}

#[tauri::command]
async fn delete_firewall_rule(rule_id: String, state: State<'_, Arc<AppState>>) -> Result<()> {
    blocking(state, move |state| state.delete_rule(&rule_id)).await
}

#[tauri::command]
async fn apply_quick_rule(
    request: QuickRuleRequest,
    state: State<'_, Arc<AppState>>,
) -> Result<FirewallRule> {
    blocking(state, move |state| state.apply_quick_rule(request)).await
}

#[tauri::command]
async fn list_anomalies(
    limit: Option<u32>,
    offset: Option<u32>,
    unacknowledged_only: Option<bool>,
    state: State<'_, Arc<AppState>>,
) -> Result<Vec<AnomalyAlert>> {
    blocking(state, move |state| {
        state.anomalies(limit, offset, unacknowledged_only)
    })
    .await
}

#[tauri::command]
async fn acknowledge_anomaly(alert_id: String, state: State<'_, Arc<AppState>>) -> Result<()> {
    blocking(state, move |state| state.acknowledge_anomaly(&alert_id)).await
}

#[tauri::command]
async fn list_pending_prompts(state: State<'_, Arc<AppState>>) -> Result<Vec<AskToConnectPrompt>> {
    blocking(state, |state| Ok(state.pending_prompts())).await
}

#[tauri::command]
async fn respond_ask_to_connect(
    decision: AskToConnectDecision,
    state: State<'_, Arc<AppState>>,
) -> Result<Option<FirewallRule>> {
    blocking(state, move |state| state.answer_prompt(decision)).await
}

#[tauri::command]
async fn get_settings(state: State<'_, Arc<AppState>>) -> Result<AegisSettings> {
    Ok(state.settings())
}

#[tauri::command]
async fn update_settings<R: Runtime>(
    settings: AegisSettings,
    app: AppHandle<R>,
    state: State<'_, Arc<AppState>>,
) -> Result<AegisSettings> {
    let new = blocking(state, move |state| state.replace_settings(settings)).await?;
    announce_settings(&app, &new);
    Ok(new)
}

#[tauri::command]
async fn patch_settings<R: Runtime>(
    patch: AegisSettingsPatch,
    expected_version: u64,
    app: AppHandle<R>,
    state: State<'_, Arc<AppState>>,
) -> Result<AegisSettings> {
    let new = blocking(state, move |state| {
        state.patch_settings(patch, expected_version)
    })
    .await?;
    announce_settings(&app, &new);
    Ok(new)
}
