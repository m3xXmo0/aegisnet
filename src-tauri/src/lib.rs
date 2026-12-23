pub mod commands;

use std::sync::Arc;
use commands::AppState;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tracing_subscriber::fmt()
        .with_env_filter("aegis=debug,aegisnet=debug")
        .init();

    let state = Arc::new(AppState::new_scaffold());

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            commands::get_overview,
            commands::get_connections,
            commands::get_app_summaries,
            commands::get_geo_nodes,
            commands::list_firewall_rules,
            commands::create_firewall_rule,
            commands::toggle_firewall_rule,
            commands::delete_firewall_rule,
            commands::list_anomalies,
            commands::acknowledge_anomaly,
            commands::respond_ask_to_connect,
            commands::get_settings,
            commands::update_settings,
        ])
        .run(tauri::generate_context!())
        .expect("error while running AegisNet Tauri application");
}
