//! Service and IPC tests. The firewall always runs unenforced, so nothing touches the filters of
//! the machine, even from an elevated shell.

use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use aegis_core::TelemetryEngine;
use aegis_firewall::{AegisFirewall, FirewallConfig};
use aegis_storage::AegisStore;
use aegis_types::*;
use aegisnet_app_lib::commands;
use aegisnet_app_lib::state::AppState;
use serde_json::{json, Value};
use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime};
use tauri::webview::InvokeRequest;
use tauri::{WebviewWindow, WebviewWindowBuilder};

const APP: &str = r"C:\Apps\App.exe";

/// What the fake telemetry engine reports.
#[derive(Default)]
struct Feed {
    connections: Vec<ConnectionRecord>,
    alerts: Vec<AnomalyAlert>,
    sample: Option<ThroughputSample>,
}

struct FakeTelemetry(Arc<Mutex<Feed>>);

#[async_trait::async_trait]
impl TelemetryEngine for FakeTelemetry {
    async fn start(&self) -> anyhow::Result<()> {
        Ok(())
    }
    async fn stop(&self) -> anyhow::Result<()> {
        let mut feed = self.0.lock().unwrap();
        feed.connections
            .iter_mut()
            .for_each(|c| c.is_active = false);
        feed.sample = None;
        Ok(())
    }
    fn is_elevated(&self) -> bool {
        true
    }
    fn active_connections(&self) -> Vec<ConnectionRecord> {
        self.0.lock().unwrap().connections.clone()
    }
    fn latest_sample(&self) -> Option<ThroughputSample> {
        self.0.lock().unwrap().sample
    }
    fn resolve_geo(&self, _: &str) -> Option<GeoInfo> {
        None
    }
    fn resolve_process(&self, _: u32) -> Option<ProcessInfo> {
        None
    }
    fn describe_program(&self, _: &str) -> ProcessInfo {
        unreachable!("an unenforced firewall blocks nothing")
    }
    fn resolve_domain(&self, _: &str) -> Option<String> {
        None
    }
    fn update_settings(&self, _: AegisSettings) {}
    fn drain_alerts(&self) -> Vec<AnomalyAlert> {
        std::mem::take(&mut self.0.lock().unwrap().alerts)
    }
}

/// A service on an empty in-memory database, with Ask-to-Connect switched on.
fn service() -> (AppState, Arc<Mutex<Feed>>) {
    let feed = Arc::new(Mutex::new(Feed::default()));
    let settings = AegisSettings {
        ask_to_connect_enabled: true,
        ..Default::default()
    };
    let firewall = AegisFirewall::new(FirewallConfig {
        is_elevated: false,
        enabled: true,
        ask_to_connect_enabled: true,
        default_outbound_action: RuleAction::Allow,
        rules: Vec::new(),
    });
    let store = AegisStore::open_in_memory().unwrap();
    store.save_settings(&settings).unwrap();
    let telemetry = Box::new(FakeTelemetry(Arc::clone(&feed)));
    let state = AppState::new(store, telemetry, Arc::new(firewall), settings);
    (state, feed)
}

fn now_ms() -> i64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    now.unwrap().as_millis() as i64
}

fn connection(id: &str, remote_ip: &str) -> ConnectionRecord {
    ConnectionRecord {
        id: id.into(),
        process: ProcessInfo {
            pid: 1,
            name: "App.exe".into(),
            exe_path: APP.into(),
            publisher: None,
            is_signed: false,
            icon_base64: None,
        },
        protocol: Protocol::Tcp,
        direction: Direction::Outbound,
        local_ip: "192.168.0.2".into(),
        local_port: 50_000,
        remote_ip: remote_ip.into(),
        remote_port: 443,
        domain: None,
        geo: None,
        bytes_sent: 100,
        bytes_received: 200,
        upload_bps: 10,
        download_bps: 20,
        action: RuleAction::Allow,
        first_seen_ms: now_ms(),
        last_seen_ms: now_ms(),
        is_active: true,
    }
}

fn sample(timestamp_ms: i64) -> ThroughputSample {
    ThroughputSample {
        timestamp_ms,
        upload_bps: 10,
        download_bps: 20,
        active_connections: 1,
        blocked_count: 0,
    }
}

fn alert(id: &str) -> AnomalyAlert {
    AnomalyAlert {
        id: id.into(),
        kind: AnomalyKind::NewAppFirstSeen,
        severity: AlertSeverity::Info,
        title: "New app".into(),
        description: "New app".into(),
        app_name: "App.exe".into(),
        exe_path: APP.into(),
        remote_ip: None,
        domain: None,
        country_code: None,
        timestamp_ms: now_ms(),
        acknowledged: false,
    }
}

fn block_app() -> CreateFirewallRuleRequest {
    CreateFirewallRuleRequest {
        name: "Block App".into(),
        action: RuleAction::Block,
        target: FirewallRuleTarget {
            exe_path: Some(APP.into()),
            remote_ip: None,
            remote_cidr: None,
            domain: None,
            remote_port: None,
            protocol: None,
            direction: None,
        },
        priority: None,
        notes: None,
        expires_at_ms: None,
    }
}

fn all() -> ConnectionQuery {
    ConnectionQuery::default()
}

fn new_db(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = std::fs::remove_dir_all(&dir);
    dir.join("AegisNet").join("aegisnet.db")
}

#[test]
fn tick_saves_and_reports_only_news() {
    let (state, feed) = service();
    {
        let mut bound_socket = connection("udp", "0.0.0.0");
        (bound_socket.upload_bps, bound_socket.download_bps) = (0, 0);
        let mut feed = feed.lock().unwrap();
        feed.connections = vec![connection("a", "127.0.0.1"), bound_socket];
        feed.alerts = vec![alert("x")];
        feed.sample = Some(sample(now_ms()));
    }
    let tick = state.tick();
    assert_eq!(tick.connections.len(), 1, "a bound socket is no connection");
    assert_eq!((tick.alerts.len(), tick.sample.is_some()), (1, true));

    let overview = state.overview(TimeRange::Last15Min).unwrap();
    assert!(overview.is_elevated && !overview.is_mock_mode);
    assert_eq!((overview.series.len(), overview.unread_anomalies), (1, 1));
    assert_eq!(overview.current_download_bps, 20);
    let app = &overview.top_apps[0];
    assert_eq!((app.bytes_sent, app.bytes_received), (100, 200));
    assert_eq!((app.current_upload_bps, app.current_download_bps), (10, 20));

    // Being seen again is no news, traffic is.
    feed.lock().unwrap().connections[0].last_seen_ms += 1_000;
    let tick = state.tick();
    assert!(tick.connections.is_empty() && tick.alerts.is_empty() && tick.sample.is_none());
    feed.lock().unwrap().connections[0].bytes_sent = 150;
    assert_eq!(state.tick().connections.len(), 1);
    let apps = state.app_summaries(TimeRange::Last15Min).unwrap();
    assert_eq!(apps[0].bytes_sent, 150, "totals grow by the difference");

    // An idle connection must not drop out of the short time ranges.
    feed.lock().unwrap().connections[0].last_seen_ms += 30_000;
    assert_eq!(state.tick().connections.len(), 1);

    state.shutdown();
    assert!(!state.connections(&all()).unwrap()[0].is_active);
}

#[test]
fn prompt_is_announced_once_and_again_for_a_new_page() {
    let (state, feed) = service();
    feed.lock().unwrap().connections = vec![connection("a", "203.0.113.7")];
    let tick = state.tick();
    assert_eq!(tick.connections[0].action, RuleAction::Ask);
    let prompt = tick.prompts[0].clone();
    assert!(state.tick().prompts.is_empty());

    state.replay_prompts();
    assert!(
        state.tick().prompts.is_empty(),
        "the page may not listen yet"
    );
    assert_eq!(state.tick().prompts, std::slice::from_ref(&prompt));
    assert!(state.tick().prompts.is_empty());

    let decision = AskToConnectDecision {
        prompt_id: prompt.prompt_id,
        action: RuleAction::Allow,
        remember: true,
        scope: "app".into(),
    };
    let rule = state.answer_prompt(decision.clone()).unwrap().unwrap();
    assert_eq!(state.rules(), [rule]);
    assert!(state.answer_prompt(decision).is_err(), "already answered");
    let tick = state.tick();
    assert_eq!(tick.connections[0].action, RuleAction::Allow);
    assert!(tick.prompts.is_empty());
}

#[test]
fn unenforced_block_rule_counts_hits_but_claims_no_block() {
    let (state, feed) = service();
    state.create_rule(block_app()).unwrap();
    feed.lock().unwrap().connections = vec![connection("a", "203.0.113.7")];
    feed.lock().unwrap().sample = Some(sample(now_ms()));
    let tick = state.tick();
    assert_eq!(tick.connections[0].action, RuleAction::Allow);
    assert_eq!(tick.sample.unwrap().blocked_count, 0);
    state.tick();
    assert_eq!(state.rules()[0].hit_count, 1, "one hit per connection");
}

#[test]
fn default_policy_reaches_the_firewall() {
    let (state, feed) = service();
    state
        .change_settings(|s| {
            s.ask_to_connect_enabled = false;
            s.default_outbound_action = RuleAction::Ask;
        })
        .unwrap();
    feed.lock().unwrap().connections = vec![connection("a", "203.0.113.7")];
    let tick = state.tick();
    assert_eq!(tick.connections[0].action, RuleAction::Ask);
    assert_eq!(tick.prompts.len(), 1);

    state
        .change_settings(|s| s.default_outbound_action = RuleAction::Block)
        .unwrap();
    let tick = state.tick();
    let action = tick.connections[0].action;
    assert_eq!(action, RuleAction::Allow, "unenforced, so it gets through");
}

#[test]
fn rules_and_settings_survive_a_restart() {
    let db = new_db("restart");
    let first = AppState::open(&db, false).unwrap();
    let rule = first.create_rule(block_app()).unwrap();
    let dropped = first.create_rule(block_app()).unwrap();
    first.toggle_rule(&rule.id, false).unwrap();
    first.delete_rule(&dropped.id).unwrap();
    first
        .change_settings(|s| {
            s.ask_to_connect_enabled = true;
            s.default_outbound_action = RuleAction::Block;
        })
        .unwrap();
    first.shutdown();
    assert!(first.settings().firewall_enabled, "shutdown is no setting");
    drop(first);
    let store = AegisStore::open(&db).unwrap();
    let stale = connection("stale", "203.0.113.7");
    store.upsert_connections_batch(&[stale]).unwrap();
    drop(store);

    let second = AppState::open(&db, false).unwrap();
    let rules = second.rules();
    assert_eq!((rules.len(), rules[0].enabled), (1, false));
    assert_eq!(rules[0].id, rule.id);
    let settings = second.settings();
    assert!(settings.firewall_enabled && settings.ask_to_connect_enabled);
    assert_eq!(settings.default_outbound_action, RuleAction::Block);
    assert!(!second.connections(&all()).unwrap()[0].is_active);
}

#[test]
fn live_engine_feeds_the_database() {
    let state = AppState::open(&new_db("live"), false).unwrap();
    state.start().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let port = client.local_addr().unwrap().port();
    let find = || {
        let records = state.connections(&all()).unwrap();
        records.into_iter().find(|c| c.local_port == port)
    };

    let deadline = Instant::now() + Duration::from_secs(30);
    while find().is_none() {
        assert!(Instant::now() < deadline, "the connection never appeared");
        std::thread::sleep(Duration::from_millis(100));
        state.tick();
    }
    assert!(find().unwrap().is_active);
    let overview = state.overview(TimeRange::Last15Min).unwrap();
    assert!(!overview.series.is_empty());

    state.shutdown();
    assert!(!find().unwrap().is_active);
}

fn invoke(window: &WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Result<Value, Value> {
    let request = InvokeRequest {
        cmd: cmd.into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        url: "http://tauri.localhost".parse().unwrap(),
        body: args.into(),
        headers: Default::default(),
        invoke_key: tauri::test::INVOKE_KEY.to_string(),
    };
    get_ipc_response(window, request).map(|body| body.deserialize().unwrap())
}

/// Argument names and payloads exactly as in `ui/src/api/client.ts`.
#[test]
fn commands_accept_what_the_dashboard_sends() {
    let (state, feed) = service();
    feed.lock().unwrap().connections = vec![connection("a", "203.0.113.7")];
    feed.lock().unwrap().alerts = vec![alert("x"), alert("y")];
    let prompt = state.tick().prompts.remove(0);

    let app = commands::register(mock_builder())
        .manage(Arc::new(state))
        .build(mock_context(noop_assets()))
        .unwrap();
    let window = WebviewWindowBuilder::new(&app, "main", Default::default())
        .build()
        .unwrap();
    let call = |cmd, args| invoke(&window, cmd, args).unwrap_or_else(|e| panic!("{cmd}: {e}"));

    let range = json!({ "range": "15m", "_range": "15m" });
    let overview = call("get_overview", range.clone());
    assert_eq!(overview["isMockMode"], false);
    assert_eq!(overview["uniqueApps"], 1);
    assert_eq!(call("get_app_summaries", range.clone())[0]["exePath"], APP);
    assert_eq!(call("get_geo_nodes", range), json!([]));
    let found = |search| {
        let query = json!({ "range": "15m", "limit": 250, "search": search });
        let rows = call("get_connections", json!({ "query": query }));
        rows.as_array().unwrap().len()
    };
    assert_eq!((found("app.exe"), found("nothing")), (1, 0));

    assert_eq!(
        call("list_anomalies", json!({ "limit": 1 }))[1],
        Value::Null
    );
    call("acknowledge_anomaly", json!({ "alertId": "x" }));
    let unknown = invoke(&window, "acknowledge_anomaly", json!({ "alertId": "?" }));
    assert_eq!(unknown, Err(json!("alert ? not found")));

    let decision = json!({
        "promptId": prompt.prompt_id, "action": "allow", "remember": true, "scope": "endpoint"
    });
    let rule = call("respond_ask_to_connect", json!({ "decision": decision }));
    assert_eq!(rule["target"]["remoteIp"], "203.0.113.7");
    call("delete_firewall_rule", json!({ "ruleId": rule["id"] }));

    let request = serde_json::to_value(block_app()).unwrap();
    let rule = call("create_firewall_rule", json!({ "request": request }));
    let toggle = json!({ "ruleId": rule["id"], "enabled": false });
    assert_eq!(call("toggle_firewall_rule", toggle)["enabled"], false);
    assert_eq!(call("list_firewall_rules", json!({}))[0]["id"], rule["id"]);

    let mut settings = call("get_settings", json!({}));
    settings["historyRetentionDays"] = json!(7);
    call("update_settings", json!({ "settings": settings }));
    assert_eq!(call("get_settings", json!({})), settings);
}
