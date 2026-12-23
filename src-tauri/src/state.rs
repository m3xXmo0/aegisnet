//! The service behind the IPC commands: owns the store, the telemetry engine and the firewall.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use aegis_core::{TelemetryEngine, WindowsTelemetryEngine};
use aegis_firewall::{
    AegisFirewall, BlockedConnection, EnforcementStatus, FirewallConfig, FirewallEngine,
};
use aegis_storage::AegisStore;
use aegis_types::{
    AegisSettings, AnomalyAlert, AppTrafficSummary, AskToConnectDecision, AskToConnectPrompt,
    ConnectionQuery, ConnectionRecord, CreateFirewallRuleRequest, Direction, FirewallRule,
    GeoMapNode, OverviewSnapshot, RuleAction, ThroughputSample, TimeRange,
};
use anyhow::{ensure, Context, Result};

/// An otherwise unchanged connection is saved this often to keep its `last_seen_ms` current.
const HEARTBEAT_MS: i64 = 30_000;
/// Protects the WebView from bursts. The dashboard reloads the full list every ten seconds.
const MAX_CONNECTION_EVENTS: usize = 500;
/// Programs retry when they are blocked. Attempts within this time count as one.
const BLOCK_WINDOW: Duration = Duration::from_secs(60);
const MAINTAIN_TICKS: u64 = 10;
const PRUNE_TICKS: u64 = 3600;
const DEFAULT_ALERTS: u32 = 200;
const NOT_SAVED: &str = "in effect until AegisNet exits, but it could not be saved";

pub struct AppState {
    store: AegisStore,
    telemetry: Box<dyn TelemetryEngine>,
    firewall: Arc<AegisFirewall>,
    settings: Mutex<AegisSettings>,
    live: Mutex<Live>,
    /// Ticks until every pending prompt is announced again, 0 for never.
    replay_in: AtomicU8,
}

/// What the previous ticks have seen.
#[derive(Default)]
struct Live {
    ticks: u64,
    /// Connections as last saved and announced.
    connections: HashMap<String, ConnectionRecord>,
    /// The last batch could not be saved, so the next one must contain everything.
    unsaved: bool,
    /// Blocked attempts that are not saved yet.
    unsaved_blocks: Vec<ConnectionRecord>,
    /// When an attempt was last recorded, by everything that a retry has in common with it.
    recent_blocks: HashMap<BlockedConnection, Instant>,
    announced_prompts: HashSet<String>,
    last_sample_ms: i64,
    /// Connections blocked since the last sample.
    blocked: u32,
}

/// News of one tick, for forwarding to the UI.
#[derive(Debug, Default)]
pub struct Tick {
    pub sample: Option<ThroughputSample>,
    pub connections: Vec<ConnectionRecord>,
    pub alerts: Vec<AnomalyAlert>,
    pub prompts: Vec<AskToConnectPrompt>,
}

impl AppState {
    /// Opens the database and sets up the engines from what it holds. Capture begins with
    /// [`Self::start`]. Unless `enforce` is set, firewall rules are evaluated but not applied.
    pub fn open(db: &Path, enforce: bool) -> Result<Self> {
        if let Some(dir) = db.parent() {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("cannot create {}", dir.display()))?;
        }
        let store = AegisStore::open(db)?;
        store.close_stale_connections()?;
        let settings = store.load_settings()?;

        let telemetry = WindowsTelemetryEngine::new(settings.clone(), store.load_baseline()?);
        let firewall = Arc::new(AegisFirewall::new(FirewallConfig {
            is_elevated: enforce,
            enabled: settings.firewall_enabled,
            ask_to_connect_enabled: settings.ask_to_connect_enabled,
            default_outbound_action: settings.default_outbound_action,
            rules: store.list_rules()?,
        }));
        let listener = Arc::clone(&firewall);
        telemetry.on_dns_answer(move |answer| {
            if let Err(error) = listener.on_dns_resolved(&answer.domain, &answer.addresses) {
                tracing::warn!(%error, "a DNS answer did not reach the domain rules");
            }
        });
        Ok(Self::new(store, Box::new(telemetry), firewall, settings))
    }

    pub fn new(
        store: AegisStore,
        telemetry: Box<dyn TelemetryEngine>,
        firewall: Arc<AegisFirewall>,
        settings: AegisSettings,
    ) -> Self {
        Self {
            store,
            telemetry,
            firewall,
            settings: Mutex::new(settings),
            live: Mutex::default(),
            replay_in: AtomicU8::new(0),
        }
    }

    pub fn start(&self) -> Result<()> {
        tauri::async_runtime::block_on(self.telemetry.start())
    }

    /// Stops capturing, saves the final state and closes the WFP session, which lifts all rules.
    pub fn shutdown(&self) {
        let stopped = tauri::async_runtime::block_on(self.telemetry.stop());
        log_error("stopping telemetry", stopped);
        self.tick();
        // Not a settings change: the firewall is back on the next start.
        log_error("closing the WFP session", self.firewall.set_enabled(false));
    }

    /// Announces all pending prompts again, for a page that has just loaded and lost its queue.
    pub fn replay_prompts(&self) {
        // The page subscribes shortly after loading. The second tick from now is at least one
        // second away.
        self.replay_in.store(2, Ordering::Relaxed);
    }

    /// Saves and returns what happened since the previous call. Call once per second.
    pub fn tick(&self) -> Tick {
        let mut live = lock(&self.live);
        if live.ticks.is_multiple_of(PRUNE_TICKS) {
            let days = self.settings().history_retention_days;
            log_error("pruning old data", self.store.prune_old_data(days));
        }
        if live.ticks.is_multiple_of(MAINTAIN_TICKS) {
            log_error("maintaining the firewall", self.firewall.maintain());
        }
        live.ticks += 1;

        let alerts = self.telemetry.drain_alerts();
        for alert in &alerts {
            log_error("saving an alert", self.store.insert_anomaly(alert));
        }
        Tick {
            alerts,
            connections: self.update_connections(&mut live, self.firewall.drain_blocked()),
            prompts: self.new_prompts(&mut live),
            sample: self.record_sample(&mut live),
        }
    }

    fn update_connections(
        &self,
        live: &mut Live,
        blocked: Vec<BlockedConnection>,
    ) -> Vec<ConnectionRecord> {
        let status = self.firewall.enforcement_status();
        let enforced = matches!(status, EnforcementStatus::Active { .. });
        let save_all = std::mem::take(&mut live.unsaved);
        let mut known = std::mem::take(&mut live.connections);
        let mut hits: HashMap<String, u64> = HashMap::new();
        let mut changed = Vec::new();

        for mut record in self.telemetry.active_connections() {
            // A bound UDP socket without a peer is not a connection.
            let remote = record.remote_ip.parse::<IpAddr>();
            if remote.is_ok_and(|ip| ip.is_unspecified()) {
                continue;
            }
            let previous = known.remove(&record.id);
            let action = match &previous {
                None => {
                    let verdict = self.firewall.observe_connection(&record);
                    if let Some(rule_id) = verdict.rule_id {
                        *hits.entry(rule_id).or_default() += 1;
                    }
                    verdict.action
                }
                // Rules and prompt answers also affect connections that are already open.
                Some(_) if record.is_active => self.firewall.verdict(&record).action,
                Some(previous) => previous.action,
            };
            record.action = match action {
                // Without enforcement the connection goes through, whatever the rule says.
                RuleAction::Block if !enforced => RuleAction::Allow,
                action => action,
            };
            if previous.is_none() && record.action == RuleAction::Block {
                live.blocked += 1;
            }
            let current = match previous {
                Some(previous) if !save_all && !needs_saving(&previous, &record) => previous,
                _ => {
                    changed.push(record.clone());
                    record
                }
            };
            live.connections.insert(current.id.clone(), current);
        }

        self.record_blocked(live, blocked, &mut hits);
        changed.extend_from_slice(&live.unsaved_blocks);

        match self.store.upsert_connections_batch(&changed) {
            Ok(()) => live.unsaved_blocks.clear(),
            Err(error) => {
                tracing::error!(%error, "saving connections failed, retrying with the next tick");
                live.unsaved = true;
                live.unsaved_blocks.truncate(MAX_CONNECTION_EVENTS);
            }
        }
        for (rule_id, count) in hits {
            let saved = self.store.add_rule_hits(&rule_id, count);
            log_error("saving rule hits", saved);
        }
        changed.truncate(MAX_CONNECTION_EVENTS);
        changed
    }

    /// Turns attempts that never became a connection into records of closed connections.
    fn record_blocked(
        &self,
        live: &mut Live,
        blocked: Vec<BlockedConnection>,
        hits: &mut HashMap<String, u64>,
    ) {
        live.recent_blocks
            .retain(|_, recorded| recorded.elapsed() < BLOCK_WINDOW);
        for attempt in blocked {
            let mut retry = attempt.clone();
            // The side that connects picks a new port every time.
            match retry.direction {
                Direction::Outbound => retry.local.set_port(0),
                Direction::Inbound => retry.remote.set_port(0),
            }
            if live.recent_blocks.contains_key(&retry) {
                continue;
            }
            live.recent_blocks.insert(retry, Instant::now());

            let remote_ip = attempt.remote.ip().to_string();
            let now = chrono::Utc::now().timestamp_millis();
            let record = ConnectionRecord {
                id: uuid::Uuid::new_v4().to_string(),
                process: self.telemetry.describe_program(&attempt.exe_path),
                protocol: attempt.protocol,
                direction: attempt.direction,
                local_ip: attempt.local.ip().to_string(),
                local_port: attempt.local.port(),
                domain: self.telemetry.resolve_domain(&remote_ip),
                geo: self.telemetry.resolve_geo(&remote_ip),
                remote_ip,
                remote_port: attempt.remote.port(),
                bytes_sent: 0,
                bytes_received: 0,
                upload_bps: 0,
                download_bps: 0,
                action: RuleAction::Block,
                first_seen_ms: now,
                last_seen_ms: now,
                is_active: false,
            };
            // Counts the hit and asks, if the policy says so.
            if let Some(rule_id) = self.firewall.observe_connection(&record).rule_id {
                *hits.entry(rule_id).or_default() += 1;
            }
            live.blocked += 1;
            live.unsaved_blocks.push(record);
        }
    }

    fn new_prompts(&self, live: &mut Live) -> Vec<AskToConnectPrompt> {
        let replay = self.replay_in.load(Ordering::Relaxed);
        if replay > 0 {
            self.replay_in.store(replay - 1, Ordering::Relaxed);
            if replay == 1 {
                live.announced_prompts.clear();
            }
        }
        let mut prompts = self.firewall.pending_prompts();
        let pending = prompts.iter().map(|p| p.prompt_id.clone()).collect();
        let announced = std::mem::replace(&mut live.announced_prompts, pending);
        prompts.retain(|prompt| !announced.contains(&prompt.prompt_id));
        prompts
    }

    fn record_sample(&self, live: &mut Live) -> Option<ThroughputSample> {
        let mut sample = self.telemetry.latest_sample()?;
        if sample.timestamp_ms == live.last_sample_ms {
            return None;
        }
        live.last_sample_ms = sample.timestamp_ms;
        sample.blocked_count = std::mem::take(&mut live.blocked);
        let saved = self.store.insert_throughput_sample(&sample);
        log_error("saving a throughput sample", saved);
        // The dashboard shows the count of a live sample as the total of the last 15 minutes.
        match self.store.query_throughput_series(TimeRange::Last15Min) {
            Ok(series) => sample.blocked_count = series.iter().map(|s| s.blocked_count).sum(),
            Err(error) => tracing::error!(%error, "counting blocked connections failed"),
        }
        Some(sample)
    }

    pub fn overview(&self, range: TimeRange) -> Result<OverviewSnapshot> {
        let mut overview = self.store.query_overview(range)?;
        if let Some(sample) = self.telemetry.latest_sample() {
            overview.current_upload_bps = sample.upload_bps;
            overview.current_download_bps = sample.download_bps;
            overview.active_connections = sample.active_connections;
        }
        self.add_live_speeds(&mut overview.top_apps);
        overview.is_elevated = self.telemetry.is_elevated();
        overview.is_mock_mode = false;
        Ok(overview)
    }

    /// Stored connections with their current speeds, which are not stored.
    pub fn connections(&self, query: &ConnectionQuery) -> Result<Vec<ConnectionRecord>> {
        let mut records = self.store.query_connections(query)?;
        let live: HashMap<String, ConnectionRecord> = self
            .telemetry
            .active_connections()
            .into_iter()
            .map(|record| (record.id.clone(), record))
            .collect();
        for record in &mut records {
            if let Some(live) = live.get(&record.id) {
                record.upload_bps = live.upload_bps;
                record.download_bps = live.download_bps;
            }
        }
        Ok(records)
    }

    pub fn app_summaries(&self, range: TimeRange) -> Result<Vec<AppTrafficSummary>> {
        let mut apps = self.store.query_app_summaries(range)?;
        self.add_live_speeds(&mut apps);
        Ok(apps)
    }

    fn add_live_speeds(&self, apps: &mut [AppTrafficSummary]) {
        let mut speeds: HashMap<String, (u64, u64)> = HashMap::new();
        for record in self.telemetry.active_connections() {
            let app = record.process.exe_path.to_lowercase();
            let (upload, download) = speeds.entry(app).or_default();
            *upload += record.upload_bps;
            *download += record.download_bps;
        }
        for app in apps {
            let speed = speeds.get(&app.exe_path.to_lowercase());
            (app.current_upload_bps, app.current_download_bps) = speed.copied().unwrap_or_default();
        }
    }

    pub fn geo_nodes(&self, range: TimeRange) -> Result<Vec<GeoMapNode>> {
        self.store.query_geo_nodes(range)
    }

    pub fn rules(&self) -> Vec<FirewallRule> {
        self.firewall.list_rules()
    }

    pub fn create_rule(&self, request: CreateFirewallRuleRequest) -> Result<FirewallRule> {
        let rule = self.firewall.add_rule(request)?;
        self.store.save_rule(&rule).context(NOT_SAVED)?;
        Ok(rule)
    }

    pub fn toggle_rule(&self, rule_id: &str, enabled: bool) -> Result<FirewallRule> {
        // Saving replaces the hit count, so no tick may be about to add the same hits.
        let _live = lock(&self.live);
        let rule = self.firewall.toggle_rule(rule_id, enabled)?;
        self.store.save_rule(&rule).context(NOT_SAVED)?;
        Ok(rule)
    }

    pub fn delete_rule(&self, rule_id: &str) -> Result<()> {
        self.firewall.delete_rule(rule_id)?;
        self.store.delete_rule(rule_id).context(NOT_SAVED)?;
        Ok(())
    }

    /// Returns the new rule if the answer is to be remembered.
    pub fn answer_prompt(&self, decision: AskToConnectDecision) -> Result<Option<FirewallRule>> {
        let rule = self.firewall.resolve_prompt(decision)?;
        if let Some(rule) = &rule {
            self.store.save_rule(rule).context(NOT_SAVED)?;
        }
        Ok(rule)
    }

    pub fn anomalies(&self, limit: Option<u32>) -> Result<Vec<AnomalyAlert>> {
        let limit = limit.unwrap_or(DEFAULT_ALERTS);
        self.store.list_anomalies(limit, false)
    }

    pub fn acknowledge_anomaly(&self, alert_id: &str) -> Result<()> {
        let found = self.store.acknowledge_anomaly(alert_id)?;
        ensure!(found, "alert {alert_id} not found");
        Ok(())
    }

    pub fn settings(&self) -> AegisSettings {
        lock(&self.settings).clone()
    }

    /// Applies a change to the engines and saves it. Returns the new settings.
    pub fn change_settings(
        &self,
        change: impl FnOnce(&mut AegisSettings),
    ) -> Result<AegisSettings> {
        let mut settings = lock(&self.settings);
        let mut new = settings.clone();
        change(&mut new);
        self.firewall.apply_settings(&new)?;
        self.telemetry.update_settings(new.clone());
        *settings = new.clone();
        self.store.save_settings(&new).context(NOT_SAVED)?;
        Ok(new)
    }
}

fn needs_saving(old: &ConnectionRecord, new: &ConnectionRecord) -> bool {
    let unseen = ConnectionRecord {
        last_seen_ms: old.last_seen_ms,
        ..new.clone()
    };
    unseen != *old || new.last_seen_ms - old.last_seen_ms >= HEARTBEAT_MS
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    // Every critical section here leaves consistent data behind, so poisoning is ignored.
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn log_error<T, E: std::fmt::Display>(action: &str, result: Result<T, E>) {
    if let Err(error) = result {
        tracing::error!("{action} failed: {error:#}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_types::Protocol;

    #[test]
    fn blocked_attempts_are_saved_counted_and_asked_about_once() {
        let settings = AegisSettings {
            ask_to_connect_enabled: true,
            default_outbound_action: RuleAction::Block,
            ..Default::default()
        };
        let firewall = AegisFirewall::new(FirewallConfig {
            is_elevated: false,
            enabled: true,
            ask_to_connect_enabled: true,
            default_outbound_action: RuleAction::Block,
            rules: Vec::new(),
        });
        let telemetry = WindowsTelemetryEngine::new(settings.clone(), HashMap::new());
        let store = AegisStore::open_in_memory().unwrap();
        let state = AppState::new(store, Box::new(telemetry), Arc::new(firewall), settings);

        let attempt = |local_port, remote: &str| BlockedConnection {
            exe_path: r"C:\Apps\App.exe".into(),
            protocol: Protocol::Tcp,
            direction: Direction::Outbound,
            local: ([10, 0, 0, 2], local_port).into(),
            remote: remote.parse().unwrap(),
        };
        let mut live = Live::default();
        let attempts = vec![
            attempt(50_000, "203.0.113.7:443"),
            attempt(50_001, "203.0.113.7:443"),
            attempt(50_002, "203.0.113.7:80"),
        ];
        let news = state.update_connections(&mut live, attempts);
        assert_eq!((news.len(), live.blocked), (2, 2), "a retry is no news");
        assert_eq!(
            (&*news[0].process.name, news[0].is_active),
            ("App.exe", false)
        );
        assert_eq!(state.new_prompts(&mut live).len(), 2);

        let retry = vec![attempt(50_003, "203.0.113.7:443")];
        assert!(state
            .update_connections(&mut live, retry.clone())
            .is_empty());
        let saved = state.connections(&ConnectionQuery::default()).unwrap();
        assert_eq!(saved.len(), 2);
        assert!(saved.iter().all(|c| c.action == RuleAction::Block));
        let overview = state.overview(TimeRange::Last15Min).unwrap();
        assert_eq!(overview.blocked_connections, 2);

        let long_ago = Instant::now().checked_sub(BLOCK_WINDOW).unwrap();
        live.recent_blocks
            .values_mut()
            .for_each(|at| *at = long_ago);
        assert_eq!(state.update_connections(&mut live, retry).len(), 1);
    }
}
