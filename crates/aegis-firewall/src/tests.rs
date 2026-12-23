//! Engine and Ask-to-Connect tests against a fake filter backend.

use crate::dns::TTL_MS;
use crate::engine::{FilterBackend, OpenBackend};
use crate::rules::FilterSpec;
use crate::*;
use aegis_types::{
    AegisSettings, ConnectionRecord, Direction, FirewallRuleTarget, ProcessInfo, Protocol,
    QuickRuleRequest, RuleAction,
};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const APP: &str = r"C:\Apps\App.exe";
const SESSION_ABORTED: u32 = 0x8032_0010;
const ACCESS_DENIED: u32 = 5;

/// What the fake filter engine sees; `sync_errors` and `open_errors` are consumed one per call.
#[derive(Default)]
struct Fake {
    filters: Vec<FilterSpec>,
    missing_exe: Option<String>,
    blocked: Vec<BlockedConnection>,
    sync_errors: Vec<u32>,
    open_errors: Vec<u32>,
    opened: usize,
    syncs: usize,
    /// Holds the next sync up until a message arrives.
    stall: Option<mpsc::Receiver<()>>,
}

type Shared = Arc<Mutex<Fake>>;

struct FakeBackend(Shared);

fn wfp_error(code: u32) -> FirewallError {
    FirewallError::Wfp {
        operation: "fake",
        code,
        message: String::new(),
    }
}

impl FilterBackend for FakeBackend {
    fn sync(
        &mut self,
        desired: &[FilterSpec],
    ) -> Result<BTreeMap<String, SkipReason>, FirewallError> {
        let stall = {
            let mut fake = self.0.lock().unwrap();
            fake.syncs += 1;
            fake.stall.take()
        };
        if let Some(stall) = stall {
            let _ = stall.recv_timeout(Duration::from_secs(2));
        }
        let mut fake = self.0.lock().unwrap();
        if let Some(code) = fake.sync_errors.pop() {
            return Err(wfp_error(code));
        }
        let (skipped, active) = desired
            .iter()
            .cloned()
            .partition::<Vec<_>, _>(|s| s.exe_path.is_some() && s.exe_path == fake.missing_exe);
        fake.filters = active;
        let missing = |s: FilterSpec| (s.rule_id, SkipReason::ExecutableNotFound);
        Ok(skipped.into_iter().map(missing).collect())
    }

    fn drain_blocked(&mut self) -> Vec<BlockedConnection> {
        std::mem::take(&mut self.0.lock().unwrap().blocked)
    }
}

impl Drop for FakeBackend {
    fn drop(&mut self) {
        let mut fake = self.0.lock().unwrap();
        fake.filters.clear();
        fake.blocked.clear();
    }
}

fn config(rules: Vec<FirewallRule>) -> FirewallConfig {
    FirewallConfig {
        is_elevated: true,
        enabled: true,
        ask_to_connect_enabled: true,
        default_outbound_action: RuleAction::Allow,
        rules,
    }
}

fn start_with(config: FirewallConfig, fake: Fake) -> (AegisFirewall, Shared) {
    let shared = Arc::new(Mutex::new(fake));
    let handle = shared.clone();
    let open: OpenBackend = Box::new(move || {
        let mut fake = handle.lock().unwrap();
        if let Some(code) = fake.open_errors.pop() {
            return Err(wfp_error(code));
        }
        fake.opened += 1;
        Ok(Box::new(FakeBackend(handle.clone())))
    });
    (AegisFirewall::with_backend(config, open), shared)
}

fn start() -> (AegisFirewall, Shared) {
    start_with(config(Vec::new()), Fake::default())
}

fn filters(fake: &Shared) -> usize {
    fake.lock().unwrap().filters.len()
}

fn syncs(fake: &Shared) -> usize {
    fake.lock().unwrap().syncs
}

/// Waits for the thread that applies DNS answers.
fn eventually(condition: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out");
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

/// Each rule by its id and name.
fn skipped(rules: &[(&str, &str, SkipReason)]) -> EnforcementStatus {
    let rules = rules.iter().map(|(rule_id, name, reason)| SkippedRule {
        rule_id: rule_id.to_string(),
        name: name.to_string(),
        reason: reason.clone(),
    });
    EnforcementStatus::Active {
        skipped_rules: rules.collect(),
    }
}

fn target() -> FirewallRuleTarget {
    FirewallRuleTarget {
        exe_path: None,
        remote_ip: None,
        remote_cidr: None,
        domain: None,
        remote_port: None,
        protocol: None,
        direction: Some(Direction::Outbound),
    }
}

fn app() -> FirewallRuleTarget {
    FirewallRuleTarget {
        exe_path: Some(APP.into()),
        ..target()
    }
}

fn domain(name: &str) -> FirewallRuleTarget {
    FirewallRuleTarget {
        domain: Some(name.into()),
        ..target()
    }
}

fn request(action: RuleAction, target: FirewallRuleTarget) -> CreateFirewallRuleRequest {
    CreateFirewallRuleRequest {
        name: "rule".into(),
        action,
        target,
        priority: None,
        notes: None,
        expires_at_ms: None,
    }
}

fn saved_rule(id: &str, target: FirewallRuleTarget) -> FirewallRule {
    FirewallRule {
        id: id.into(),
        name: id.into(),
        enabled: true,
        action: RuleAction::Block,
        target,
        priority: 100,
        notes: None,
        hit_count: 0,
        created_at_ms: 0,
        expires_at_ms: None,
    }
}

fn connection(ip: &str, domain: Option<&str>) -> ConnectionRecord {
    ConnectionRecord {
        id: "c".into(),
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
        remote_ip: ip.into(),
        remote_port: 443,
        domain: domain.map(Into::into),
        geo: None,
        bytes_sent: 0,
        bytes_received: 0,
        upload_bps: 0,
        download_bps: 0,
        action: RuleAction::Allow,
        first_seen_ms: 0,
        last_seen_ms: 0,
        is_active: true,
    }
}

fn answer(
    prompt_id: &str,
    action: RuleAction,
    scope: &str,
    remember: bool,
) -> AskToConnectDecision {
    AskToConnectDecision {
        prompt_id: prompt_id.into(),
        action,
        remember,
        scope: scope.into(),
    }
}

fn ips(list: &[&str]) -> Vec<IpAddr> {
    list.iter().map(|ip| ip.parse().unwrap()).collect()
}

fn firewall_error(error: anyhow::Error) -> FirewallError {
    error.downcast().unwrap()
}

/// Raises one prompt and returns its id.
fn prompt(firewall: &AegisFirewall, conn: &ConnectionRecord) -> String {
    assert_eq!(firewall.observe_connection(conn).action, RuleAction::Ask);
    firewall.pending_prompts().last().unwrap().prompt_id.clone()
}

// --- Rule management and enforcement ---

#[test]
fn rule_changes_are_applied_immediately() {
    let (firewall, fake) = start();
    let rule = firewall
        .add_rule(request(RuleAction::Block, app()))
        .unwrap();
    assert_eq!(rule.priority, 100);
    assert_eq!(filters(&fake), 2);

    assert!(!firewall.toggle_rule(&rule.id, false).unwrap().enabled);
    assert_eq!(filters(&fake), 0);
    firewall.toggle_rule(&rule.id, true).unwrap();
    assert_eq!(filters(&fake), 2);

    firewall.delete_rule(&rule.id).unwrap();
    assert_eq!(filters(&fake), 0);
    assert!(firewall.list_rules().is_empty());
}

#[test]
fn unknown_and_invalid_rules_are_structured_errors() {
    let (firewall, _) = start();
    let not_found = FirewallError::RuleNotFound("x".into());
    assert_eq!(
        firewall_error(firewall.toggle_rule("x", true).unwrap_err()),
        not_found
    );
    assert_eq!(
        firewall_error(firewall.delete_rule("x").unwrap_err()),
        not_found
    );
    let empty = FirewallRuleTarget {
        direction: None,
        ..target()
    };
    let error = firewall.add_rule(request(RuleAction::Block, empty));
    assert!(matches!(
        firewall_error(error.unwrap_err()),
        FirewallError::InvalidRule(_)
    ));
    assert!(firewall.list_rules().is_empty());
}

#[test]
fn rules_are_listed_by_precedence() {
    let (firewall, _) = start();
    for priority in [10, 300, 200] {
        let mut req = request(RuleAction::Block, app());
        req.priority = Some(priority);
        firewall.add_rule(req).unwrap();
    }
    let listed: Vec<_> = firewall.list_rules().iter().map(|r| r.priority).collect();
    assert_eq!(listed, [300, 200, 10]);
}

#[test]
fn disabling_removes_all_filters_and_enabling_restores_them() {
    let (firewall, fake) = start_with(config(vec![saved_rule("r", app())]), Fake::default());
    assert_eq!(filters(&fake), 2);

    firewall.set_enabled(false).unwrap();
    assert!(!firewall.is_enabled());
    assert_eq!(filters(&fake), 0);
    assert_eq!(firewall.enforcement_status(), EnforcementStatus::Disabled);
    let verdict = firewall.observe_connection(&connection("1.1.1.1", None));
    assert_eq!(verdict.action, RuleAction::Allow);

    firewall.set_enabled(true).unwrap();
    assert_eq!(filters(&fake), 2);
}

#[test]
fn dropping_the_firewall_removes_its_filters() {
    let (firewall, fake) = start_with(config(vec![saved_rule("r", app())]), Fake::default());
    assert_eq!(filters(&fake), 2);
    drop(firewall);
    assert_eq!(filters(&fake), 0);
}

#[test]
fn rejected_change_is_rolled_back() {
    let (firewall, fake) = start_with(config(vec![saved_rule("r", app())]), Fake::default());
    fake.lock().unwrap().sync_errors = vec![ACCESS_DENIED];

    let error = firewall.add_rule(request(RuleAction::Block, domain("a.test")));
    assert_eq!(firewall_error(error.unwrap_err()), wfp_error(ACCESS_DENIED));
    assert_eq!(firewall.list_rules().len(), 1);
    assert_eq!(filters(&fake), 2);
    let status = firewall.enforcement_status();
    assert!(matches!(status, EnforcementStatus::Active { .. }));
}

#[test]
fn lost_session_is_reopened_with_all_filters() {
    let (firewall, fake) = start_with(config(vec![saved_rule("r", app())]), Fake::default());
    fake.lock().unwrap().sync_errors = vec![SESSION_ABORTED];
    firewall.maintain().unwrap();
    assert_eq!(fake.lock().unwrap().opened, 2);
    assert_eq!(filters(&fake), 2);
}

#[test]
fn unavailable_engine_is_reported_and_retried() {
    let broken = Fake {
        open_errors: vec![ACCESS_DENIED],
        ..Fake::default()
    };
    let (firewall, fake) = start_with(config(vec![saved_rule("r", app())]), broken);
    let status = firewall.enforcement_status();
    assert!(matches!(status, EnforcementStatus::Unavailable { .. }));
    assert_eq!(firewall.list_rules().len(), 1);

    firewall.maintain().unwrap();
    assert_eq!(filters(&fake), 2);
    let status = firewall.enforcement_status();
    assert!(matches!(status, EnforcementStatus::Active { .. }));
}

#[test]
fn invalid_stored_and_missing_executables_are_reported_not_fatal() {
    let mut invalid = saved_rule(
        "invalid",
        FirewallRuleTarget {
            remote_cidr: Some("nonsense".into()),
            ..target()
        },
    );
    invalid.name = "Typo".into();
    let fake = Fake {
        missing_exe: Some(APP.to_lowercase()),
        ..Fake::default()
    };
    let rules = vec![invalid, saved_rule("missing", app())];
    let (firewall, fake) = start_with(config(rules), fake);
    let message = "invalid firewall rule: \"nonsense\" is not a CIDR range".into();
    let invalid = ("invalid", "Typo", SkipReason::Invalid { message });
    let missing = ("missing", "missing", SkipReason::ExecutableNotFound);
    assert_eq!(
        firewall.enforcement_status(),
        skipped(&[invalid.clone(), missing])
    );

    fake.lock().unwrap().missing_exe = None;
    firewall.maintain().unwrap();
    assert_eq!(firewall.enforcement_status(), skipped(&[invalid]));
    assert_eq!(filters(&fake), 2);
}

#[test]
fn expired_rules_lose_their_filters_and_are_marked_on_maintain() {
    let (firewall, fake) = start();
    let end = now_ms() + 60_000;
    let mut req = request(RuleAction::Block, app());
    req.expires_at_ms = Some(end);
    let rule = firewall.add_rule(req).unwrap();
    firewall.maintain_at(end - 1).unwrap();
    assert_eq!(filters(&fake), 2);
    assert_eq!(firewall.enforcement_status(), skipped(&[]));

    firewall.maintain_at(end).unwrap();
    assert_eq!(filters(&fake), 0);
    let expired = skipped(&[(&rule.id, "rule", SkipReason::Expired)]);
    assert_eq!(firewall.enforcement_status(), expired);
    // It can still be looked at, extended or deleted.
    assert_eq!(firewall.list_rules(), std::slice::from_ref(&rule));
    firewall.delete_rule(&rule.id).unwrap();
    assert_eq!(firewall.enforcement_status(), skipped(&[]));
}

#[test]
fn expired_rules_that_are_switched_off_are_not_reported() {
    let mut rule = saved_rule("r", app());
    rule.expires_at_ms = Some(1);
    let (firewall, _) = start_with(config(vec![rule]), Fake::default());
    let expired = skipped(&[("r", "r", SkipReason::Expired)]);
    assert_eq!(firewall.enforcement_status(), expired);
    firewall.toggle_rule("r", false).unwrap();
    assert_eq!(firewall.enforcement_status(), skipped(&[]));
}

#[test]
fn non_elevated_mode_manages_and_evaluates_without_touching_wfp() {
    let dry_run = FirewallConfig {
        is_elevated: false,
        ..config(vec![saved_rule("r", app())])
    };
    let (firewall, fake) = start_with(dry_run, Fake::default());
    assert_eq!(
        firewall.enforcement_status(),
        EnforcementStatus::NotElevated
    );

    let verdict = firewall.observe_connection(&connection("1.1.1.1", None));
    assert_eq!(verdict.action, RuleAction::Block);
    assert_eq!(verdict.rule_id.as_deref(), Some("r"));
    assert_eq!(firewall.list_rules()[0].hit_count, 1);

    firewall
        .add_rule(request(RuleAction::Block, domain("a.test")))
        .unwrap();
    firewall
        .on_dns_resolved("a.test", &ips(&["1.1.1.1"]))
        .unwrap();
    firewall.set_enabled(false).unwrap();
    firewall.set_enabled(true).unwrap();
    firewall.maintain().unwrap();
    assert_eq!(fake.lock().unwrap().opened, 0);
}

// --- Default outbound policy ---

fn settings(ask: bool, default: RuleAction) -> AegisSettings {
    AegisSettings {
        ask_to_connect_enabled: ask,
        default_outbound_action: default,
        ..Default::default()
    }
}

#[test]
fn default_block_stops_what_no_rule_allows() {
    let (firewall, fake) = start();
    let block = settings(false, RuleAction::Block);
    firewall.apply_settings(&block).unwrap();
    assert_eq!(filters(&fake), crate::rules::default_block().len());

    let conn = connection("1.1.1.1", None);
    let verdict = firewall.observe_connection(&conn);
    assert_eq!((verdict.action, verdict.rule_id), (RuleAction::Block, None));
    assert!(firewall.pending_prompts().is_empty());
    let mut inbound = conn.clone();
    inbound.direction = Direction::Inbound;
    assert_eq!(firewall.verdict(&inbound).action, RuleAction::Allow);
    let mut own = conn.clone();
    own.remote_ip = own.local_ip.clone();
    assert_eq!(firewall.verdict(&own).action, RuleAction::Allow);

    let mut allow = request(RuleAction::Allow, app());
    allow.priority = Some(0);
    firewall.add_rule(allow).unwrap();
    assert_eq!(firewall.verdict(&conn).action, RuleAction::Allow);

    let off = settings(false, RuleAction::Allow);
    firewall.apply_settings(&off).unwrap();
    assert_eq!(filters(&fake), 2, "only the rule is left");
}

#[test]
fn default_block_with_ask_to_connect_blocks_until_answered() {
    let (firewall, _) = start();
    let block = settings(true, RuleAction::Block);
    firewall.apply_settings(&block).unwrap();
    let conn = connection("1.1.1.1", None);
    assert_eq!(firewall.observe_connection(&conn).action, RuleAction::Block);
    let id = firewall.pending_prompts()[0].prompt_id.clone();
    firewall
        .resolve_prompt(answer(&id, RuleAction::Allow, "app", false))
        .unwrap();
    assert_eq!(firewall.verdict(&conn).action, RuleAction::Allow);
}

#[test]
fn default_ask_prompts_without_ask_to_connect() {
    let (firewall, _) = start();
    let ask = settings(false, RuleAction::Ask);
    firewall.apply_settings(&ask).unwrap();
    prompt(&firewall, &connection("1.1.1.1", None));
    let allow = settings(false, RuleAction::Allow);
    firewall.apply_settings(&allow).unwrap();
    assert!(firewall.pending_prompts().is_empty(), "nothing to ask");
}

#[test]
fn rejected_settings_are_rolled_back() {
    let (firewall, fake) = start();
    fake.lock().unwrap().sync_errors = vec![ACCESS_DENIED];
    let block = settings(false, RuleAction::Block);
    let result = firewall.apply_settings(&block);
    assert_eq!(result, Err(wfp_error(ACCESS_DENIED)));
    let verdict = firewall.verdict(&connection("1.1.1.1", None));
    assert_eq!(verdict.action, RuleAction::Ask, "the old settings apply");
}

#[test]
fn blocked_connections_are_handed_over_once() {
    let (firewall, fake) = start();
    let blocked = BlockedConnection {
        exe_path: "System".into(),
        protocol: Protocol::Tcp,
        direction: Direction::Outbound,
        local: "10.0.0.2:50000".parse().unwrap(),
        remote: "203.0.113.7:443".parse().unwrap(),
    };
    fake.lock().unwrap().blocked = vec![blocked.clone()];
    assert_eq!(firewall.drain_blocked(), [blocked]);
    assert!(firewall.drain_blocked().is_empty());
}

#[test]
fn blocked_connections_survive_the_end_of_their_session() {
    let (firewall, fake) = start();
    let blocked = BlockedConnection {
        exe_path: "System".into(),
        protocol: Protocol::Tcp,
        direction: Direction::Outbound,
        local: "10.0.0.2:50000".parse().unwrap(),
        remote: "203.0.113.7:443".parse().unwrap(),
    };
    fake.lock().unwrap().blocked = vec![blocked.clone()];
    fake.lock().unwrap().sync_errors = vec![SESSION_ABORTED];
    firewall.maintain().unwrap();
    let kept = firewall.drain_blocked();
    assert_eq!(kept, std::slice::from_ref(&blocked), "lost session");

    fake.lock().unwrap().blocked = vec![blocked.clone()];
    firewall.set_enabled(false).unwrap();
    assert_eq!(firewall.drain_blocked(), [blocked], "switched off");
    assert!(firewall.drain_blocked().is_empty());
}

// --- Dynamic domain expansion ---

#[test]
fn dns_answers_extend_domain_rules() {
    let (firewall, fake) = start();
    firewall
        .add_rule(request(RuleAction::Block, domain("ads.test")))
        .unwrap();
    assert_eq!(filters(&fake), 0);

    firewall
        .on_dns_resolved("ADS.test.", &ips(&["1.1.1.1", "2001:db8::1"]))
        .unwrap();
    // IPv4 addresses take one filter per family.
    eventually(|| filters(&fake) == 3);
    firewall
        .on_dns_resolved("ads.test", &ips(&["1.1.1.2"]))
        .unwrap();
    eventually(|| filters(&fake) == 5);
}

#[test]
fn dns_answers_never_wait_for_the_filter_engine() {
    let (firewall, fake) = start();
    firewall
        .add_rule(request(RuleAction::Block, domain("ads.test")))
        .unwrap();
    let before = syncs(&fake);
    let (release, stall) = mpsc::channel();
    fake.lock().unwrap().stall = Some(stall);
    let resolve = |ip| firewall.on_dns_resolved("ads.test", &ips(&[ip])).unwrap();

    resolve("2001:db8::1");
    eventually(|| syncs(&fake) == before + 1);
    // The engine is locked now, until the transaction completes.
    for ip in ["2001:db8::2", "2001:db8::3", "2001:db8::4"] {
        resolve(ip);
    }
    assert_eq!(filters(&fake), 0, "the caller waited for the transaction");

    release.send(()).unwrap();
    eventually(|| filters(&fake) == 4);
    assert_eq!(syncs(&fake), before + 2, "queued answers share a sync");
}

#[test]
fn expired_dns_answers_lose_their_filters_on_maintain() {
    let (firewall, fake) = start();
    firewall
        .add_rule(request(RuleAction::Block, domain("ads.test")))
        .unwrap();
    let answer = ips(&["2001:db8::1"]);
    let verdict = || firewall.verdict(&connection("2001:db8::1", None)).action;
    firewall.on_dns_resolved("ads.test", &answer).unwrap();
    eventually(|| filters(&fake) == 1);
    let resolved = now_ms();
    firewall.maintain_at(resolved + TTL_MS / 2).unwrap();
    assert_eq!((filters(&fake), verdict()), (1, RuleAction::Block));

    firewall.maintain_at(resolved + TTL_MS).unwrap();
    assert_eq!((filters(&fake), verdict()), (0, RuleAction::Ask));

    firewall.on_dns_resolved("ads.test", &answer).unwrap();
    eventually(|| filters(&fake) == 1);
}

#[test]
fn dns_answers_seen_before_the_rule_are_used() {
    let (firewall, fake) = start();
    firewall
        .on_dns_resolved("ads.test", &ips(&["1.1.1.1"]))
        .unwrap();
    firewall
        .add_rule(request(RuleAction::Block, domain("ads.test")))
        .unwrap();
    eventually(|| filters(&fake) == 2);
}

#[test]
fn irrelevant_dns_answers_do_not_touch_wfp() {
    let (firewall, fake) = start();
    firewall
        .add_rule(request(RuleAction::Block, domain("ads.test")))
        .unwrap();
    let answer = ips(&["1.1.1.1"]);
    firewall.on_dns_resolved("ads.test", &answer).unwrap();
    eventually(|| filters(&fake) == 2);
    let before = syncs(&fake);

    firewall.on_dns_resolved("ads.test", &answer).unwrap();
    firewall.on_dns_resolved("other.test", &answer).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    assert_eq!(syncs(&fake), before);
    assert!(firewall.on_dns_resolved("not a name", &answer).is_err());
}

// --- Ask-to-Connect ---

#[test]
fn unknown_app_prompts_once_per_endpoint() {
    let (firewall, _) = start();
    let mut events = firewall.subscribe_prompts();
    let cdn = connection("1.1.1.1", Some("cdn.test"));
    prompt(&firewall, &cdn);
    prompt(&firewall, &cdn);
    prompt(&firewall, &connection("1.1.1.2", Some("cdn.test")));
    assert_eq!(firewall.pending_prompts().len(), 1);

    prompt(&firewall, &connection("2.2.2.2", None));
    let mut other_port = cdn.clone();
    other_port.remote_port = 80;
    prompt(&firewall, &other_port);

    let emitted: Vec<_> = std::iter::from_fn(|| events.try_recv().ok()).collect();
    assert_eq!(emitted, firewall.pending_prompts());
    assert_eq!(emitted.len(), 3);
}

#[test]
fn no_prompt_without_need() {
    let (firewall, _) = start();
    let conn = connection("1.1.1.1", None);

    let mut inbound = conn.clone();
    inbound.direction = Direction::Inbound;
    let verdict = firewall.observe_connection(&inbound);
    assert_eq!(verdict.action, RuleAction::Allow);

    for own in ["127.0.0.1", "::1", "0.0.0.0", "::ffff:127.0.0.1"] {
        let verdict = firewall.observe_connection(&connection(own, None));
        assert_eq!(verdict.action, RuleAction::Allow, "{own}");
    }

    let mut unidentified = conn.clone();
    unidentified.process.exe_path.clear();
    firewall.observe_connection(&unidentified);
    assert!(firewall.pending_prompts().is_empty());

    let off = settings(false, RuleAction::Allow);
    firewall.apply_settings(&off).unwrap();
    let verdict = firewall.observe_connection(&conn);
    assert_eq!(verdict.action, RuleAction::Allow);

    let on = settings(true, RuleAction::Allow);
    firewall.apply_settings(&on).unwrap();
    firewall
        .add_rule(request(RuleAction::Allow, app()))
        .unwrap();
    let verdict = firewall.observe_connection(&conn);
    assert_eq!(verdict.action, RuleAction::Allow);
    assert!(firewall.pending_prompts().is_empty());
}

#[test]
fn verdict_follows_the_policy_without_side_effects() {
    let (firewall, _) = start();
    let conn = connection("1.1.1.1", None);
    assert_eq!(firewall.verdict(&conn).action, RuleAction::Ask);
    assert!(firewall.pending_prompts().is_empty());

    let rule = firewall
        .add_rule(request(RuleAction::Block, app()))
        .unwrap();
    let verdict = firewall.verdict(&conn);
    assert_eq!(
        (verdict.action, verdict.rule_id),
        (RuleAction::Block, Some(rule.id))
    );
    assert_eq!(firewall.list_rules()[0].hit_count, 0);
}

#[test]
fn queue_is_bounded() {
    let (firewall, _) = start();
    for n in 0..150 {
        firewall.observe_connection(&connection(&format!("10.0.0.{n}"), None));
    }
    assert_eq!(firewall.pending_prompts().len(), 100);
}

#[test]
fn remembered_app_answer_creates_a_listed_rule_and_clears_the_queue() {
    let (firewall, fake) = start();
    let conn = connection("1.1.1.1", None);
    let id = prompt(&firewall, &conn);
    prompt(&firewall, &connection("2.2.2.2", None));

    let rule = firewall
        .resolve_prompt(answer(&id, RuleAction::Block, "app", true))
        .unwrap()
        .unwrap();
    assert_eq!(rule.target, app());
    assert_eq!(firewall.list_rules(), std::slice::from_ref(&rule));
    assert_eq!(filters(&fake), 2);
    assert!(firewall.pending_prompts().is_empty());

    let verdict = firewall.observe_connection(&conn);
    assert_eq!(verdict.action, RuleAction::Block);
    assert_eq!(verdict.rule_id, Some(rule.id));
}

#[test]
fn session_answer_is_enforced_but_neither_returned_nor_listed() {
    let (firewall, fake) = start();
    let conn = connection("1.1.1.1", None);
    let id = prompt(&firewall, &conn);
    let rule = firewall
        .resolve_prompt(answer(&id, RuleAction::Block, "app", false))
        .unwrap();
    assert_eq!(rule, None);
    assert!(firewall.list_rules().is_empty());
    assert_eq!(filters(&fake), 2);
    let verdict = firewall.observe_connection(&conn);
    assert_eq!(verdict.action, RuleAction::Block);
    let session_id = verdict.rule_id.unwrap();
    assert!(firewall.delete_rule(&session_id).is_err());
}

#[test]
fn endpoint_answer_covers_only_that_endpoint_and_is_effective_at_once() {
    let (firewall, fake) = start();
    let conn = connection("1.1.1.1", Some("api.test"));
    let id = prompt(&firewall, &conn);
    prompt(&firewall, &connection("2.2.2.2", None));

    let rule = firewall
        .resolve_prompt(answer(&id, RuleAction::Block, "endpoint", true))
        .unwrap()
        .unwrap();
    assert_eq!(rule.target.domain.as_deref(), Some("api.test"));
    assert_eq!(rule.target.remote_ip, None);
    assert_eq!(rule.target.remote_port, Some(443));
    assert_eq!(rule.target.protocol, Some(Protocol::Tcp));
    // No DNS answer was observed, yet the prompted address is filtered, once per family.
    assert_eq!(filters(&fake), 2);
    assert_eq!(firewall.pending_prompts().len(), 1);

    let elsewhere = firewall.observe_connection(&connection("3.3.3.3", None));
    assert_eq!(elsewhere.action, RuleAction::Ask);
}

#[test]
fn endpoint_answer_without_domain_uses_the_address() {
    let (firewall, _) = start();
    let mut ping = connection("1.1.1.1", None);
    ping.protocol = Protocol::Icmp;
    ping.remote_port = 8;
    let id = prompt(&firewall, &ping);
    let rule = firewall
        .resolve_prompt(answer(&id, RuleAction::Allow, "endpoint", true))
        .unwrap()
        .unwrap();
    assert_eq!(rule.target.remote_ip.as_deref(), Some("1.1.1.1"));
    assert_eq!(rule.target.remote_port, None);
    let verdict = firewall.observe_connection(&ping);
    assert_eq!(verdict.action, RuleAction::Allow);
}

#[test]
fn answering_ask_dismisses_until_the_next_connection() {
    let (firewall, _) = start();
    let conn = connection("1.1.1.1", None);
    let id = prompt(&firewall, &conn);
    let rule = firewall
        .resolve_prompt(answer(&id, RuleAction::Ask, "app", true))
        .unwrap();
    assert_eq!(rule, None);
    assert!(firewall.pending_prompts().is_empty());
    assert_ne!(prompt(&firewall, &conn), id);
}

#[test]
fn prompts_can_be_answered_only_once() {
    let (firewall, _) = start();
    let id = prompt(&firewall, &connection("1.1.1.1", None));
    let decision = answer(&id, RuleAction::Allow, "app", true);
    firewall.resolve_prompt(decision.clone()).unwrap();
    assert_eq!(
        firewall_error(firewall.resolve_prompt(decision).unwrap_err()),
        FirewallError::PromptNotFound(id)
    );
    assert_eq!(firewall.list_rules().len(), 1);
}

#[test]
fn failed_answers_keep_the_prompt_pending() {
    let (firewall, fake) = start();
    let id = prompt(&firewall, &connection("1.1.1.1", None));

    let error = firewall.resolve_prompt(answer(&id, RuleAction::Allow, "galaxy", true));
    assert_eq!(
        firewall_error(error.unwrap_err()),
        FirewallError::InvalidScope("galaxy".into())
    );

    fake.lock().unwrap().sync_errors = vec![ACCESS_DENIED];
    let decision = answer(&id, RuleAction::Block, "app", true);
    assert!(firewall.resolve_prompt(decision.clone()).is_err());
    assert!(firewall.list_rules().is_empty());
    assert_eq!(firewall.pending_prompts().len(), 1);

    assert!(firewall.resolve_prompt(decision).unwrap().is_some());
    assert!(firewall.pending_prompts().is_empty());
}

#[test]
fn answers_override_the_ask_rule_that_raised_the_prompt() {
    let (firewall, _) = start();
    let off = settings(false, RuleAction::Allow);
    firewall.apply_settings(&off).unwrap();
    let mut ask = request(RuleAction::Ask, app());
    ask.priority = Some(u16::MAX);
    firewall.add_rule(ask).unwrap();

    let conn = connection("1.1.1.1", None);
    let id = prompt(&firewall, &conn);
    firewall
        .resolve_prompt(answer(&id, RuleAction::Allow, "app", false))
        .unwrap();
    let verdict = firewall.observe_connection(&conn);
    assert_eq!(verdict.action, RuleAction::Allow);
}

#[test]
fn new_rules_and_disabling_settle_pending_prompts() {
    let (firewall, _) = start();
    prompt(&firewall, &connection("1.1.1.1", None));
    prompt(&firewall, &connection("2.2.2.2", None));
    firewall
        .add_rule(request(
            RuleAction::Allow,
            FirewallRuleTarget {
                remote_ip: Some("1.1.1.1".into()),
                ..target()
            },
        ))
        .unwrap();
    assert_eq!(firewall.pending_prompts().len(), 1);

    firewall.set_enabled(false).unwrap();
    assert!(firewall.pending_prompts().is_empty());
}

#[test]
fn a_checkpoint_brings_back_rules_and_prompts() {
    let (firewall, fake) = start();
    let kept = firewall
        .add_rule(request(RuleAction::Block, domain("a.test")))
        .unwrap();
    let id = prompt(&firewall, &connection("203.0.113.7", None));
    let before = firewall.checkpoint();

    firewall.delete_rule(&kept.id).unwrap();
    firewall
        .resolve_prompt(answer(&id, RuleAction::Block, "app", true))
        .unwrap();
    assert_eq!((filters(&fake), firewall.pending_prompts().len()), (2, 0));

    firewall.restore(before).unwrap();
    assert_eq!(firewall.list_rules(), [kept]);
    assert_eq!((filters(&fake), firewall.pending_prompts().len()), (0, 1));
    firewall
        .resolve_prompt(answer(&id, RuleAction::Allow, "app", true))
        .expect("the prompt can be answered again");
}

// --- Quick rules ---

const PEER: &str = "203.0.113.7";

/// Decides about the app, the address, or the app's traffic to it.
fn quick(firewall: &AegisFirewall, action: RuleAction, app: bool, ip: bool) -> FirewallRule {
    let request = QuickRuleRequest {
        action,
        exe_path: app.then(|| APP.into()),
        remote_ip: ip.then(|| PEER.into()),
    };
    firewall.apply_quick_rule(request).unwrap()
}

/// What happens to the app's connections to `PEER` and to another address.
fn verdicts(firewall: &AegisFirewall) -> [RuleAction; 2] {
    [PEER, "198.51.100.1"].map(|ip| firewall.verdict(&connection(ip, None)).action)
}

fn enabled(firewall: &AegisFirewall) -> Vec<FirewallRule> {
    let mut rules = firewall.list_rules();
    rules.retain(|rule| rule.enabled);
    rules
}

use RuleAction::{Allow, Ask, Block};

#[test]
fn quick_rules_switch_back_and_forth_without_piling_up() {
    for (app, ip) in [(true, false), (false, true), (true, true)] {
        let (firewall, _) = start();
        for _ in 0..3 {
            for action in [Block, Allow, Allow] {
                let rule = quick(&firewall, action, app, ip);
                assert_eq!(verdicts(&firewall)[0], action, "app {app}, ip {ip}");
                assert_eq!(enabled(&firewall), [rule]);
            }
        }
        assert_eq!(firewall.list_rules().len(), 2, "one per action");
        assert!(firewall.list_rules().iter().all(|r| r.priority == 100));
    }
}

#[test]
fn quick_rules_are_named_like_answers() {
    let (firewall, _) = start();
    let name = |app, ip| quick(&firewall, Block, app, ip).name;
    assert_eq!(name(true, false), "Block App.exe");
    assert_eq!(name(false, true), "Block 203.0.113.7");
    assert_eq!(name(true, true), "Block App.exe · 203.0.113.7");
}

#[test]
fn quick_allow_switches_off_every_block_of_the_same_scope() {
    let (firewall, _) = start();
    // As the rule dialog creates it: both directions, with a high priority.
    let mut both_ways = request(Block, app());
    both_ways.target.direction = None;
    both_ways.priority = Some(900);
    let both_ways = firewall.add_rule(both_ways).unwrap();
    let mut inbound = request(Block, app());
    inbound.target.direction = Some(Direction::Inbound);
    let inbound = firewall.add_rule(inbound).unwrap();

    let allow = quick(&firewall, Allow, true, false);
    assert_eq!(verdicts(&firewall), [Allow, Allow]);
    let on: Vec<_> = enabled(&firewall).into_iter().map(|r| r.id).collect();
    assert_eq!(
        on,
        [inbound.id, allow.id],
        "inbound traffic is not concerned"
    );

    let block = quick(&firewall, Block, true, false);
    assert_eq!(block.id, both_ways.id, "switched on again, not duplicated");
    assert_eq!(verdicts(&firewall), [Block, Block]);
}

#[test]
fn quick_allow_overrides_an_earlier_endpoint_answer() {
    for remember in [true, false] {
        let (firewall, _) = start();
        let id = prompt(&firewall, &connection(PEER, None));
        firewall
            .resolve_prompt(answer(&id, Block, "endpoint", remember))
            .unwrap();
        assert_eq!(verdicts(&firewall), [Block, Ask]);
        quick(&firewall, Allow, true, true);
        assert_eq!(verdicts(&firewall), [Allow, Ask], "remember: {remember}");
    }
}

#[test]
fn quick_allow_is_an_exception_from_broader_rules() {
    let mut wide = request(Block, target());
    wide.target.remote_cidr = Some("203.0.113.0/24".into());
    wide.priority = Some(500);
    let mut ask = request(Ask, app());
    ask.priority = Some(500);
    for (broader, elsewhere) in [
        (request(Block, app()), Block),
        (ask, Ask),
        (wide, Ask),
        (request(Block, domain("ads.test")), Ask),
    ] {
        let (firewall, _) = start();
        firewall.on_dns_resolved("ads.test", &ips(&[PEER])).unwrap();
        let broader = firewall.add_rule(broader).unwrap();
        eventually(|| verdicts(&firewall)[0] == broader.action);
        let allow = quick(&firewall, Allow, true, true);
        assert_eq!(verdicts(&firewall), [Allow, elsewhere], "{broader:?}");
        assert_eq!(allow.priority, broader.priority + 1);
        assert_eq!(enabled(&firewall).len(), 2, "the broader rule stays");
    }
}

#[test]
fn quick_allow_of_a_program_keeps_its_narrower_blocks() {
    let (firewall, _) = start();
    quick(&firewall, Block, true, true);
    quick(&firewall, Allow, true, false);
    assert_eq!(verdicts(&firewall), [Block, Allow]);
}

#[test]
fn quick_block_leaves_no_way_around_it() {
    let (firewall, _) = start();
    quick(&firewall, Block, true, false);
    let exception = quick(&firewall, Allow, true, true);
    assert_eq!(verdicts(&firewall), [Allow, Block]);
    quick(&firewall, Block, true, false);
    assert_eq!(verdicts(&firewall), [Block, Block]);
    assert_eq!(quick(&firewall, Allow, true, true).id, exception.id);
    assert_eq!(verdicts(&firewall), [Allow, Block]);
}

#[test]
fn quick_rules_need_a_target_and_a_decision() {
    let (firewall, _) = start();
    let request = |action, exe: Option<&str>, ip: Option<&str>| QuickRuleRequest {
        action,
        exe_path: exe.map(Into::into),
        remote_ip: ip.map(Into::into),
    };
    for invalid in [
        request(Block, None, None),
        request(Block, Some(" "), Some("")),
        request(Block, None, Some("203.0.113.0/24")),
        request(Ask, Some(APP), None),
    ] {
        let error = firewall.apply_quick_rule(invalid.clone()).unwrap_err();
        assert!(
            matches!(error, FirewallError::InvalidRule(_)),
            "{invalid:?}"
        );
    }
    // Nothing can outrank this one, which must not go unnoticed.
    let mut top = self::request(Block, app());
    top.priority = Some(u16::MAX);
    firewall.add_rule(top).unwrap();
    let error = firewall
        .apply_quick_rule(request(Allow, Some(APP), Some(PEER)))
        .unwrap_err();
    assert!(matches!(error, FirewallError::InvalidRule(_)));
    assert_eq!(firewall.list_rules().len(), 1);
}

#[test]
fn a_rejected_quick_rule_changes_nothing() {
    let (firewall, fake) = start();
    let block = quick(&firewall, Block, true, false);
    fake.lock().unwrap().sync_errors = vec![ACCESS_DENIED];
    let request = QuickRuleRequest {
        action: Allow,
        exe_path: Some(APP.into()),
        remote_ip: None,
    };
    firewall.apply_quick_rule(request).unwrap_err();
    assert_eq!(firewall.list_rules(), [block]);
    assert_eq!(verdicts(&firewall), [Block, Block]);
}
