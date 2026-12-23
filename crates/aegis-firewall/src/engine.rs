//! The firewall controller: owns rules, prompts and the WFP session.

use crate::ask_queue::{decision_target, AskQueue};
use crate::dns::DomainIndex;
use crate::error::FirewallError;
use crate::rules::{
    add_quick_rule, compile, default_block, evaluate, is_essential, normalize_domain, FilterSpec,
    Flow, StoredRule,
};
use crate::FirewallEngine;
use aegis_types::{
    AegisSettings, AskToConnectDecision, AskToConnectPrompt, ConnectionRecord,
    CreateFirewallRuleRequest, Direction, FirewallRule, FirewallRuleTarget, Protocol,
    QuickRuleRequest, RuleAction,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use tokio::sync::broadcast;

const DEFAULT_PRIORITY: u16 = 100;

/// Where compiled filters go. WFP in production, a fake in tests.
pub(crate) trait FilterBackend: Send {
    /// Atomically replaces the active filters with `desired`; on error the previous set stays.
    /// Returns the ids of rules that had to be left out.
    fn sync(
        &mut self,
        desired: &[FilterSpec],
    ) -> Result<BTreeMap<String, SkipReason>, FirewallError>;

    /// Connections the active filters have blocked since the previous call, with the device path
    /// of the program in `exe_path`.
    fn drain_blocked(&mut self) -> Vec<BlockedConnection>;
}

pub(crate) type OpenBackend =
    Box<dyn Fn() -> Result<Box<dyn FilterBackend>, FirewallError> + Send + Sync + 'static>;

/// Startup state, normally loaded from `aegis-storage`.
#[derive(Debug, Clone)]
pub struct FirewallConfig {
    /// Without elevation rules are managed and evaluated but not enforced.
    pub is_elevated: bool,
    pub enabled: bool,
    pub ask_to_connect_enabled: bool,
    /// Applies to outbound connections without a matching rule.
    pub default_outbound_action: RuleAction,
    pub rules: Vec<FirewallRule>,
}

/// Whether the rules are really being enforced, and why not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(
    tag = "state",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum EnforcementStatus {
    /// Enforced through WFP, except for the listed rules.
    Active { skipped_rules: Vec<SkippedRule> },
    /// Turned off by the user.
    Disabled,
    /// Dry run: restart as Administrator to enforce rules.
    NotElevated,
    /// Elevated, but WFP could not be used. [`AegisFirewall::maintain`] retries.
    Unavailable { reason: String },
}

/// A rule that is switched on but has no effect.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SkippedRule {
    pub rule_id: String,
    pub name: String,
    pub reason: SkipReason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum SkipReason {
    /// The stored definition does not pass validation.
    Invalid { message: String },
    /// Its end has passed. The rule stays listed until it is deleted.
    Expired,
    /// [`AegisFirewall::maintain`] applies the rule once the executable exists.
    ExecutableNotFound,
    /// Windows cannot identify the executable, e.g. for lack of access. Retried as well.
    ExecutableUnavailable { message: String },
}

impl fmt::Display for SkipReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Invalid { message } => f.write_str(message),
            Self::Expired => f.write_str("the rule has expired"),
            Self::ExecutableNotFound => f.write_str("the program does not exist"),
            Self::ExecutableUnavailable { message } => {
                write!(f, "Windows cannot identify the program: {message}")
            }
        }
    }
}

/// The policy's answer for one connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Verdict {
    /// `Ask` raises a prompt unless the executable is unknown or the queue is full; the
    /// connection itself is not held back.
    pub action: RuleAction,
    /// The deciding rule, or `None` if the default policy decided.
    pub rule_id: Option<String>,
}

/// A connection attempt that an AegisNet filter stopped.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BlockedConnection {
    /// A bare name such as "System" for the kernel, empty if Windows did not tell.
    pub exe_path: String,
    pub protocol: Protocol,
    pub direction: Direction,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

#[derive(Clone)]
struct Policy {
    enabled: bool,
    ask_enabled: bool,
    default_outbound: RuleAction,
    rules: Vec<StoredRule>,
}

struct State {
    policy: Policy,
    dns: DomainIndex,
    queue: AskQueue,
    backend: Option<Box<dyn FilterBackend>>,
    /// Blocked connections collected from sessions that have ended since.
    blocked: Vec<BlockedConnection>,
    /// Why the current policy is not enforced although it should be.
    problem: Option<String>,
    /// Stored rules that failed validation at startup.
    invalid: Vec<SkippedRule>,
    /// Rules without effect as of the last sync.
    skipped: BTreeMap<String, SkipReason>,
}

/// Rules and open prompts at one point in time, see [`AegisFirewall::checkpoint`].
pub struct Checkpoint {
    rules: Vec<StoredRule>,
    prompts: Vec<AskToConnectPrompt>,
}

struct Decision {
    verdict: Verdict,
    /// Index of the deciding rule.
    rule: Option<usize>,
    /// Whether the user is to be asked. With a default policy of "block" the connection stays
    /// blocked until the answer.
    ask: bool,
}

impl Policy {
    fn decide(&self, flow: &Flow, dns: &DomainIndex, now: i64) -> Decision {
        let rule = if self.enabled {
            evaluate(&self.rules, flow, dns, now)
        } else {
            None
        };
        let (action, ask) = match rule {
            Some(index) => {
                let action = self.rules[index].rule.action;
                (action, action == RuleAction::Ask)
            }
            None if !self.enabled || !flow.leaves_machine() => (RuleAction::Allow, false),
            None => match self.default_outbound {
                RuleAction::Block if is_essential(flow) => (RuleAction::Allow, false),
                RuleAction::Block => (RuleAction::Block, self.ask_enabled),
                RuleAction::Allow if !self.ask_enabled => (RuleAction::Allow, false),
                RuleAction::Allow | RuleAction::Ask => (RuleAction::Ask, true),
            },
        };
        let rule_id = rule.map(|index| self.rules[index].rule.id.clone());
        Decision {
            verdict: Verdict { action, rule_id },
            rule,
            ask,
        }
    }
}

impl State {
    /// Drops prompts that the policy would not raise any more.
    fn settle_prompts(&mut self, now: i64) {
        let Self {
            policy, dns, queue, ..
        } = self;
        queue.retain(|prompt| policy.decide(&prompt.into(), dns, now).ask);
    }

    /// Ends the session, which removes its filters and, unlike deleting them, cannot fail.
    fn close_backend(&mut self) {
        if let Some(mut backend) = self.backend.take() {
            self.blocked.extend(backend.drain_blocked());
        }
    }
}

/// A normalized domain and the addresses it resolved to.
type DnsAnswer = (String, Vec<IpAddr>);

/// What callers and the DNS worker have in common.
struct Shared {
    is_elevated: bool,
    open_backend: OpenBackend,
    state: Mutex<State>,
}

/// User-mode WFP firewall. Dropping it ends enforcement and removes all of its filters.
///
/// Calls block on the Windows filter engine for a few milliseconds; from async code use
/// `spawn_blocking`. Only [`Self::on_dns_resolved`] never waits.
pub struct AegisFirewall {
    shared: Arc<Shared>,
    /// Like the worker, `None` only during `drop`.
    dns_answers: Option<Sender<DnsAnswer>>,
    dns_worker: Option<JoinHandle<()>>,
}

impl Drop for AegisFirewall {
    fn drop(&mut self) {
        // Closing the channel ends the worker. It shares the WFP session, so without waiting for
        // it the filters could outlive the firewall.
        self.dns_answers = None;
        if let Some(worker) = self.dns_worker.take() {
            let _ = worker.join();
        }
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[cfg(windows)]
fn open_wfp() -> Result<Box<dyn FilterBackend>, FirewallError> {
    Ok(Box::new(crate::wfp::WfpSession::open()?))
}

#[cfg(not(windows))]
fn open_wfp() -> Result<Box<dyn FilterBackend>, FirewallError> {
    Err(FirewallError::Unsupported)
}

impl AegisFirewall {
    /// Starts the firewall. Never fails: check [`Self::enforcement_status`] for problems.
    pub fn new(config: FirewallConfig) -> Self {
        Self::with_backend(config, Box::new(open_wfp))
    }

    pub(crate) fn with_backend(config: FirewallConfig, open_backend: OpenBackend) -> Self {
        let mut invalid = Vec::new();
        let mut rules = Vec::new();
        for rule in config.rules {
            let (rule_id, name) = (rule.id.clone(), rule.name.clone());
            match StoredRule::new(rule, false) {
                Ok(rule) => rules.push(rule),
                Err(error) => {
                    tracing::error!(%rule_id, %error, "ignoring stored firewall rule");
                    let message = error.to_string();
                    invalid.push(SkippedRule {
                        rule_id,
                        name,
                        reason: SkipReason::Invalid { message },
                    });
                }
            }
        }
        let shared = Arc::new(Shared {
            is_elevated: config.is_elevated,
            open_backend,
            state: Mutex::new(State {
                policy: Policy {
                    enabled: config.enabled,
                    ask_enabled: config.ask_to_connect_enabled,
                    default_outbound: config.default_outbound_action,
                    rules,
                },
                dns: DomainIndex::default(),
                queue: AskQueue::new(),
                backend: None,
                blocked: Vec::new(),
                problem: None,
                invalid,
                skipped: BTreeMap::new(),
            }),
        });
        if !config.is_elevated {
            tracing::warn!("not elevated: firewall rules are evaluated but not enforced");
        }
        if let Err(error) = shared.sync(&mut shared.lock(), now_ms()) {
            tracing::error!(%error, "applying the stored firewall rules failed");
        }
        let (dns_answers, received) = channel();
        let worker = Arc::clone(&shared);
        Self {
            shared,
            dns_answers: Some(dns_answers),
            dns_worker: Some(std::thread::spawn(move || {
                worker.apply_dns_answers(&received)
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.shared.lock()
    }
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update either completes or is rolled back, so a poisoned state is still valid.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Brings WFP in line with the policy. A filter engine that cannot be opened only sets
    /// `problem`; rejected filters are an error and leave the previous filters active.
    fn sync(&self, state: &mut State, now: i64) -> Result<(), FirewallError> {
        state.problem = None;
        state.dns.expire(now);
        if !self.is_elevated {
            return Ok(());
        }
        if !state.policy.enabled {
            state.close_backend();
            state.skipped.clear();
            return Ok(());
        }
        let mut desired = compile(&state.policy.rules, &state.dns, now);
        if state.policy.default_outbound == RuleAction::Block {
            desired.extend_from_slice(default_block());
        }
        let mut reopened = false;
        loop {
            let backend = match &mut state.backend {
                Some(backend) => backend,
                none => match (self.open_backend)() {
                    Ok(backend) => none.insert(backend),
                    Err(error) => {
                        tracing::error!(%error, "firewall rules are not being enforced");
                        state.problem = Some(error.to_string());
                        return Ok(());
                    }
                },
            };
            match backend.sync(&desired) {
                Ok(mut skipped) => {
                    let rules = state.policy.rules.iter();
                    let expired = rules.filter(|r| r.rule.enabled && r.is_expired(now));
                    skipped.extend(expired.map(|r| (r.rule.id.clone(), SkipReason::Expired)));
                    if skipped != state.skipped && !skipped.is_empty() {
                        tracing::warn!(rules = ?skipped, "firewall rules without effect");
                    }
                    state.skipped = skipped;
                    return Ok(());
                }
                Err(error) => {
                    if error.is_session_lost() {
                        state.close_backend();
                        if !reopened {
                            tracing::warn!(%error, "WFP session lost, reopening");
                            reopened = true;
                            continue;
                        }
                    }
                    state.problem = Some(error.to_string());
                    return Err(error);
                }
            }
        }
    }

    /// Records DNS answers and extends the filters of domain rules until the channel is closed.
    fn apply_dns_answers(&self, answers: &Receiver<DnsAnswer>) {
        while let Ok(answer) = answers.recv() {
            let mut state = self.lock();
            let now = now_ms();
            let State { policy, dns, .. } = &mut *state;
            let in_use = |name: &str| policy.rules.iter().any(|r| r.domain() == Some(name));
            let mut outdated = false;
            // Answers that arrived during the previous transaction share the next one.
            for (domain, ips) in std::iter::once(answer).chain(answers.try_iter()) {
                outdated |= dns.record(&domain, &ips, now, in_use) && in_use(&domain);
            }
            if outdated {
                if let Err(error) = self.sync(&mut state, now) {
                    tracing::error!(%error, "a DNS answer did not reach the domain rules");
                }
            }
        }
    }
}

impl AegisFirewall {
    /// Applies a policy change, undoing it if the filter engine rejects it.
    fn update<T>(
        &self,
        state: &mut State,
        change: impl FnOnce(&mut Policy) -> Result<T, FirewallError>,
    ) -> Result<T, FirewallError> {
        let previous = state.policy.clone();
        let previous_problem = state.problem.clone();
        let now = now_ms();
        let result = change(&mut state.policy)?;
        if let Err(error) = self.shared.sync(state, now) {
            state.policy = previous;
            if state.backend.is_some() {
                state.problem = previous_problem;
            }
            return Err(error);
        }
        state.settle_prompts(now);
        Ok(result)
    }

    pub fn enforcement_status(&self) -> EnforcementStatus {
        let state = self.lock();
        if !state.policy.enabled {
            EnforcementStatus::Disabled
        } else if !self.shared.is_elevated {
            EnforcementStatus::NotElevated
        } else if let Some(reason) = state.problem.clone() {
            EnforcementStatus::Unavailable { reason }
        } else {
            let name = |rule_id: &str| {
                let mut rules = state.policy.rules.iter().map(|r| &r.rule);
                rules.find(|r| r.id == rule_id).map(|r| r.name.clone())
            };
            let skipped = state.skipped.iter().map(|(rule_id, reason)| SkippedRule {
                rule_id: rule_id.clone(),
                // The filters of the default policy belong to no rule.
                name: name(rule_id).unwrap_or_else(|| rule_id.clone()),
                reason: reason.clone(),
            });
            EnforcementStatus::Active {
                skipped_rules: state.invalid.iter().cloned().chain(skipped).collect(),
            }
        }
    }

    /// Takes over the firewall's part of the settings, or nothing if the filter engine rejects it.
    pub fn apply_settings(&self, settings: &AegisSettings) -> Result<(), FirewallError> {
        self.update(&mut self.lock(), |policy| {
            policy.enabled = settings.firewall_enabled;
            policy.ask_enabled = settings.ask_to_connect_enabled;
            policy.default_outbound = settings.default_outbound_action;
            Ok(())
        })
    }

    /// "Don't remember" answers, which last until AegisNet exits and are not listed.
    pub fn session_rules(&self) -> Vec<FirewallRule> {
        let state = self.lock();
        let session = state.policy.rules.iter().filter(|r| r.session);
        session.map(|r| r.rule.clone()).collect()
    }

    /// Allows or blocks a program, an address or a program's traffic to an address in one step.
    /// Unlike a rule from [`FirewallEngine::add_rule`] it takes effect whatever other rules say,
    /// by switching off or outranking them. Returns the rule in charge, which may be an older one.
    pub fn apply_quick_rule(&self, req: QuickRuleRequest) -> Result<FirewallRule, FirewallError> {
        let Some(verb) = verb(req.action) else {
            let message = "a quick rule either allows or blocks";
            return Err(FirewallError::InvalidRule(message.to_owned()));
        };
        let program = req.exe_path.as_deref().map(str::trim);
        let program = program.and_then(|path| path.rsplit(['\\', '/']).next());
        let host = req.remote_ip.as_deref().map(str::trim);
        let subject: Vec<&str> = [program, host].into_iter().flatten().collect();
        let quick = StoredRule::new(
            new_rule(CreateFirewallRuleRequest {
                name: format!("{verb} {}", subject.join(" · ")),
                action: req.action,
                target: FirewallRuleTarget {
                    exe_path: req.exe_path,
                    remote_ip: req.remote_ip,
                    remote_cidr: None,
                    domain: None,
                    remote_port: None,
                    protocol: None,
                    direction: Some(Direction::Outbound),
                },
                priority: None,
                notes: None,
                expires_at_ms: None,
            }),
            false,
        )?;
        let mut state = self.lock();
        let mut rules = state.policy.rules.clone();
        let rule = add_quick_rule(&mut rules, quick, &state.dns, now_ms())?;
        self.update(&mut state, |policy| {
            policy.rules = rules;
            Ok(rule)
        })
    }

    /// Remembers the rules and prompts, so that [`Self::restore`] can undo what follows. The
    /// caller has to rule out other changes and calls of [`Self::observe_connection`] meanwhile.
    pub fn checkpoint(&self) -> Checkpoint {
        let state = self.lock();
        Checkpoint {
            rules: state.policy.rules.clone(),
            prompts: state.queue.pending().to_vec(),
        }
    }

    /// Goes back to a checkpoint, or changes nothing if the filter engine rejects it.
    pub fn restore(&self, checkpoint: Checkpoint) -> Result<(), FirewallError> {
        let mut state = self.lock();
        self.update(&mut state, |policy| {
            policy.rules = checkpoint.rules;
            Ok(())
        })?;
        state.queue.restore(checkpoint.prompts);
        Ok(())
    }

    /// Connections that AegisNet has blocked since the previous call, repeated attempts included.
    /// They never show up in telemetry, which only sees traffic that got through.
    pub fn drain_blocked(&self) -> Vec<BlockedConnection> {
        let mut blocked = {
            let mut state = self.lock();
            let mut blocked = std::mem::take(&mut state.blocked);
            if let Some(backend) = &mut state.backend {
                blocked.extend(backend.drain_blocked());
            }
            blocked
        };
        // The state is unlocked again, because this opens files.
        let mut paths = HashMap::new();
        for connection in &mut blocked {
            let device_path = std::mem::take(&mut connection.exe_path);
            let path = paths
                .entry(device_path)
                .or_insert_with_key(|path| win32_path(path));
            connection.exe_path.clone_from(path);
        }
        blocked
    }

    /// Receives every new prompt once, for forwarding as `events::ASK_TO_CONNECT`. A receiver
    /// that lags behind can catch up with [`FirewallEngine::pending_prompts`].
    pub fn subscribe_prompts(&self) -> broadcast::Receiver<AskToConnectPrompt> {
        self.lock().queue.subscribe()
    }

    /// Evaluates a connection, counts the rule hit and raises an Ask-to-Connect prompt if
    /// needed. Call once per new connection. In dry-run mode a `Block` verdict means "would be
    /// blocked", see [`Self::enforcement_status`].
    pub fn observe_connection(&self, conn: &ConnectionRecord) -> Verdict {
        let mut state = self.lock();
        let now = now_ms();
        let decision = state.policy.decide(&conn.into(), &state.dns, now);
        if let Some(index) = decision.rule {
            state.policy.rules[index].rule.hit_count += 1;
        }
        if decision.ask {
            state.queue.enqueue(conn, now);
        }
        decision.verdict
    }

    /// What the current policy says about a connection, without counting a hit or asking.
    pub fn verdict(&self, conn: &ConnectionRecord) -> Verdict {
        let state = self.lock();
        let decision = state.policy.decide(&conn.into(), &state.dns, now_ms());
        decision.verdict
    }

    /// Feeds a DNS answer from the telemetry engine. A worker extends the filters of rules for
    /// `domain` shortly after, so that event callbacks can call this without being held up. If
    /// that fails, [`Self::enforcement_status`] tells and [`Self::maintain`] retries.
    ///
    /// WFP only sees addresses, so other sites behind the same address (shared CDNs) are matched
    /// too, and a connection opened before the filters are in place is not covered by a brand-new
    /// address. An address that no answer has confirmed for an hour is dropped again.
    pub fn on_dns_resolved(&self, domain: &str, ips: &[IpAddr]) -> Result<(), FirewallError> {
        let domain = normalize_domain(domain)?;
        let sent = self
            .dns_answers
            .as_ref()
            .map(|s| s.send((domain, ips.to_vec())));
        if !matches!(sent, Some(Ok(()))) {
            tracing::error!("the DNS worker is gone, domain rules are no longer updated");
        }
        Ok(())
    }

    /// Lifts expired rules and DNS answers, activates rules whose executable has appeared and
    /// recovers a lost WFP session. Call periodically, e.g. every 10 seconds.
    pub fn maintain(&self) -> Result<(), FirewallError> {
        self.maintain_at(now_ms())
    }

    pub(crate) fn maintain_at(&self, now: i64) -> Result<(), FirewallError> {
        self.shared.sync(&mut self.lock(), now)
    }
}

/// WFP names programs by device path in lower case. Windows knows the usual path and spelling.
pub(crate) fn win32_path(device_path: &str) -> String {
    let path = std::fs::canonicalize(format!(r"\\?\GLOBALROOT{device_path}"));
    match path.as_deref().ok().and_then(Path::to_str) {
        Some(path) => match path.strip_prefix(r"\\?\UNC\") {
            Some(share) => format!(r"\\{share}"),
            None => path.strip_prefix(r"\\?\").unwrap_or(path).to_owned(),
        },
        // Not a file ("System"), or deleted since.
        None => device_path.to_owned(),
    }
}

/// How the names of generated rules begin, `None` for "ask".
fn verb(action: RuleAction) -> Option<&'static str> {
    match action {
        RuleAction::Allow => Some("Allow"),
        RuleAction::Block => Some("Block"),
        RuleAction::Ask => None,
    }
}

fn new_rule(req: CreateFirewallRuleRequest) -> FirewallRule {
    FirewallRule {
        id: uuid::Uuid::new_v4().to_string(),
        name: req.name,
        enabled: true,
        action: req.action,
        target: req.target,
        priority: req.priority.unwrap_or(DEFAULT_PRIORITY),
        notes: req.notes,
        hit_count: 0,
        created_at_ms: now_ms(),
        expires_at_ms: req.expires_at_ms,
    }
}

/// Position of a listed rule; session rules are not addressable.
fn position(policy: &Policy, rule_id: &str) -> Result<usize, FirewallError> {
    policy
        .rules
        .iter()
        .position(|r| !r.session && r.rule.id == rule_id)
        .ok_or_else(|| FirewallError::RuleNotFound(rule_id.to_owned()))
}

impl FirewallEngine for AegisFirewall {
    fn is_enabled(&self) -> bool {
        self.lock().policy.enabled
    }

    fn set_enabled(&self, enabled: bool) -> anyhow::Result<()> {
        self.update(&mut self.lock(), |policy| {
            policy.enabled = enabled;
            Ok(())
        })?;
        Ok(())
    }

    fn list_rules(&self) -> Vec<FirewallRule> {
        let state = self.lock();
        let saved = state.policy.rules.iter().filter(|r| !r.session);
        let mut rules: Vec<_> = saved.map(|r| r.rule.clone()).collect();
        rules.sort_by_key(|r| (std::cmp::Reverse(r.priority), r.created_at_ms));
        rules
    }

    fn add_rule(&self, req: CreateFirewallRuleRequest) -> anyhow::Result<FirewallRule> {
        let rule = new_rule(req);
        let stored = StoredRule::new(rule.clone(), false)?;
        self.update(&mut self.lock(), |policy| {
            policy.rules.push(stored);
            Ok(())
        })?;
        Ok(rule)
    }

    fn toggle_rule(&self, rule_id: &str, enabled: bool) -> anyhow::Result<FirewallRule> {
        Ok(self.update(&mut self.lock(), |policy| {
            let index = position(policy, rule_id)?;
            policy.rules[index].rule.enabled = enabled;
            Ok(policy.rules[index].rule.clone())
        })?)
    }

    fn delete_rule(&self, rule_id: &str) -> anyhow::Result<()> {
        self.update(&mut self.lock(), |policy| {
            let index = position(policy, rule_id)?;
            policy.rules.remove(index);
            Ok(())
        })?;
        Ok(())
    }

    fn pending_prompts(&self) -> Vec<AskToConnectPrompt> {
        self.lock().queue.pending().to_vec()
    }

    fn resolve_prompt(
        &self,
        decision: AskToConnectDecision,
    ) -> anyhow::Result<Option<FirewallRule>> {
        let mut state = self.lock();
        let prompt = state.queue.get(&decision.prompt_id)?.clone();
        let target = decision_target(&prompt, &decision.scope)?;
        let Some(verb) = verb(decision.action) else {
            state.queue.retain(|p| p.prompt_id != decision.prompt_id);
            return Ok(None);
        };

        // Match the priority of the ask rule behind the prompt, or the answer would never win.
        let asked_by = evaluate(&state.policy.rules, &(&prompt).into(), &state.dns, now_ms());
        let priority = asked_by.map_or(DEFAULT_PRIORITY, |i| {
            state.policy.rules[i].rule.priority.max(DEFAULT_PRIORITY)
        });
        let endpoint = target.domain.as_ref().or(target.remote_ip.as_ref());
        let rule = new_rule(CreateFirewallRuleRequest {
            name: match endpoint {
                Some(host) => format!("{verb} {} · {host}", prompt.process.name),
                None => format!("{verb} {}", prompt.process.name),
            },
            action: decision.action,
            target,
            priority: Some(priority),
            notes: None,
            expires_at_ms: None,
        });
        let stored = StoredRule::new(rule.clone(), !decision.remember)?;
        // The address behind the prompt must be covered even if no DNS answer was observed.
        if let (Some(domain), Ok(ip)) = (stored.domain(), prompt.remote_ip.parse()) {
            let State { policy, dns, .. } = &mut *state;
            dns.record(domain, &[ip], now_ms(), |name| {
                policy.rules.iter().any(|r| r.domain() == Some(name))
            });
        }
        self.update(&mut state, |policy| {
            policy.rules.push(stored);
            Ok(())
        })?;
        state.queue.retain(|p| p.prompt_id != decision.prompt_id);
        Ok(decision.remember.then_some(rule))
    }
}
