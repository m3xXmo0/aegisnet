//! Pending Ask-to-Connect prompts.
//!
//! A prompt is `pending` from [`AskQueue::enqueue`] until it is answered, dismissed, or covered
//! by a rule; afterwards its id is unknown and a second answer is rejected.

use crate::error::FirewallError;
use crate::rules::normalize_domain;
use aegis_types::{AskToConnectPrompt, ConnectionRecord, Direction, FirewallRuleTarget, Protocol};
use tokio::sync::broadcast;

/// Further endpoints are not queued while this many answers are outstanding; they prompt again
/// on their next connection.
const MAX_PENDING: usize = 100;

pub(crate) struct AskQueue {
    pending: Vec<AskToConnectPrompt>,
    events: broadcast::Sender<AskToConnectPrompt>,
}

impl AskQueue {
    pub(crate) fn new() -> Self {
        Self {
            pending: Vec::new(),
            events: broadcast::channel(MAX_PENDING).0,
        }
    }

    pub(crate) fn subscribe(&self) -> broadcast::Receiver<AskToConnectPrompt> {
        self.events.subscribe()
    }

    pub(crate) fn pending(&self) -> &[AskToConnectPrompt] {
        &self.pending
    }

    /// Queues and broadcasts a prompt unless the same executable/endpoint is already pending.
    pub(crate) fn enqueue(&mut self, conn: &ConnectionRecord, now_ms: i64) {
        // Without a path the answer could not be limited to this application.
        if conn.process.exe_path.trim().is_empty() || self.is_pending(conn) {
            return;
        }
        if self.pending.len() >= MAX_PENDING {
            tracing::warn!(exe = %conn.process.exe_path, "ask-to-connect queue is full");
            return;
        }
        let prompt = AskToConnectPrompt {
            prompt_id: uuid::Uuid::new_v4().to_string(),
            process: conn.process.clone(),
            protocol: conn.protocol,
            remote_ip: conn.remote_ip.clone(),
            remote_port: conn.remote_port,
            domain: conn.domain.clone(),
            geo: conn.geo.clone(),
            created_at_ms: now_ms,
        };
        self.pending.push(prompt.clone());
        // An error only means nobody is subscribed; the prompt stays available via `pending`.
        let _ = self.events.send(prompt);
    }

    fn is_pending(&self, conn: &ConnectionRecord) -> bool {
        self.pending.iter().any(|p| {
            p.process.exe_path.to_lowercase() == conn.process.exe_path.to_lowercase()
                && p.protocol == conn.protocol
                && p.remote_port == conn.remote_port
                && (p.remote_ip == conn.remote_ip
                    || (p.domain.is_some() && p.domain == conn.domain))
        })
    }

    pub(crate) fn get(&self, prompt_id: &str) -> Result<&AskToConnectPrompt, FirewallError> {
        self.pending
            .iter()
            .find(|p| p.prompt_id == prompt_id)
            .ok_or_else(|| FirewallError::PromptNotFound(prompt_id.to_owned()))
    }

    /// Puts the queue back to an earlier state without announcing the prompts again.
    pub(crate) fn restore(&mut self, pending: Vec<AskToConnectPrompt>) {
        self.pending = pending;
    }

    pub(crate) fn retain(&mut self, keep: impl FnMut(&AskToConnectPrompt) -> bool) {
        self.pending.retain(keep);
    }
}

/// Builds the rule target for an answer with the given scope (`"app"` or `"endpoint"`).
pub(crate) fn decision_target(
    prompt: &AskToConnectPrompt,
    scope: &str,
) -> Result<FirewallRuleTarget, FirewallError> {
    let app = FirewallRuleTarget {
        exe_path: Some(prompt.process.exe_path.clone()),
        remote_ip: None,
        remote_cidr: None,
        domain: None,
        remote_port: None,
        protocol: None,
        direction: Some(Direction::Outbound),
    };
    match scope {
        "app" => Ok(app),
        "endpoint" => {
            let domain = prompt
                .domain
                .as_deref()
                .and_then(|d| normalize_domain(d).ok());
            let has_ports = matches!(prompt.protocol, Protocol::Tcp | Protocol::Udp);
            Ok(FirewallRuleTarget {
                remote_ip: domain.is_none().then(|| prompt.remote_ip.clone()),
                domain,
                remote_port: has_ports.then_some(prompt.remote_port),
                // "Other" has no WFP equivalent, so such an answer covers the whole address.
                protocol: Some(prompt.protocol).filter(|p| *p != Protocol::Other),
                ..app
            })
        }
        other => Err(FirewallError::InvalidScope(other.to_owned())),
    }
}
