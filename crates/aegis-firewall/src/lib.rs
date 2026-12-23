//! AegisNet User-Mode Windows Filtering Platform (WFP) Firewall Engine.
//!
//! Enforces per-app, per-IP, per-port, and domain-resolved rules using Windows User-Mode WFP
//! (`fwpuclnt.dll`) without requiring a custom signed kernel driver.
//!
//! Owned by: Claude Code (Opus 5.6) — see `TASK_OPUS_CORE.md`.

use aegis_types::{
    AskToConnectDecision, AskToConnectPrompt, CreateFirewallRuleRequest, FirewallRule,
};
use anyhow::Result;

/// High-level firewall controller interface consumed by `src-tauri` and `aegis-mcp`.
pub trait FirewallEngine: Send + Sync {
    fn is_enabled(&self) -> bool;
    fn set_enabled(&self, enabled: bool) -> Result<()>;
    fn list_rules(&self) -> Vec<FirewallRule>;
    fn add_rule(&self, req: CreateFirewallRuleRequest) -> Result<FirewallRule>;
    fn toggle_rule(&self, rule_id: &str, enabled: bool) -> Result<FirewallRule>;
    fn delete_rule(&self, rule_id: &str) -> Result<()>;
    fn pending_prompts(&self) -> Vec<AskToConnectPrompt>;
    fn resolve_prompt(&self, decision: AskToConnectDecision) -> Result<Option<FirewallRule>>;
}
