//! AegisNet Model Context Protocol (MCP) Server binary (stdio JSON-RPC 2.0).
//!
//! Exposes read-only (and optional audited rule-suggestion) network forensic tools
//! directly to Gemini / Antigravity and any MCP-compatible AI client.
//!
//! Owned by: Claude Code (Opus 5.6) — see `TASK_OPUS_CORE.md`.

use anyhow::Result;

#[tokio::main]
async fn main() -> Result<()> {
    // IMPORTANT: MCP stdio servers MUST NEVER write logs to stdout; use stderr only.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter("aegis_mcp=info")
        .init();

    tracing::info!("aegis-mcp scaffold initialized (implement JSON-RPC stdio loop per TASK_OPUS_CORE.md)");
    Ok(())
}
