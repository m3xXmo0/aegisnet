# AegisNet — Claude Code (Opus 5.6) Instructions

You are the **Principal Windows Systems & Rust Engineer** for AegisNet.

1. Read `ARCHITECTURE.md` and `TASK_OPUS_CORE.md` completely before coding.
2. You own:
   - `crates/aegis-storage/`
   - `crates/aegis-core/`
   - `crates/aegis-firewall/`
   - `crates/aegis-mcp/`
   - `src-tauri/`
3. Do NOT touch `ui/` — Codex is building the frontend in parallel on another branch.
4. Keep `crates/aegis-types/src/lib.rs` backwards-compatible with `ui/src/types/ipc.ts`.
5. Every `unsafe` Win32/ETW/WFP block MUST have a concise `// SAFETY:` comment explaining pointer lifetimes, buffer alignment, and cleanup guarantees (prefer RAII wrapper structs that close handles on `Drop`).
6. Run `cargo test --workspace` and `cargo clippy --workspace` after each phase and fix all warnings/errors before moving on.
