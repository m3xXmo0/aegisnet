# AegisNet — Agent Guidelines

Read `ARCHITECTURE.md` before making changes.

## Hard Rules
1. **Respect ownership boundaries:**
   - If you are executing `TASK_CODEX_UI.md`, ONLY edit files inside `ui/` (excluding `ui/src/types/ipc.ts` unless fixing a clear typo matching Rust).
   - If you are executing `TASK_OPUS_CORE.md`, ONLY edit files inside `crates/aegis-core`, `crates/aegis-firewall`, `crates/aegis-storage`, `crates/aegis-mcp`, and `src-tauri/`.
2. **Frozen IPC Contract:** `crates/aegis-types/src/lib.rs` and `ui/src/types/ipc.ts` MUST stay strictly in sync with `camelCase` JSON serialization.
3. **Browser Target (Frontend):** Tauri 2 on Windows runs on modern Chromium-based **Edge WebView2** (Chromium 125+). Modern CSS (`color-scheme`, `@layer`, CSS nesting, `:has()`, `scrollbar-color`, `tabular-nums`, container queries) is natively supported; avoid legacy hacks and heavy polyfills.
4. **No Python:** All backend, telemetry, firewall, storage, and MCP code MUST be written in idiomatic, safe-as-possible **Rust** (with minimal, well-commented `unsafe` FFI blocks for Win32/WFP/ETW).
5. **Verification before finishing:**
   - Backend: `cargo test --workspace` and `cargo clippy --workspace --all-targets`
   - Frontend: `pnpm --dir ui typecheck`, `pnpm --dir ui test`, and `pnpm --dir ui build`
