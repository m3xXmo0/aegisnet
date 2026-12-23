# AegisNet — Engineering & Agent Guidelines

Read `ARCHITECTURE.md` before making changes.

## Core Rules
1. **IPC Contract Integrity:** `crates/aegis-types/src/lib.rs` and `ui/src/types/ipc.ts` MUST stay strictly in sync with `camelCase` JSON serialization.
2. **Unsafe Rust Hygiene:** Every `unsafe` Win32/ETW/WFP block MUST have a concise `// SAFETY:` comment explaining pointer lifetimes, alignment, and cleanup guarantees (prefer RAII wrappers implementing `Drop`).
3. **Browser Target (Frontend):** Tauri 2 on Windows targets Chromium-based **Edge WebView2** (Chromium 125+). Use modern CSS (`color-scheme`, `@layer`, CSS nesting, `:has()`, `scrollbar-color`, `tabular-nums`, container queries) and avoid unnecessary polyfills.
4. **Native Systems Stack:** All backend, telemetry, firewall, storage, and MCP code is written in idiomatic Rust.
5. **Verification before committing:**
   - Backend: `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`
   - Frontend: `pnpm --dir ui typecheck`, `pnpm --dir ui test`, and `pnpm --dir ui build`
