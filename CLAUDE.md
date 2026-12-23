# AegisNet — Claude Code Guidelines

See `AGENTS.md` and `ARCHITECTURE.md` for full project conventions.

- Keep `crates/aegis-types/src/lib.rs` and `ui/src/types/ipc.ts` strictly in sync.
- Document every `unsafe` Win32/ETW/WFP block with a `// SAFETY:` comment and prefer RAII handle guards.
- Run `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and `pnpm --dir ui typecheck` before committing.
