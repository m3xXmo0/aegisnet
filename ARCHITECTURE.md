# AegisNet — System Architecture

AegisNet is a **100% local, zero-paywall Windows Network Inspector, Application Firewall, and AI Forensics MCP Server** built in **Rust + Tauri 2 + React/TypeScript**.

It replaces paid "investigative" network tools (Portmaster Plus, GlassWire) with a native, low-overhead Windows systems architecture that requires **no custom signed kernel driver** (fully compatible with Windows 11 Secure Boot & HVCI/Memory Integrity).

---

## High-Level Data Flow

```text
+-----------------------------------------------------------------------------+
| Windows OS (No custom unsigned kernel driver required)                      |
|  - ETW: Microsoft-Windows-Kernel-Network / TCPIP (per-PID bytes & flows)    |
|  - ETW: Microsoft-Windows-DNS-Client (IP <-> Domain correlation)            |
|  - IP Helper API (GetExtendedTcpTable / GetExtendedUdpTable)                |
|  - User-Mode WFP (fwpuclnt.dll: Fwpm* API for hard per-app/IP/port blocks)  |
+----------------------+-------------------------------+----------------------+
                       |                               |
                       v                               v
            +--------------------+          +---------------------+
            | crates/aegis-core  |          | crates/aegis-firewall|
            | - ETW collector    |          | - User-Mode WFP     |
            | - DNS cache        |          | - Rule engine       |
            | - Process/signing  |          | - Ask-to-Connect    |
            | - Offline GeoIP    |          +----------+----------+
            | - Anomaly detector |                     |
            +---------+----------+                     |
                      |                                |
                      +---------------+----------------+
                                      v
                           +---------------------+
                           | crates/aegis-storage|
                           | SQLite WAL DB       |
                           | - connections       |
                           | - bandwidth rollups |
                           | - rules & alerts    |
                           +----+------------+---+
                                |            |
                +---------------+            +----------------+
                v                                             v
   +-------------------------+                   +-------------------------+
   | src-tauri (Tauri 2 App) |                   | crates/aegis-mcp        |
   | IPC commands + events   |                   | Standalone stdio MCP    |
   | -> ui/ (React 19 Dark)  |                   | -> Gemini / Antigravity |
   +-------------------------+                   +-------------------------+
```

---

## Parallel Ownership Boundaries (Conflict-Free Worktrees)

To allow **Claude Code (Opus 5.6)** and **Codex** to work concurrently in separate Git worktrees without merge conflicts:

| Path | Owner | Purpose |
| :--- | :--- | :--- |
| `crates/aegis-types/` | **FROZEN CONTRACT** | Shared Rust DTOs, enums, event names (do not break without syncing `ui/src/types/ipc.ts`) |
| `ui/src/types/ipc.ts` | **FROZEN CONTRACT** | 1:1 TypeScript mirror of `aegis-types` |
| `crates/aegis-core/` | **Opus 5.6** | Windows ETW network/DNS collector, IP Helper fallback, Process/WinTrust resolver, GeoIP, Anomaly engine |
| `crates/aegis-firewall/` | **Opus 5.6** | User-Mode WFP (`fwpuclnt.dll`) firewall engine, rule evaluator, Ask-to-Connect queue |
| `crates/aegis-storage/` | **Opus 5.6** | SQLite WAL time-series database, batch writer, retention, rollup queries |
| `crates/aegis-mcp/` | **Opus 5.6** | JSON-RPC 2.0 MCP server over stdio exposing forensic tools to Gemini |
| `src-tauri/` | **Opus 5.6** | Wires real Rust engines into `AppState`, emits Tauri events, system tray |
| `ui/` (except `src/types/ipc.ts`) | **Codex** | Complete GlassWire/Vercel/Linear Dark-Mode Analytics UI, World Map, Firewall UI, Mock telemetry engine, Vitest tests |

---

## Privilege & Graceful Degradation Model

Windows ETW kernel sessions and User-Mode WFP writes require **Administrator** privileges. AegisNet MUST handle both states gracefully:
- **Elevated (Administrator):** Full ETW real-time network + DNS capture AND active WFP firewall enforcement.
- **Non-Elevated (Standard User):** Graceful fallback using `GetExtendedTcpTable`/`GetExtendedUdpTable` polling (read-only connection discovery) + clear UI banner (`isElevated: false`) explaining how to restart elevated for full WFP blocking and byte-exact ETW capture.
