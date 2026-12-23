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

## Crate & Module Responsibilities

| Path | Responsibility |
| :--- | :--- |
| `crates/aegis-types/` | Shared Rust DTOs, enums, IPC payloads, and event constants (kept 1:1 with `ui/src/types/ipc.ts`) |
| `ui/src/types/ipc.ts` | 1:1 TypeScript mirror of `aegis-types` |
| `crates/aegis-core/` | Windows ETW network/DNS collector, IP Helper fallback, Process/Authenticode resolver, GeoIP, Anomaly engine |
| `crates/aegis-firewall/` | User-Mode WFP (`fwpuclnt.dll`) dynamic session, dual-stack rule compiler, DNS-TTL tracking, Ask-to-Connect queue |
| `crates/aegis-storage/` | SQLite WAL time-series database, batch writer, hourly rollups, pagination, retention |
| `crates/aegis-mcp/` | Standalone read-only JSON-RPC 2.0 MCP server over stdio exposing forensic tools to AI assistants |
| `src-tauri/` | Tauri 2 desktop shell wiring live Rust engines to atomic IPC commands, events, and Windows System Tray |
| `ui/` | React 19 + TypeScript + Vite dark-mode analytics dashboard, offline GeoIP world map, and Vitest test suite |

---

## Privilege & Graceful Degradation Model

Windows ETW kernel sessions and User-Mode WFP writes require **Administrator** privileges. AegisNet MUST handle both states gracefully:
- **Elevated (Administrator):** Full ETW real-time network + DNS capture AND active WFP firewall enforcement.
- **Non-Elevated (Standard User):** Graceful fallback using `GetExtendedTcpTable`/`GetExtendedUdpTable` polling (read-only connection discovery) + clear UI banner (`isElevated: false`) explaining how to restart elevated for full WFP blocking and byte-exact ETW capture.
