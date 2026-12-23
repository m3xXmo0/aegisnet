# AegisNet

**English** | [Deutsch](README.de.md)

**Local-first Windows Network Inspector, User-Mode WFP Firewall, and AI Forensics MCP Server** — built with **Rust**, **Tauri 2**, and **React 19 / TypeScript**.

AegisNet delivers the deep investigative and firewall capabilities of paid network tools (such as Portmaster Plus or GlassWire) **100% locally, free of paywalls, with zero cloud telemetry and no custom unsigned kernel driver**.

---

## Key Features

- **Real-Time Telemetry & Unlimited History:** Captures per-process upload/download byte counts, live flows, and resolved DNS hostnames via **Windows ETW** (`Microsoft-Windows-Kernel-Network` + `Microsoft-Windows-DNS-Client`), with automatic **IP Helper fallback** when running without Administrator privileges. All connections, hourly rollups, and alerts are persisted locally in **SQLite (WAL mode)**.
- **User-Mode WFP Firewall (No Custom Kernel Driver):** Blocks or allows applications, domains (with live ETW DNS-to-IP tracking & TTL expiry), IPs, CIDRs, and ports natively through the Windows Filtering Platform (`fwpuclnt.dll`), including **IPv4/IPv6 dual-stack coverage** and **Ask-to-Connect**. Fully compatible with Windows 11 Secure Boot and HVCI/Memory Integrity.
- **Crash-Safe Dynamic WFP Session:** Every filter is registered inside a dynamic Windows WFP session. If AegisNet exits or crashes, Windows removes all AegisNet filters automatically — your machine can never be left permanently cut off from the network.
- **100% Offline GeoIP World Map:** Visualizes destination endpoints, countries, cities, and ASNs without any external map tile servers (ships with a built-in LAN/CDN classifier and supports local `.mmdb` databases).
- **Local Anomaly Detection:** Flags first-seen applications, newly contacted countries, upload spikes, unsigned external binaries, and risky outbound ports — backed by Windows Authenticode/catalog signature verification.
- **Built-In MCP Server (`aegis-mcp.exe`):** Exposes 7 read-only forensic tools and 3 resources over stdio JSON-RPC 2.0 so **Gemini / Antigravity** or any MCP client can query your local network history directly.

---

## Project Structure

```text
aegisnet/
├── crates/
│   ├── aegis-types/      # Frozen IPC & DTO contract (mirrored in ui/src/types/ipc.ts)
│   ├── aegis-core/       # Windows ETW (Network + DNS), IP Helper, Authenticode, GeoIP, Anomalies
│   ├── aegis-firewall/   # User-Mode WFP, dual-stack filters, DNS-TTL rules, Ask-to-Connect
│   ├── aegis-storage/    # SQLite WAL time-series store, hourly rollups, pagination, retention
│   └── aegis-mcp/        # Standalone read-only MCP server (stdio JSON-RPC 2.0)
├── src-tauri/            # Tauri 2 desktop shell, atomic IPC commands, Windows System Tray
├── ui/                   # React 19 + TypeScript + Vite dark-mode analytics dashboard
├── ARCHITECTURE.md       # System architecture & Windows API design
├── MANUAL.md             # User manual (English)
└── MANUAL.de.md          # Benutzerhandbuch (Deutsch)
```

---

## Quick Start

### Using the Windows Installer
Download `AegisNet_0.1.0_x64-setup.exe` from the [GitHub Releases](../../releases) page (or build it locally into `target\release\bundle\nsis\`).

Install normally and launch **as Administrator** for full ETW byte accounting and active WFP firewall enforcement (see [MANUAL.md](MANUAL.md) for details).

> **Beta & Windows SmartScreen Notice:** AegisNet is currently in **beta (`v0.1.0-beta`)** and its release binaries are not signed with a commercial EV code-signing certificate. Windows Defender SmartScreen may show an "Unknown publisher" warning on first run — click **More info → Run anyway**, or build directly from source below.

### Building from Source

**Prerequisites (Windows 10/11 x64):**
- Rust (`rustup`, MSVC toolchain) & Visual Studio 2022 C++ Build Tools
- Node.js + `pnpm`

```powershell
# Install frontend dependencies
pnpm --dir ui install

# Run in development mode (UI + Tauri backend)
pnpm tauri:dev

# Build release binaries (desktop app + MCP server)
cargo build --release -p aegisnet-app -p aegis-mcp

# Build the Windows NSIS installer
.\ui\node_modules\.bin\tauri.cmd build --bundles nsis
```

---

## Testing & Verification

```powershell
# Rust workspace unit/integration tests & strict Clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Frontend typecheck, Vitest suite, and production build
pnpm --dir ui typecheck
pnpm --dir ui test
pnpm --dir ui build

# Live ETW & dual-stack WFP tests (requires an elevated Administrator PowerShell)
cargo test -p aegis-core -p aegis-firewall -- --ignored
```

---

## MCP Server for Gemini / Antigravity

Register `aegis-mcp.exe` as a local `stdio` MCP server (reads `%APPDATA%\AegisNet\aegisnet.db` in read-only mode by default):

```json
{
  "mcpServers": {
    "aegisnet": {
      "command": "C:\\Path\\To\\aegis-mcp.exe",
      "args": []
    }
  }
}
```

You can override the database path via `--db <path>` or the `AEGISNET_DB_PATH` environment variable.

---

## Documentation

- **[MANUAL.md](MANUAL.md)** *(English)* / **[MANUAL.de.md](MANUAL.de.md)** *(Deutsch)* — Complete user guide covering setup, Administrator mode, firewall rules, offline GeoIP, system tray, MCP tools, and troubleshooting.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — High-level architecture, data flow, and Windows API notes.

## License

MIT
