# TASK_CODEX_UI.md — Premium Dark-Mode Analytics Dashboard (GlassWire / Vercel / Linear Aesthetic)

**Assigned To:** Codex  
**Branch / Worktree:** `feat/codex-ui`  
**Owned Directories:** `ui/` (do NOT modify `crates/` or `src-tauri/`, and keep `ui/src/types/ipc.ts` strictly aligned with the shared contract)

---

## Mission

Transform `ui/` into a **jaw-dropping, ultra-responsive Dark-Mode Network Inspector & Firewall desktop app** that looks and feels like a fusion of **GlassWire, Linear, and Vercel Analytics** — crisp typography, hairline borders, high-contrast semantic telemetry colors, 60-FPS real-time graphs, an interactive offline GeoIP world map, keyboard shortcuts, and zero visual clutter.

Because Claude Code (Opus 5.6) is building the Windows Rust/ETW/WFP core in parallel, you MUST also build a **rich, realistic Live Simulation / Mock Engine** inside `ui/src/api/mockEngine.ts` that activates automatically when running in browser mode (`pnpm --dir ui dev`) OR when the Tauri backend reports `isMockMode: true`. That way every single chart, map arc, app table, firewall rule toggle, anomaly alert, and Ask-to-Connect popup is 100% live, interactive, and testable right now!

---

## Design Direction & Modern CSS Standards

- **Aesthetic:** Deep obsidian canvas (`#090a0f`), subtle elevated cards (`#0f1118` / `#151823`), `1px solid rgba(255,255,255,0.07)` borders, crisp `tabular-nums` for every byte/speed/port/timestamp value, glowing cyan (`#22d3ee`) for download, vibrant violet (`#a855f7`) for upload, emerald (`#10b981`) for allowed, amber (`#f59e0b`) for warnings, crimson (`#ef4444`) for blocked.
- **Target Runtime:** Tauri 2 on Windows uses Chromium-based **Edge WebView2** — leverage modern CSS (`@layer`, CSS nesting, `:has()`, `scrollbar-color`, `accent-color`, container queries, smooth CSS transitions). Avoid bare `*` resets and avoid heavy UI bloat.
- **No external network calls at runtime:** The Tauri CSP blocks remote scripts/tiles (`default-src 'self'`). The **GeoIP World Map MUST render 100% offline** (bundled lightweight TopoJSON/GeoJSON or clean SVG world continent paths + Canvas/SVG overlay for animated connection arcs & heat nodes!).
- **Keyboard-first polish:** Support `/` or `Ctrl+K` to focus search, `1–6` to switch navigation tabs, `Esc` to close drawers/modals.

---

## Phase 1 — Realistic Live Telemetry Simulator & Data Layer (`ui/src/api/`)

1. Create `ui/src/api/mockEngine.ts`:
   - Generates realistic Windows processes (`chrome.exe`, `Code.exe`, `Discord.exe`, `steam.exe`, `svchost.exe`, `Spotify.exe`, `ollama.exe`, `OneDrive.exe`, `suspicious-updater.exe`) with publishers, signed/unsigned flags, realistic domains (`api.github.com`, `cdn.discordapp.com`, `telemetry.microsoft.com`, `1.1.1.1`, `s3.eu-central-1.amazonaws.com`, etc.), real GeoIP coordinates (Frankfurt, Virginia, Dublin, Singapore, Tokyo, Amsterdam, Zurich, Moscow), and believable live throughput fluctuations.
   - Emits 1-second `ThroughputSample` ticks, live connection updates, occasional `AnomalyAlert`s, and a **"Simulate Ask-to-Connect" / "Simulate Anomaly"** developer trigger in the footer/settings when in mock mode so the user can test every workflow immediately!
   - Wire `ui/src/api/client.ts` seamlessly so:
     - When live Tauri backend returns real data (`isMockMode: false`), it uses Tauri IPC exclusively.
     - When in browser dev mode (or scaffold mock mode), all read/write operations (creating/toggling/deleting firewall rules, acknowledging anomalies, responding to Ask-to-Connect, updating settings) work interactively against the mock engine!

2. Create `ui/src/utils/format.ts`:
   - Clean, tested formatters for bytes (`formatBytes`), bitrates (`formatSpeed` -> `KB/s`, `MB/s`), relative/absolute timestamps, country code -> flag/name helpers, and CIDR/IP display helpers.

---

## Phase 2 — App Shell, Navigation & Live Overview View

Build a sleek, persistent desktop shell:
- **Left Sidebar (`232px` collapsible):**
  - Brand header (**AegisNet**) + live shield status indicator (Firewall Active / Paused, Elevated vs. Standard Mode badge, Mock Mode badge when active).
  - Navigation items with live counters/badges:
    1. **Overview** (Live throughput + top talkers + recent activity)
    2. **Applications** (Per-app bandwidth explorer + drill-down drawer)
    3. **Connections** (Live & historical connection log with deep filters)
    4. **World Map** (Interactive offline GeoIP visualization)
    5. **Firewall** (WFP rules + Ask-to-Connect queue)
    6. **Anomalies** (Alerts feed with unread badge + Gemini prompt helper)
    7. **Settings** (Firewall defaults, retention, thresholds, MCP setup snippet!)
  - Bottom quick controls: Master Firewall Switch + Ask-to-Connect Switch.
- **Top Bar:**
  - Global Time Range selector pill (`15m`, `1h`, `24h`, `7d`, `30d`, `All`), global quick search (`Ctrl+K`), live Up/Down mini-ticker, and Pause Live Updates button.
- **Overview Dashboard (`OverviewPage.tsx`):**
  - **KPI Strip (4 cards):** Live Download/Upload speed (with peak indicator), Total Bandwidth in selected range, Active Connections & Unique Apps, Blocked Requests & Unread Anomalies.
  - **Hero Real-Time Throughput Chart (`ThroughputChart.tsx`):**
    - Smooth dual-area Canvas or SVG chart (Download cyan above / Upload violet, subtle horizontal gridlines, interactive hover crosshair tooltip showing exact timestamp, up/down speed, active connections, and blocked count).
    - Runs silky smooth on 1-second live ticks without layout shift or jank.
  - **Split Bottom Row:**
    - **Top Talkers** card (top 6 apps with horizontal proportional stacked bars for Upload/Download + instant one-click Block/Allow icon button).
    - **Live Activity & Alerts Stream** card (compact real-time connection & anomaly feed).

---

## Phase 3 — Applications Explorer & Deep Connections Table

1. **Applications Explorer (`AppsPage.tsx`):**
   - Searchable, sortable table of `AppTrafficSummary` (App Name + Signed/Unsigned badge, Publisher, Download, Upload, Total, Live Speed, Active Conns, Domains, Countries, Firewall Status toggle).
   - Clicking any app opens a sleek **Slide-Over Detail Drawer (`AppDetailDrawer.tsx`)**:
     - Executable path (with copy button), publisher & signing status.
     - Quick actions: **Block All Outbound**, **Allow All**, **Create Custom Rule**.
     - Breakdown tabs: **Contacted Domains**, **Active & Historical Connections**, **Countries**.
2. **Connections Explorer (`ConnectionsPage.tsx`):**
   - High-density filterable log matching `ConnectionQuery`: search input, filter chips (`All` / `Active Only` / `Blocked` / `Allowed`), country filter dropdown, protocol filter.
   - Clean tabular layout with sticky headers, monospace IP:Port, resolved domain highlighted prominently above IP, country badge, bytes sent/received, action pill, and quick **Block IP** / **Block App** row actions.

---

## Phase 4 — Interactive Offline GeoIP World Map (`WorldMapPage.tsx`)

Build a standout visual centerpiece (100% offline, zero external tile servers!):
- Render a crisp, minimalist dark-mode vector **World Map** (Equirectangular or Natural Earth / Mercator projection with clean continent/country outlines, subtle graticule grid).
- Plot every `GeoMapNode` as a glowing proportional pulse node (color-coded: cyan/blue for allowed traffic, amber/red ring if blocked connections exist), plus subtle animated curved arcs radiating from the user's home location (default Central Europe / Germany, configurable) to active destinations!
- Hovering a node shows a crisp floating tooltip (Country/City, Total Traffic, Connections, Top Domains & Apps).
- Clicking a node opens a right-hand **Region Inspector Panel** listing every app and domain talking to that country/city, with a quick **"Jump to Filtered Connections"** button.
- Include zoom/pan controls or Reset View + Country Ranking sidebar table.

---

## Phase 5 — Firewall Manager, Ask-to-Connect Modal, Anomalies & MCP Settings

1. **Firewall Manager (`FirewallPage.tsx`):**
   - Prominent status banner (Firewall On/Off, Default Outbound Policy, Ask-to-Connect toggle).
   - Searchable rules table (`FirewallRule`) with enable/disable toggle switch, action badge (`ALLOW` / `BLOCK`), target summary (App / Domain / IP / CIDR / Port / Protocol), hit counter, priority, and delete button.
   - **"New Rule" Modal (`CreateRuleModal.tsx`)** using native `<dialog>` with clean validation to create custom App, Domain, IP/CIDR, or Port rules.
2. **Ask-to-Connect Live Modal (`AskToConnectModal.tsx`):**
   - Whenever an `AskToConnectPrompt` arrives (live or simulated), display a sharp, high-priority interactive prompt card/modal showing:
     - Process name, exe path, signed/unsigned warning badge
     - Destination domain, IP:Port, GeoIP country/org
     - Scope selector (`Entire App` vs. `This Endpoint Only`) + `Remember permanently` checkbox
     - Clear **Allow** and **Block** action buttons (with queue badge if multiple prompts are pending).
3. **Anomalies Center (`AnomaliesPage.tsx`):**
   - Filter by severity (`Critical`, `High`, `Medium`, `Low`, `Info`) and Unacknowledged vs. All.
   - Each card explains *why* the anomaly triggered, shows affected app/domain/country, and provides:
     - **Acknowledge** button
     - **Block App** quick action
     - **"Copy for Gemini"** button that copies a structured forensic prompt (referencing the app/domain/IP/timestamp) straight to clipboard!
4. **Settings & MCP Integration (`SettingsPage.tsx`):**
   - Editable `AegisSettings` form (retention days, upload spike threshold MB/min, alert toggles, GeoIP `.mmdb` path).
   - **MCP Server Setup Card:** Displays the exact ready-to-copy JSON MCP configuration block (`aegis-mcp.exe`) so the user can register AegisNet as an MCP server in Antigravity/Gemini in one click!

---

## Phase 6 — Tests & Final Verification

- Write clean **Vitest** unit tests (`ui/src/**/*.test.ts`) covering:
  - Byte/speed formatters & edge cases
  - Mock engine state mutations (creating/toggling/deleting rules, acknowledging anomalies, Ask-to-Connect resolution)
  - GeoIP projection math / filtering logic
- Run and ensure 100% green:
  - `pnpm --dir ui typecheck`
  - `pnpm --dir ui test`
  - `pnpm --dir ui build`
