# AegisNet — User Manual

**English** | [Deutsch](MANUAL.de.md)

This manual covers installation, everyday usage, firewall rules and precedence, offline GeoIP setup, system tray controls, and AI network forensics via the built-in MCP server.

---

## 1. Installation & First Launch

### Installing via Windows Setup
1. Run `AegisNet_0.1.0_x64-setup.exe` (located in `target\release\bundle\nsis\`).
2. AegisNet installs as a standard Windows desktop application with Start Menu and Desktop shortcuts.
3. You can pin the AegisNet icon directly to your **Windows taskbar**.

> **Note on other firewalls:** Quit or uninstall competing third-party firewalls (such as Portmaster, Fort Firewall, or simplewall) before enabling active enforcement in AegisNet so two WFP engines do not conflict. The built-in Windows Defender Firewall can stay enabled.

### Local Data Locations
- **Database (SQLite WAL):** `%APPDATA%\AegisNet\aegisnet.db`
- **Optional GeoIP databases:** `%APPDATA%\AegisNet\geoip\` (or any `.mmdb` path configured in Settings)

---

## 2. Administrator Mode vs. Standard Mode

Windows restricts kernel ETW network sessions and WFP filter writes to **Administrator** processes. AegisNet detects its privilege state automatically and reports the real enforcement status in the sidebar at all times:

| Mode | Live Connections | Exact Bytes & DNS Domains | Active WFP Blocking |
| :--- | :---: | :---: | :---: |
| **Elevated (Administrator)** | ✅ ETW + IP Helper | ✅ Yes (real-time ETW) | ✅ Fully enforced |
| **Standard Mode (Non-Elevated)** | ✅ IP Helper (1s poll) | ⚠️ Limited | ❌ Monitor only |

### Always Launch Elevated
To avoid right-clicking *Run as administrator* every time:
1. Right-click the **AegisNet** shortcut (Desktop or Start Menu) → **Properties**.
2. Open the **Shortcut** tab → **Advanced…** → check **Run as administrator** → **OK**.

### Crash-Safe Dynamic WFP Session
AegisNet uses a **dynamic Windows WFP session**. Whenever AegisNet exits cleanly or terminates unexpectedly, Windows automatically deletes every AegisNet filter. Your PC can never be left permanently locked out of the network.

---

## 3. Dashboard Views

### 1. Overview *(Key `1`)*
- **KPI Strip:** Live download/upload speed, total volume in the selected time range, active connections and apps, blocked attempts, and unread anomalies.
- **Real-Time Throughput Chart:** Dual-area chart (**Cyan** = Download, **Violet** = Upload) with hover crosshair showing exact timestamp, throughput, active connections, and per-interval blocked attempts.
- **Top Talkers & Live Activity:** Highest-bandwidth apps with instant quick-block/allow controls.

### 2. Applications *(Key `2`)*
- Searchable, sortable breakdown of every executable including **publisher**, **Authenticode signature status**, download/upload totals, live rate, contacted domains/countries, and effective firewall status.
- **Detail Drawer:** Click any application to inspect its full path (with copy button), contacted domains, active and historical connections, countries, and quick rule actions.

### 3. Connections *(Key `3`)*
- Chronological connection log with filters for **All / Active only / Blocked / Allowed**, **Country**, **Protocol** (`TCP`, `UDP`, `ICMP`), and full-text search across app, path, domain, and IP:Port.
- Supports offset pagination via **Load older records** (scales cleanly beyond 5,000 rows).
- Row actions: **Block IP** or **Block entire app** in one click.

### 4. World Map *(Key `4`)*
- **100% offline** vector world map with zoom/pan controls and animated connection arcs.
- Glowing proportional nodes highlight traffic hotspots and blocked destinations; clicking any node opens a regional inspector panel listing top apps and domains with a one-click jump to filtered Connections.

### 5. Firewall *(Key `5`)*
- **Honest Enforcement Banner:** Displays the actual Windows WFP state (`Active`, `Disabled`, `Monitor Only — Not Elevated`, or `WFP Unavailable` with the underlying error) plus a warning if any rules were skipped (for example, a missing executable).
- **Rules Table:** Enable/disable switches, priority, hit counters, clear **Expired** badges, and delete confirmation.
- **Create Rule (`New rule`):** Build custom rules by **Application** (full `.exe` path), **Domain**, **IP / CIDR** (IPv4 or IPv6), or **Port**, with optional protocol and priority (`0–65535`).

### 6. Anomalies *(Key `6`)*
- Automatically surfaces local heuristic alerts:
  - **New App First Seen** (executable opens its first external connection)
  - **New Country Contacted** (known app reaches a country for the first time)
  - **Upload Spike** (exceeds configured MB/min rolling threshold)
  - **Unsigned App Network** (unsigned binary outside Windows system directories)
  - **Suspicious Port** (outbound traffic to risky ports such as `4444`, `1337`, `6667`, `9001`, `23`, `3389`)
- Supports severity filtering and a dedicated **Unread** filter (loads older unread alerts even beyond 200 newer entries).
- **Copy for Gemini:** Copies a structured forensic prompt for that exact alert straight to your clipboard.

### 7. Settings
- Configure **Default outbound policy** (`Allow`, `Block`, `Ask`), **History retention** (`1–3650` days), **Upload spike threshold** (`1–100000` MB/min), **Offline GeoIP `.mmdb` path**, alert toggles, and **MCP server access**.
- Includes a ready-to-copy JSON snippet for connecting `aegis-mcp.exe`.

---

## 4. Firewall Rules, Precedence & Ask-to-Connect

### Rule Evaluation Precedence
1. **Higher priority number wins**, regardless of creation order.
2. **At equal priority**, safety precedence applies:  
   **`Block` > `Allow` > Session rule > `Ask`**.
3. **Dual-Stack Coverage:** IPv4 rules automatically compile matching IPv6 ALE filters for IPv4-mapped IPv6 addresses (`::ffff:0:0/96`), preventing Windows dual-stack sockets from bypassing IPv4 rules.
4. **Domain Rules:** IPs resolved via ETW DNS events are merged into WFP filters dynamically and expire according to their TTL so rotating CDN IPs do not linger forever.

### Quick-Block & Quick-Allow
Using the quick toggle on Overview, Applications, or Connections automatically disables or replaces conflicting app/IP rules of the opposite action so switching from Block back to Allow takes effect immediately.

### Critical System Process Protection
Attempting to block core Windows binaries (`System`, `svchost.exe`, `lsass.exe`, `services.exe`, `wininit.exe`) prompts for explicit confirmation first.

### Ask-to-Connect
When **Ask-to-Connect** is enabled, unknown outbound executables trigger a live decision dialog displaying process path, signature state, destination domain, IP:Port, and country:
- **Scope:** `Entire App` or `This Endpoint Only`.
- **Remember permanently:** Persists the decision to SQLite; unchecked applies for the current session only.

---

## 5. Offline GeoIP Database Setup *(Optional)*

Out of the box, AegisNet classifies private/local networks (`LAN` / loopback) and major cloud/CDN ranges (Cloudflare, Google, AWS, Microsoft, Fastly, Akamai, etc.).  
For full city-level and ASN accuracy worldwide:

1. Download a free MMDB file such as **MaxMind GeoLite2-City** (`GeoLite2-City.mmdb`) or **DB-IP City Lite** (`dbip-city-lite-*.mmdb`).
2. Place the `.mmdb` file in `%APPDATA%\AegisNet\geoip\` **or** enter its full path under **Settings → Offline GeoIP database** and click **Save changes**.

---

## 6. System Tray & Keyboard Shortcuts

### System Tray
- **Left-click tray icon:** Show or hide the AegisNet window.
- **Right-click menu:**
  - *Show / Hide AegisNet*
  - *Firewall* (toggles live and syncs immediately with the dashboard)
  - *Ask-to-Connect* (toggles live and syncs immediately)
  - *Quit* (cleanly stops ETW telemetry and tears down the dynamic WFP session)

### Keyboard Shortcuts
| Shortcut | Action |
| :--- | :--- |
| `1` – `6` | Switch between primary views (`Overview` through `Anomalies`) |
| `/` or `Ctrl + K` | Focus global search |
| `Esc` | Close active dialog or detail drawer |

---

## 7. AI Forensics via MCP Server (`aegis-mcp.exe`)

AegisNet ships a standalone **read-only MCP server** (`target\release\aegis-mcp.exe`). It never modifies the database or firewall rules and respects the **Enable MCP server** toggle in Settings (when disabled, all data access is refused).

### Connecting to Antigravity / Gemini
```json
{
  "mcpServers": {
    "aegisnet": {
      "command": "D:\\projekte\\aegisnet\\target\\release\\aegis-mcp.exe",
      "args": []
    }
  }
}
```

### Exposed MCP Tools
| Tool | Description |
| :--- | :--- |
| `get_network_overview` | Total upload/download bytes, active & blocked connections, app count, unread anomalies, and firewall state for a time range (`15m`, `1h`, `24h`, `7d`, `30d`, `all`) |
| `get_top_bandwidth_apps` | Top applications ranked by `total`, `upload`, or `download` with publisher, signature, and firewall status |
| `query_connections` | Forensic connection search (`range`, `search`, `app_name`, `country_code`, `action`, `limit`, `offset`) |
| `get_geo_breakdown` | Window-accurate traffic breakdown grouped by country and ASN |
| `list_anomalies` | Recent security and telemetry alerts (supports `unacknowledged_only: true`) |
| `list_firewall_rules` | Stored or currently enforced firewall rules ordered by priority |
| `explain_host` | Full dossier for an IP or domain (every local app that contacted it, subdomains, total bytes, first/last contact, countries, ASNs, and alerts) |

### Exposed MCP Resources
- `aegisnet://overview` — 24-hour network overview
- `aegisnet://anomalies` — Recent security and telemetry alerts
- `aegisnet://firewall-rules` — All stored firewall rules

### Example Prompts for Gemini
- *"Which applications uploaded the most data in the last 24 hours?"*
- *"Explain host `telemetry.example.com` — which local apps contacted it and when?"*
- *"List all unread anomalies and tell me if any unsigned apps connected abroad."*

---

## 8. Troubleshooting & FAQ

- **Sidebar shows "Monitor Only — Not Elevated":**  
  AegisNet was started as a standard user. Exit via the system tray (*Quit*) and launch AegisNet **as Administrator**.
- **Sidebar shows "WFP Unavailable":**  
  The Windows *Base Filtering Engine (`BFE`)* service may be stopped, or another firewall is conflicting with WFP. Verify `BFE` is running in `services.msc` and exit competing firewalls.
- **Only IP addresses appear, no domain names:**  
  Domain resolution relies on Windows ETW (`Microsoft-Windows-DNS-Client`, requires Administrator rights). If a browser uses its own built-in **DNS-over-HTTPS (DoH)**, it bypasses the Windows DNS client; disable browser-level DoH if you want full domain visibility.
- **Backing up or resetting the database:**  
  Exit AegisNet via *Quit* in the tray, then back up or delete `%APPDATA%\AegisNet\aegisnet.db` (along with any `-wal`/`-shm` sidecar files). AegisNet creates a fresh database on the next launch.
