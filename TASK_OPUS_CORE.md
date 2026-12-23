# TASK_OPUS_CORE.md — Rust Systems Core, WFP Firewall, Storage & MCP Server

**Assigned To:** Claude Code (Opus 5.6)  
**Branch / Worktree:** `feat/opus-core`  
**Owned Directories:** `crates/aegis-storage/`, `crates/aegis-core/`, `crates/aegis-firewall/`, `crates/aegis-mcp/`, `src-tauri/`  
**Do NOT modify:** `ui/` (owned by Codex in parallel)

---

## Mission

Build a production-grade, blazingly fast, zero-paywall Windows Network Inspector, Application Firewall, and AI Forensics MCP Server in **Rust**. Every component must compile cleanly on Windows (`x86_64-pc-windows-msvc`), handle non-elevated vs. elevated execution gracefully, avoid memory/handle leaks via RAII, and be backed by thorough unit & integration tests.

Execute the 5 phases below in order. After each phase, run `cargo test --workspace` and `cargo clippy --workspace` and ensure everything passes cleanly before moving to the next phase.

---

## Phase 1 — `crates/aegis-storage`: High-Throughput SQLite WAL Forensics Store

Implement a complete, battle-tested SQLite storage layer in `crates/aegis-storage`:

1. **Schema & Migrations (`migrations.rs`)**
   - `connections`: `id`, `pid`, `exe_path`, `app_name`, `publisher`, `is_signed`, `protocol`, `direction`, `local_ip`, `local_port`, `remote_ip`, `remote_port`, `domain`, `country_code`, `country_name`, `city`, `latitude`, `longitude`, `asn`, `org`, `bytes_sent`, `bytes_received`, `action`, `first_seen_ms`, `last_seen_ms`, `is_active`.
   - `throughput_samples`: `timestamp_ms PRIMARY KEY`, `upload_bps`, `download_bps`, `active_connections`, `blocked_count`.
   - `bandwidth_rollups_hourly`: `(bucket_start_ms, exe_path, domain, country_code)` composite key with `bytes_sent`, `bytes_received`, `connection_count`, `blocked_count` for instant 7d/30d/All-time analytics.
   - `firewall_rules`: mirrors `FirewallRule` cleanly with indexed `enabled`, `priority`, `exe_path`.
   - `anomaly_alerts`: mirrors `AnomalyAlert` with indexed `timestamp_ms`, `acknowledged`, `severity`.
   - `known_apps` & `known_app_countries`: baseline tables used by the anomaly detector to detect first-seen apps and first-seen countries per app.
   - `settings`: JSON key-value persistence for `AegisSettings`.
   - Add proper composite indexes so queries over 1M+ rows remain sub-15ms.

2. **Batch Writer & Retention**
   - Implement transactional batch upsert (`upsert_connections_batch`, `insert_throughput_sample`, `record_hourly_rollup`).
   - Implement `prune_old_data(retention_days: u32)` to clean expired connections/samples while keeping hourly rollups compact.

3. **Analytical Queries**
   - Implement all query methods matching `aegis-types`:
     - `query_connections(&ConnectionQuery)` (search across app name, exe_path, domain, remote_ip; filter by range, country, action, active_only; sort by `last_seen_ms DESC` with limit/offset).
     - `query_app_summaries(TimeRange)` returning `Vec<AppTrafficSummary>` with summed bytes, unique domain/country counts, and resolved firewall status.
     - `query_geo_nodes(TimeRange)` returning `Vec<GeoMapNode>` grouped by `(country_code, city)` with top 5 domains and top 5 apps per node.
     - `query_throughput_series(TimeRange)` (downsampled cleanly for long ranges like 7d/30d so charts always get ~120–300 smooth points).
     - Full CRUD for `FirewallRule`, `AnomalyAlert` (including `acknowledge_anomaly`), and `AegisSettings`.

4. **Tests:** Write at least 10 unit tests against `AegisStore::open_in_memory()` covering rollups, filtering, GeoIP node aggregation, firewall rule persistence, and retention pruning.

---

## Phase 2 — `crates/aegis-core`: Windows ETW Network + DNS Collector, Process Metadata, GeoIP & Anomaly Engine

Implement the native Windows telemetry engine in `crates/aegis-core`:

1. **Elevation Detection (`elevation.rs`)**
   - Implement real `is_process_elevated() -> bool` using Win32 `OpenProcessToken` + `GetTokenInformation(TokenElevation)` wrapped in RAII handle guards.

2. **Process Resolver & Authenticode Verification (`process.rs`)**
   - Resolve `pid -> ProcessInfo` with an in-memory TTL cache (invalidated when PID exits/reuses).
   - Use `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`.
   - Verify digital signature status (`is_signed`) and extract publisher name (via WinTrust / Authenticode or PE version info fallback, gracefully handling system/protected processes like `System` PID 4 without panicking).

3. **Real-Time Network & DNS Capture (`collector.rs`)**
   - **Elevated Mode (ETW):**
     - Start a real-time ETW trace session (`StartTraceW` / `EnableTraceEx2` / `OpenTraceW` / `ProcessTrace` on a dedicated OS thread with clean `ControlTraceW(EVENT_TRACE_CONTROL_STOP)` on drop/shutdown).
     - Subscribe to:
       1. Kernel Network events (`Microsoft-Windows-Kernel-Network` or `NT Kernel Logger` `EVENT_TRACE_FLAG_NETWORK_TCPIP`) for `TcpIpSend`, `TcpIpRecv`, `TcpIpConnect`, `TcpIpDisconnect`, `UdpIpSend`, `UdpIpRecv` (both IPv4 and IPv6) with exact PID and byte counts!
       2. DNS Client events (`Microsoft-Windows-DNS-Client`, GUID `{1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}`) to capture DNS query results and populate a thread-safe `DashMap`/LRU `IpToDomainCache` (IP -> domain name with TTL).
   - **Universal / Non-Elevated Fallback (`iphelper.rs`):**
     - Implement `GetExtendedTcpTable` (`TCP_TABLE_OWNER_PID_ALL`, IPv4 + IPv6) and `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`) polling (every 1s) so AegisNet IMMEDIATELY discovers all live Windows connections even when launched without Administrator privileges (and complements ETW with initial state on startup!).
   - **Flow Table & Per-Second Bandwidth Estimator (`flow_table.rs`)**
     - Track active 5-tuple flows `(pid, proto, local, remote)`, compute rolling `upload_bps` / `download_bps`, emit a `ThroughputSample` every 1 second, and mark idle flows inactive after timeout.

4. **Offline GeoIP & ASN Resolver (`geoip.rs`)**
   - Support loading standard **MaxMind MMDB** files (`GeoLite2-City.mmdb` / `DB-IP Lite` via `maxminddb` crate) when configured or found in `%APPDATA%\AegisNet\geoip\`.
   - Include a smart built-in fallback classifier for RFC1918/link-local/loopback (`Local Network`) + well-known public DNS/CDN prefixes (Cloudflare, Google, AWS, Microsoft, Fastly, Akamai, etc.) so GeoIP works out-of-the-box even before the user drops in a `.mmdb` file!

5. **Local Anomaly Detection Engine (`anomaly.rs`)**
   - Implement real-time heuristic detectors with cooldown/deduplication:
     - `NewAppFirstSeen`: an executable makes its first outbound internet connection.
     - `NewCountryContacted`: a known app connects to a country it has never contacted before.
     - `UploadSpike`: an app exceeds `settings.upload_spike_threshold_mb_per_min` within a rolling 60s window.
     - `UnsignedAppNetwork`: an unsigned executable outside Windows system folders connects externally.
     - `SuspiciousPort`: outbound connections to uncommon/risky ports (e.g. 4444, 1337, 6667, 9001, 23, 3389 outbound) when not allowlisted.
   - Write comprehensive unit tests for flow aggregation, DNS cache correlation, GeoIP fallback, and every anomaly detector.

---

## Phase 3 — `crates/aegis-firewall`: User-Mode Windows Filtering Platform (WFP) Engine

Implement a real, rock-solid **User-Mode WFP** firewall in `crates/aegis-firewall` (NO custom kernel driver required!):

1. **WFP Session & Sublayer Management (`wfp.rs`)**
   - Open WFP engine via `FwpmEngineOpen0` (with RAII `Drop` cleanup).
   - Register a dedicated AegisNet Provider (`FWPM_PROVIDER0`) and Sublayer (`FWPM_SUBLAYER0`) with deterministic static GUIDs so AegisNet ONLY touches its own filters and NEVER corrupts Windows Defender Firewall rules!
   - Support transactional filter updates (`FwpmTransactionBegin0` / `Commit0` / `Abort0`).
   - Clean up stale AegisNet filters on startup and sync all enabled `FirewallRule`s into WFP filters at `FWPM_LAYER_ALE_AUTH_CONNECT_V4/V6` and `FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`.

2. **Rule Compilation**
   - Map `FirewallRuleTarget` cleanly to WFP conditions:
     - `exe_path` -> `FwpmGetAppIdFromFileName0` -> `FWPM_CONDITION_ALE_APP_ID`
     - `remote_ip` / `remote_cidr` -> `FWPM_CONDITION_IP_REMOTE_ADDRESS` (IPv4 & IPv6)
     - `remote_port` -> `FWPM_CONDITION_IP_REMOTE_PORT`
     - `protocol` -> `FWPM_CONDITION_IP_PROTOCOL`
     - `domain` -> dynamically resolved via `IpToDomainCache` (update WFP IP filters when DNS resolves new IPs for a blocked domain!)
   - Support graceful dry-run / non-elevated mode: if `!is_elevated`, store & evaluate rules in memory/SQLite and return a clear, structured error or warning rather than crashing.

3. **Ask-to-Connect Queue (`ask_queue.rs`)**
   - When `ask_to_connect_enabled` is true and an unknown executable initiates outbound traffic without a matching rule:
     - Emit an `AskToConnectPrompt` event to the UI (deduplicated per executable/endpoint).
     - When `resolve_prompt(AskToConnectDecision)` arrives, optionally create a persistent (or session-scoped) rule and apply it via WFP immediately.

4. **Tests:** Unit tests for rule matching precedence, CIDR parsing, domain-to-IP dynamic rule expansion, and Ask-to-Connect state machine.

---

## Phase 4 — `crates/aegis-mcp`: Standalone MCP Server (stdio JSON-RPC 2.0) for Gemini

Build a clean, spec-compliant **Model Context Protocol (MCP)** server in `crates/aegis-mcp` so the user can plug AegisNet straight into **Antigravity / Gemini**:

1. **Protocol (`protocol.rs`)**
   - Read newline-delimited JSON-RPC 2.0 messages from `stdin`, write responses ONLY to `stdout` (all logs strictly to `stderr`).
   - Support `initialize`, `notifications/initialized`, `ping`, `tools/list`, `tools/call`, and `resources/list` / `resources/read`.

2. **MCP Tools (`tools.rs`)** — backed by shared read-only SQLite access to `%APPDATA%\AegisNet\aegisnet.db` (configurable via `--db <path>` or `AEGISNET_DB_PATH`):
   - `get_network_overview(range)` — summary KPIs, total upload/download, active/blocked counts, unread anomalies.
   - `get_top_bandwidth_apps(range, limit, sort_by)` — top apps ranked by upload, download, or total bytes.
   - `query_connections(range, search, app_name, country_code, action, limit)` — forensic connection search with domains, GeoIP, and byte totals.
   - `get_geo_breakdown(range)` — traffic & unique apps grouped by country/ASN.
   - `list_anomalies(limit, unacknowledged_only)` — recent security/telemetry anomalies.
   - `list_firewall_rules(enabled_only)` — inspect active firewall rules.
   - `explain_host(host_or_ip)` — aggregates every local app that ever contacted a given IP or domain, total bytes exchanged, countries/ASNs, and any related anomalies.

3. **Tests:** Integration tests feeding JSON-RPC `initialize`, `tools/list`, and `tools/call` payloads through the handler against a populated in-memory/temp SQLite DB and asserting valid MCP responses.

---

## Phase 5 — `src-tauri`: Live Engine Integration & System Tray

Wire everything together in `src-tauri/src/`:
1. Replace `AppState::new_scaffold()` with real `AegisStore` (in `%APPDATA%\AegisNet\aegisnet.db`), live `TelemetryEngine` (ETW + IP Helper + DNS + GeoIP + Anomaly detector), and `FirewallEngine` (User-Mode WFP).
2. Add a background Tokio task pushing:
   - `aegis://throughput-tick` once per second
   - `aegis://connection-upsert` (batched/throttled cleanly so WebView2 stays 60 FPS)
   - `aegis://anomaly-alert` on new anomalies
   - `aegis://ask-to-connect` on new unknown apps
3. Add a clean Windows **System Tray** icon with quick actions: Open Dashboard, Toggle Firewall, Toggle Ask-to-Connect, Quit (closing the window minimizes to tray if desired).
4. Ensure `cargo check --workspace`, `cargo test --workspace`, and `cargo clippy --workspace` all succeed with zero errors.
