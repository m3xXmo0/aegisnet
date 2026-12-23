# AegisNet *(Deutsche Version)*

[English](README.md) | **Deutsch**

**Lokaler Windows-Netzwerk-Inspektor, User-Mode-WFP-Firewall & KI-Forensik-MCP-Server** — entwickelt in **Rust**, **Tauri 2** und **React 19 / TypeScript**.

AegisNet liefert die tiefgehenden Analyse- und Firewall-Funktionen kostenpflichtiger Tools (wie Portmaster Plus oder GlassWire) **100 % lokal, kostenlos, ohne Cloud und ohne eigenen Kernel-Treiber**.

---

## Kernfunktionen

- **Echtzeit-Telemetrie & unbegrenzte Historie:** Erfasst pro Prozess exakte Up-/Download-Bytes, Verbindungen und echte Domain-Namen über **Windows ETW** (`Microsoft-Windows-Kernel-Network` + `Microsoft-Windows-DNS-Client`) mit automatischem **IP-Helper-Fallback** im Standardbenutzer-Modus. Alle Daten, stündlichen Rollups und Alerts landen lokal in einer **SQLite-WAL-Datenbank**.
- **User-Mode-WFP-Firewall (ohne Kernel-Treiber):** Blockiert oder erlaubt Apps, Domains (mit automatischer DNS-IP-Nachführung & TTL), IPs, CIDRs und Ports direkt über die native Windows Filtering Platform (`fwpuclnt.dll`) inkl. **IPv4/IPv6-Dual-Stack-Abdeckung** und **Ask-to-Connect**. Vollständig kompatibel mit Windows 11 Secure Boot & HVCI.
- **Absturzsichere dynamische WFP-Session:** Alle Filter laufen in einer dynamischen Windows-WFP-Session. Beendest du AegisNet oder stürzt der Prozess ab, entfernt Windows alle Filter sofort automatisch — dein Internet kann niemals dauerhaft blockiert bleiben.
- **100 % offline GeoIP-Weltkarte:** Visualisiert Zielserver, Länder, Städte und ASNs komplett ohne externe Kartenserver (inkl. eingebautem LAN/CDN-Klassifizierer und optionaler `.mmdb`-Datenbank).
- **Lokale Anomalie-Erkennung:** Warnt bei neuen Apps, neuen Zielländern, Upload-Spikes, unsignierten Netzwerk-Binaries und auffälligen Ports — inklusive Authenticode-/Catalog-Signaturprüfung.
- **Eingebauter MCP-Server (`aegis-mcp.exe`):** Stellt 7 Read-Only-Forensik-Tools und 3 Ressourcen per stdio JSON-RPC 2.0 bereit, damit **Gemini / Antigravity** deine lokale Netzwerk-Historie direkt analysieren kann.

---

## Projektstruktur

```text
aegisnet/
├── crates/
│   ├── aegis-types/      # Gefrorener IPC- & DTO-Vertrag (gespiegelt in ui/src/types/ipc.ts)
│   ├── aegis-core/       # Windows ETW (Network + DNS), IP-Helper, Authenticode, GeoIP, Anomalien
│   ├── aegis-firewall/   # User-Mode WFP, Dual-Stack-Filter, Domain-DNS-TTL, Ask-to-Connect
│   ├── aegis-storage/    # SQLite-WAL-Zeitreihen, stündliche Rollups, Pagination, Retention
│   └── aegis-mcp/        # Eigenständiger Read-Only MCP-Server (stdio JSON-RPC 2.0)
├── src-tauri/            # Tauri-2-Desktop-App, atomare IPC-Commands, System Tray
├── ui/                   # React 19 + TypeScript + Vite Dark-Mode-Dashboard
├── ARCHITECTURE.md       # Technische Systemarchitektur
├── MANUAL.md             # User Manual (English)
└── MANUAL.de.md          # Benutzerhandbuch (Deutsch)
```

---

## Schnellstart

### Fertigen Windows-Installer nutzen
Lade `AegisNet_0.1.0_x64-setup.exe` über die [GitHub-Releases](../../releases) herunter (oder baue den Installer lokal unter `target\release\bundle\nsis\`).

Einfach installieren und für volle ETW-Bytecounts + aktive WFP-Firewall **als Administrator** starten (Details siehe [MANUAL.de.md](MANUAL.de.md)).

> **Beta- & Windows-SmartScreen-Hinweis:** AegisNet befindet sich im **Beta-Stadium (`v0.1.0-beta`)** und die Release-Binaries sind ohne kommerzielles EV-Code-Signing-Zertifikat unsigniert. Windows Defender SmartScreen zeigt beim ersten Start daher ggf. eine Warnung („Unbekannter Herausgeber“) — klicke auf **Weitere Informationen → Trotzdem ausführen** oder baue die App direkt aus dem Quellcode.

### Aus dem Quellcode bauen

**Voraussetzungen (Windows 10/11 x64):**
- Rust (`rustup`, MSVC-Toolchain) & Visual Studio 2022 C++ Build Tools
- Node.js + `pnpm`

```powershell
# UI-Abhängigkeiten installieren
pnpm --dir ui install

# Entwicklungsmodus starten (UI + Tauri-Backend)
pnpm tauri:dev

# Release-Binaries (Desktop-App + MCP-Server) bauen
cargo build --release -p aegisnet-app -p aegis-mcp

# Windows-NSIS-Installer bauen
.\ui\node_modules\.bin\tauri.cmd build --bundles nsis
```

---

## Tests & Qualitätssicherung

```powershell
# Rust-Tests (Workspace) & Clippy ohne Warnungen
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Frontend Typecheck, Vitest-Suite & Production-Build
pnpm --dir ui typecheck
pnpm --dir ui test
pnpm --dir ui build

# Live-ETW- & Dual-Stack-WFP-Tests (nur in Administrator-PowerShell)
cargo test -p aegis-core -p aegis-firewall -- --ignored
```

---

## MCP-Server für Gemini / Antigravity

Trage `aegis-mcp.exe` als lokalen `stdio`-MCP-Server ein (liest automatisch `%APPDATA%\AegisNet\aegisnet.db` im Read-Only-Modus):

```json
{
  "mcpServers": {
    "aegisnet": {
      "command": "C:\\Pfad\\Zu\\aegis-mcp.exe",
      "args": []
    }
  }
}
```

Optional lässt sich der Datenbankpfad per `--db <pfad>` oder Umgebungsvariable `AEGISNET_DB_PATH` überschreiben.

---

## Weiterführende Dokumentation

- **[MANUAL.de.md](MANUAL.de.md)** *(Deutsch)* / **[MANUAL.md](MANUAL.md)** *(English)* — Vollständiges Handbuch zu Einrichtung, Firewall-Regeln, GeoIP, System Tray, MCP-Tools & Fehlerbehebung.
- **[ARCHITECTURE.md](ARCHITECTURE.md)** — Architektur, Datenfluss und Windows-API-Design.

## Lizenz

MIT
