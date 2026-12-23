# AegisNet — Benutzerhandbuch *(Deutsche Version)*

[English](MANUAL.md) | **Deutsch**

Dieses Handbuch erklärt Einrichtung, tägliche Nutzung, Firewall-Regeln, Offline-GeoIP, System-Tray-Steuerung und die KI-Forensik per MCP-Server.

---

## 1. Installation & erster Start

### Installation über den Windows-Installer
1. Führe `AegisNet_0.1.0_x64-setup.exe` (im Ordner `target\release\bundle\nsis\`) aus.
2. AegisNet wird als reguläres Windows-Programm installiert und erscheint im **Startmenü** und auf dem **Desktop** mit dem AegisNet-Icon.
3. Du kannst das Icon wie gewohnt an die **Windows-Taskleiste** anheften.

> **Wichtiger Hinweis zu anderen Firewalls:** Beende oder deinstalliere andere Drittanbieter-Firewalls (z. B. Portmaster, Fort Firewall, simplewall), bevor du AegisNet im aktiven Firewall-Modus nutzt, damit nicht zwei WFP-Filter gegeneinander arbeiten. Die normale Windows Defender Firewall kann aktiv bleiben.

### Lokale Speicherorte
- **Datenbank (SQLite WAL):** `%APPDATA%\AegisNet\aegisnet.db`
- **Optionale GeoIP-Datenbanken:** `%APPDATA%\AegisNet\geoip\` (oder beliebiger `.mmdb`-Pfad in den Einstellungen)

---

## 2. Administrator-Modus vs. Standard-Modus

Windows erlaubt Kernel-ETW-Traces und das Schreiben von WFP-Firewall-Filtern nur Prozessen mit **Administratorrechten**. AegisNet erkennt seinen Modus automatisch und zeigt ihn dauerhaft ehrlich in der Sidebar an:

| Modus | Live-Verbindungen | Exakte Bytes & DNS-Domains | Aktive WFP-Blockierung |
| :--- | :---: | :---: | :---: |
| **Elevated (Administrator)** | ✅ ETW + IP Helper | ✅ Ja (Echtzeit-ETW) | ✅ Voll aktiv |
| **Standard Mode (ohne Admin)** | ✅ IP Helper (1s-Poll) | ⚠️ Eingeschränkt | ❌ Nur Monitoring |

### Dauerhaft als Administrator starten
Damit du nicht jedes Mal *Rechtsklick → „Als Administrator ausführen“* klicken musst:
1. Rechtsklick auf die **AegisNet-Verknüpfung** (Desktop oder Startmenü) → **Eigenschaften**.
2. Reiter **Verknüpfung** → **Erweitert…** → Haken bei **„Als Administrator ausführen“** setzen → **OK**.

### Sicherheitsgarantie bei Absturz oder Beenden
AegisNet öffnet eine **dynamische Windows-WFP-Session**. Sobald AegisNet regulär beendet wird oder unerwartet abstürzt, löscht Windows sofort alle von AegisNet gesetzten Filter. Dein PC verliert also niemals dauerhaft den Internetzugang.

---

## 3. Die 7 Ansichten im Überblick

### 1. Overview *(Taste `1`)*
- **KPI-Leiste:** Live-Download/Upload, Gesamtvolumen im gewählten Zeitraum, aktive Verbindungen & Apps, blockierte Versuche & ungelesene Anomalien.
- **Echtzeit-Durchsatz-Chart:** Dual-Area-Graph (**Cyan** = Download, **Violett** = Upload) mit Hover-Tooltip (exakter Zeitstempel, Geschwindigkeit, aktive Verbindungen und geblockte Versuche im jeweiligen Intervall).
- **Top Talkers & Live-Feed:** Die datenintensivsten Programme mit Direkt-Blockieren/Erlauben-Schalter.

### 2. Applications *(Taste `2`)*
- Durchsuchbare, sortierbare Übersicht aller Programme inkl. **Hersteller**, **Authenticode-Signaturstatus**, Download/Upload, Live-Speed, Anzahl kontaktierter Domains & Länder sowie effektivem Firewall-Status.
- **Detail-Drawer:** Klick auf eine App öffnet rechts alle Details (voller Exe-Pfad mit Kopier-Button, alle kontaktierten Domains, Verbindungen, Länder und schnelle Regel-Aktionen).

### 3. Connections *(Taste `3`)*
- Chronologisches Verbindungsprotokoll mit Filtern für **All / Active only / Blocked / Allowed**, **Land**, **Protokoll** (`TCP`, `UDP`, `ICMP`) und Volltextsuche über App, Pfad, Domain und IP:Port.
- Unterstützt seitenweises Nachladen über **„Load older records“** (auch jenseits von 5.000 Einträgen).
- Direktaktionen pro Zeile: **IP blockieren** oder **gesamte App blockieren**.

### 4. World Map *(Taste `4`)*
- **100 % offline** gerenderte Vektor-Weltkarte mit Zoom/Pan und animierten Verbindungsbögen.
- Farbige Zielknoten zeigen Verkehrsaufkommen und geblockte Ziele; Klick auf einen Knoten öffnet das Regions-Panel mit den aktivsten Apps und Domains dieses Standorts sowie direktem Absprung in die gefilterten Connections.

### 5. Firewall *(Taste `5`)*
- **Schutzstatus-Anzeige:** Zeigt transparent den echten WFP-Status (`Active`, `Disabled`, `Monitor Only — Not Elevated` oder `WFP Unavailable` inkl. Fehlerursache) sowie eine Warnung, falls einzelne Regeln übersprungen wurden (z. B. gelöschte `.exe`).
- **Regelliste:** Ein-/Ausschalten, Priorität, Trefferzähler (`Hits`), Ablaufstatus (`Expired`-Kennzeichnung) und Löschen (mit Bestätigung).
- **Neue Regel (`New rule`):** Erstellt benutzerdefinierte Regeln nach **Application** (voller `.exe`-Pfad), **Domain**, **IP / CIDR** (IPv4 & IPv6) oder **Port**, optional mit Protokoll und Priorität (`0–65535`).

### 6. Anomalies *(Taste `6`)*
- Listet automatisch erkannte Sicherheits- und Telemetrie-Ereignisse:
  - **New App First Seen** (Programm baut erstmals externen Traffic auf)
  - **New Country Contacted** (bekannte App kontaktiert ein neues Land)
  - **Upload Spike** (Überschreitung des MB/min-Schwellenwerts)
  - **Unsigned App Network** (unsignierte Binary außerhalb von Windows-Systemordnern)
  - **Suspicious Port** (ausgehende Verbindungen auf riskante Ports wie `4444`, `1337`, `6667`, `9001`, `23`, `3389`)
- Filter nach Schweregrad und **Unread** (lädt auch ältere ungelesene Alerts zuverlässig nach).
- **„Copy for Gemini“:** Kopiert einen fertigen Forensik-Prompt zu genau diesem Alert in die Zwischenablage.

### 7. Settings
- **Standard-Ausgangsrichtlinie** (`Allow`, `Block`, `Ask`), **Aufbewahrungsdauer** (`1–3650` Tage), **Upload-Spike-Schwelle** (`1–100000` MB/min), **GeoIP-`.mmdb`-Pfad**, Benachrichtigungs-Schalter und **MCP-Server-Aktivierung**.
- Zeigt zusätzlich den fertigen JSON-Konfigurationsblock für `aegis-mcp.exe`.

---

## 4. Firewall-Regeln, Prioritäten & Ask-to-Connect

### Wie Regeln ausgewertet werden
1. **Höhere Priorität gewinnt** (größerer Zahlenwert = höhere Priorität, unabhängig von der Erstellreihenfolge).
2. **Bei gleicher Priorität** gilt die feste Sicherheits-Rangfolge:  
   **`Block` > `Allow` > Session-Regel > `Ask`**.
3. **Dual-Stack-Schutz:** IPv4-Regeln erzeugen zusätzlich korrespondierende IPv6-Filter für IPv4-mapped-IPv6-Adressen (`::ffff:0:0/96`), sodass Dual-Stack-Sockets unter Windows nicht an IPv4-Regeln vorbeirutschen.
4. **Domain-Regeln:** Aufgelöste IPs aus ETW-DNS-Antworten werden automatisch in die WFP-Filter übernommen und laufen nach ihrer TTL wieder ab, damit sich ändernde CDN-IPs keine fremden Dienste dauerhaft blockieren.

### Schnellschalter (Quick-Block / Quick-Allow)
Klickst du in Overview, Applications oder Connections auf Blockieren/Erlauben, deaktiviert oder ersetzt AegisNet automatisch widersprechende App-/IP-Regeln der Gegenaktion, sodass ein „Allow“ nach einem vorherigen „Block“ sofort greift.

### Schutz vor Aussperrung
Beim Blockieren kritischer Windows-Systemprozesse (`System`, `svchost.exe`, `lsass.exe`, `services.exe`, `wininit.exe`) zeigt AegisNet eine ausdrückliche Sicherheitsabfrage.

### Ask-to-Connect
Ist **Ask-to-Connect** aktiv, öffnet sich bei unbekannten ausgehenden Programmen ein Entscheidungsdialog mit Prozesspfad, Signaturstatus, Ziel-Domain, IP:Port und Land:
- **Scope:** `Entire App` (gesamtes Programm) oder `This Endpoint Only` (nur dieses Ziel).
- **Remember permanently:** Speichert eine dauerhafte Regel in SQLite; ohne Haken gilt die Entscheidung nur für die laufende Sitzung.

---

## 5. Offline-GeoIP-Datenbank einrichten *(optional)*

AegisNet erkennt lokale Netze (`LAN` / Loopback) sowie große Infrastruktur-/CDN-Bereiche (Cloudflare, Google, AWS, Microsoft, Fastly, Akamai u. a.) bereits ab Werk.  
Für präzise weltweite Stadt- und ASN-Daten:

1. Lade dir eine kostenlose MMDB-Datei herunter, z. B. **MaxMind GeoLite2-City** (`GeoLite2-City.mmdb`) oder **DB-IP City Lite** (`dbip-city-lite-*.mmdb`).
2. Lege die `.mmdb`-Datei in `%APPDATA%\AegisNet\geoip\` ab **oder** trage den vollständigen Pfad unter **Settings → Offline GeoIP database** ein und klicke auf **Save changes**.

---

## 6. System Tray & Tastenkürzel

### System Tray (Taskleisten-Infobereich)
- **Linksklick auf das AegisNet-Icon:** Fenster anzeigen / verstecken.
- **Rechtsklick-Menü:**
  - *Show / Hide AegisNet*
  - *Firewall* (sofort an/aus — synchronisiert sich live mit dem offenen Fenster)
  - *Ask-to-Connect* (sofort an/aus)
  - *Quit* (beendet AegisNet sauber und entfernt die dynamische WFP-Session)

### Tastenkürzel im Dashboard
| Taste | Aktion |
| :--- | :--- |
| `1` bis `6` | Zwischen den Hauptansichten wechseln (`Overview` bis `Anomalies`) |
| `/` oder `Ctrl + K` | Globale Suche fokussieren |
| `Esc` | Aktiven Dialog oder Detail-Drawer schließen |

---

## 7. KI-Forensik über den MCP-Server (`aegis-mcp.exe`)

AegisNet bringt einen eigenen **Read-Only-MCP-Server** mit (`target\release\aegis-mcp.exe`). Er greift niemals schreibend auf die Datenbank oder Firewall zu und respektiert den Schalter **Enable MCP server** in den AegisNet-Einstellungen (ist er deaktiviert, blockt der MCP-Server jeden Datenzugriff).

### Einbindung in Antigravity / Gemini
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

### Verfügbare MCP-Tools
| Tool | Beschreibung |
| :--- | :--- |
| `get_network_overview` | Gesamt-Upload/Download, aktive & blockierte Verbindungen, Anzahl Apps, ungelesene Anomalien & Firewall-Status für ein Zeitfenster (`15m`, `1h`, `24h`, `7d`, `30d`, `all`) |
| `get_top_bandwidth_apps` | Rangliste der Apps nach `total`, `upload` oder `download` inkl. Signatur- & Firewall-Status |
| `query_connections` | Forensische Suche über gespeicherte Verbindungen (Filter: `range`, `search`, `app_name`, `country_code`, `action`, `limit`, `offset`) |
| `get_geo_breakdown` | Zeitfenster-exakte Traffic-Aufschlüsselung nach Land & ASN |
| `list_anomalies` | Sicherheits- und Telemetrie-Alerts (optional `unacknowledged_only: true`) |
| `list_firewall_rules` | Aktive oder alle gespeicherten Firewall-Regeln nach Priorität |
| `explain_host` | Vollständiges Dossier zu einer IP oder Domain (alle lokalen Apps, Subdomains, ausgetauschte Bytes, Erst-/Letztkontakt, Länder, ASNs & zugehörige Alerts) |

### Verfügbare MCP-Ressourcen
- `aegisnet://overview` — 24h-Netzwerkübersicht
- `aegisnet://anomalies` — Aktuelle Sicherheits- & Telemetrie-Alerts
- `aegisnet://firewall-rules` — Alle gespeicherten Firewall-Regeln

### Beispiel-Fragen an Gemini
- *„Welche Programme haben in den letzten 24 Stunden am meisten Daten hochgeladen?“*
- *„Erklär mir den Host `telemetry.example.com` — welche Apps haben ihn wann kontaktiert?“*
- *„Zeig mir alle ungelesenen Anomalien und ob unsignierte Apps ins Ausland gefunkt haben.“*

---

## 8. Fehlerbehebung & FAQ

- **Die Sidebar zeigt „Monitor Only — Not Elevated“:**  
  AegisNet wurde ohne Administratorrechte gestartet. Schließe AegisNet über das System Tray (*Quit*) und starte es **als Administrator**.
- **Die Sidebar zeigt „WFP Unavailable“:**  
  Der Windows-Dienst *Basisfiltermodul (`BFE`)* ist gestoppt oder eine andere Firewall blockiert WFP-Zugriffe. Prüfe in `services.msc`, ob `BFE` läuft, und beende konkurrierende Firewalls.
- **Keine Domain-Namen, nur IP-Adressen sichtbar:**  
  Domain-Korrelation nutzt das Windows-ETW-Ereignisprotokoll (`Microsoft-Windows-DNS-Client`, erfordert Admin-Rechte). Nutzt ein Browser eigenes **DNS-over-HTTPS (DoH)**, umgeht er den Windows-DNS-Client — schalte browser-internes DoH bei Bedarf aus, um Domains auch dort zu sehen.
- **Datenbank sichern oder zurücksetzen:**  
  Beende AegisNet über *Quit* im Tray und kopiere bzw. lösche `%APPDATA%\AegisNet\aegisnet.db` (inkl. eventueller `-wal`/`-shm`-Dateien). Beim nächsten Start legt AegisNet automatisch eine frische Datenbank an.
