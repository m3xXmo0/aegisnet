//! Local heuristic anomaly detectors with deduplication.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::LazyLock;

use aegis_types::{
    AegisSettings, AlertSeverity, AnomalyAlert, AnomalyKind, ConnectionRecord, Direction,
    ProcessInfo,
};

use crate::geoip::{is_local_network, LOCAL_COUNTRY_CODE};
use crate::process::has_known_image;

const MINUTE_MS: i64 = 60_000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const UPLOAD_WINDOW_MS: i64 = MINUTE_MS;
const UPLOAD_COOLDOWN_MS: i64 = 10 * MINUTE_MS;
const PORT_COOLDOWN_MS: i64 = HOUR_MS;
const UNSIGNED_COOLDOWN_MS: i64 = 24 * HOUR_MS;

const RISKY_PORTS: &[(u16, &str, AlertSeverity)] = &[
    (
        23,
        "Telnet, unencrypted remote login",
        AlertSeverity::Medium,
    ),
    (1337, "a common backdoor port", AlertSeverity::High),
    (3389, "Remote Desktop", AlertSeverity::Medium),
    (
        4444,
        "the default port of Metasploit payloads",
        AlertSeverity::High,
    ),
    (
        6667,
        "IRC, often used to control botnets",
        AlertSeverity::Medium,
    ),
    (
        9001,
        "the default port of Tor relays",
        AlertSeverity::Medium,
    ),
    (31337, "a common backdoor port", AlertSeverity::High),
];

/// Microsoft's own Remote Desktop clients, only trusted while their signature is valid.
const RDP_CLIENTS: &[&str] = &["mstsc.exe", "msrdc.exe"];

/// Folders of Windows components. Not all of `%SystemRoot%`: `Windows\Temp` is world-writable.
static SYSTEM_FOLDERS: LazyLock<Vec<String>> = LazyLock::new(|| {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_owned());
    ["System32", "SysWOW64", "SystemApps", "WinSxS"]
        .iter()
        .map(|folder| format!("{root}\\{folder}\\").to_lowercase())
        .collect()
});

/// Detects unusual behaviour of single applications.
///
/// Executables are compared by lowercase path because Windows paths are case-insensitive.
pub struct AnomalyEngine {
    settings: AegisSettings,
    /// Apps that contacted the internet before, with the countries they reached.
    baseline: HashMap<String, HashSet<String>>,
    /// Recent uploads per app as `(timestamp, bytes)`.
    uploads: HashMap<String, VecDeque<(i64, u64)>>,
    /// End of the quiet period per detector, app and port.
    quiet_until: HashMap<(AnomalyKind, String, u16), i64>,
    allowed_ports: HashSet<(String, u16)>,
}

impl AnomalyEngine {
    /// `baseline` maps lowercase executable paths to the countries they contacted before.
    pub fn new(settings: AegisSettings, baseline: HashMap<String, HashSet<String>>) -> Self {
        Self {
            settings,
            baseline,
            uploads: HashMap::new(),
            quiet_until: HashMap::new(),
            allowed_ports: HashSet::new(),
        }
    }

    pub fn update_settings(&mut self, settings: AegisSettings) {
        self.settings = settings;
    }

    /// Stops port alerts for one executable and remote port.
    pub fn allow_port(&mut self, exe_path: &str, port: u16) {
        self.allowed_ports.insert((exe_path.to_lowercase(), port));
    }

    /// Inspects a newly identified connection.
    pub fn on_connection(&mut self, record: &ConnectionRecord, now_ms: i64) -> Vec<AnomalyAlert> {
        let Ok(remote) = record.remote_ip.parse::<IpAddr>() else {
            return Vec::new();
        };
        // An empty path means the process was gone before it could be identified.
        if record.direction != Direction::Outbound || record.process.exe_path.is_empty() {
            return Vec::new();
        }
        let mut alerts = Vec::new();
        if !is_local_network(remote) {
            alerts.extend(self.check_baseline(record, now_ms));
            alerts.extend(self.check_unsigned(record, now_ms));
        }
        if !(remote.is_loopback() || remote.is_unspecified()) {
            alerts.extend(self.check_port(record, now_ms));
        }
        alerts
    }

    /// Adds uploaded bytes and checks the app's rolling 60 second total.
    pub fn on_upload(
        &mut self,
        process: &ProcessInfo,
        bytes: u64,
        now_ms: i64,
    ) -> Option<AnomalyAlert> {
        let app = process.exe_path.to_lowercase();
        let window = self.uploads.entry(app.clone()).or_default();
        window.push_back((now_ms, bytes));
        while window
            .front()
            .is_some_and(|(at, _)| now_ms - at >= UPLOAD_WINDOW_MS)
        {
            window.pop_front();
        }
        let total: u64 = window.iter().map(|(_, bytes)| bytes).sum();

        // A threshold of zero turns the detector off.
        let limit_mb = u64::from(self.settings.upload_spike_threshold_mb_per_min);
        if limit_mb == 0
            || total <= limit_mb * 1024 * 1024
            || self.is_quiet(AnomalyKind::UploadSpike, app, 0, UPLOAD_COOLDOWN_MS, now_ms)
        {
            return None;
        }
        Some(alert(
            AnomalyKind::UploadSpike,
            AlertSeverity::High,
            format!("Upload spike by {}", process.name),
            format!(
                "{} sent {} MB within one minute (limit: {limit_mb} MB).",
                process.name,
                total / (1024 * 1024)
            ),
            process,
            now_ms,
        ))
    }

    /// First internet contact of an app, or a new country for a known one.
    fn check_baseline(&mut self, record: &ConnectionRecord, now_ms: i64) -> Option<AnomalyAlert> {
        let process = &record.process;
        let geo = record
            .geo
            .as_ref()
            .filter(|geo| geo.country_code != LOCAL_COUNTRY_CODE);
        let country = geo.map(|geo| geo.country_code.clone());
        let app = process.exe_path.to_lowercase();

        // The baseline learns even while an alert type is switched off, so switching it on later
        // does not report everything that happened before.
        let Some(countries) = self.baseline.get_mut(&app) else {
            self.baseline.insert(app, country.into_iter().collect());
            return self.settings.alert_on_new_app.then(|| {
                connection_alert(
                    AnomalyKind::NewAppFirstSeen,
                    AlertSeverity::Info,
                    format!("New app online: {}", process.name),
                    format!(
                        "{} connected to {} for the first time.",
                        process.name,
                        target(record)
                    ),
                    record,
                    now_ms,
                )
            });
        };
        let geo = geo?;
        // The first country that can be determined is the app's normal one.
        let has_reference = !countries.is_empty();
        let is_new = countries.insert(geo.country_code.clone());
        (is_new && has_reference && self.settings.alert_on_new_country).then(|| {
            connection_alert(
                AnomalyKind::NewCountryContacted,
                AlertSeverity::Low,
                format!(
                    "{} contacted a new country: {}",
                    process.name, geo.country_name
                ),
                format!(
                    "{} connected to {} in {}, where it never connected before.",
                    process.name,
                    target(record),
                    geo.country_name
                ),
                record,
                now_ms,
            )
        })
    }

    fn check_unsigned(&mut self, record: &ConnectionRecord, now_ms: i64) -> Option<AnomalyAlert> {
        let process = &record.process;
        let app = process.exe_path.to_lowercase();
        // Without a readable image the signature is unknown rather than missing.
        if process.is_signed
            || !has_known_image(process)
            || SYSTEM_FOLDERS.iter().any(|folder| app.starts_with(folder))
            || self.is_quiet(
                AnomalyKind::UnsignedAppNetwork,
                app,
                0,
                UNSIGNED_COOLDOWN_MS,
                now_ms,
            )
        {
            return None;
        }
        Some(connection_alert(
            AnomalyKind::UnsignedAppNetwork,
            AlertSeverity::Medium,
            format!("Unsigned app online: {}", process.name),
            format!(
                "{} has no valid digital signature and connected to {}.",
                process.exe_path,
                target(record)
            ),
            record,
            now_ms,
        ))
    }

    fn check_port(&mut self, record: &ConnectionRecord, now_ms: i64) -> Option<AnomalyAlert> {
        let process = &record.process;
        let port = record.remote_port;
        let (_, purpose, severity) = RISKY_PORTS.iter().find(|(risky, ..)| *risky == port)?;
        let app = process.exe_path.to_lowercase();
        let is_rdp_client = port == 3389
            && process.is_signed
            && RDP_CLIENTS
                .iter()
                .any(|name| process.name.eq_ignore_ascii_case(name));
        if is_rdp_client
            || self.allowed_ports.contains(&(app.clone(), port))
            || self.is_quiet(
                AnomalyKind::SuspiciousPort,
                app,
                port,
                PORT_COOLDOWN_MS,
                now_ms,
            )
        {
            return None;
        }
        Some(connection_alert(
            AnomalyKind::SuspiciousPort,
            *severity,
            format!("{} uses risky port {port}", process.name),
            format!(
                "{} connected to {}. Port {port} is {purpose}.",
                process.name,
                target(record)
            ),
            record,
            now_ms,
        ))
    }

    /// Whether this alert was raised recently. If not, starts its cooldown.
    fn is_quiet(
        &mut self,
        kind: AnomalyKind,
        app: String,
        port: u16,
        cooldown_ms: i64,
        now_ms: i64,
    ) -> bool {
        self.quiet_until.retain(|_, until| *until > now_ms);
        let key = (kind, app, port);
        if self.quiet_until.contains_key(&key) {
            return true;
        }
        self.quiet_until.insert(key, now_ms + cooldown_ms);
        false
    }
}

fn target(record: &ConnectionRecord) -> String {
    match &record.domain {
        Some(domain) => format!("{domain} ({})", record.remote_ip),
        None => record.remote_ip.clone(),
    }
}

fn connection_alert(
    kind: AnomalyKind,
    severity: AlertSeverity,
    title: String,
    description: String,
    record: &ConnectionRecord,
    now_ms: i64,
) -> AnomalyAlert {
    AnomalyAlert {
        remote_ip: Some(record.remote_ip.clone()),
        domain: record.domain.clone(),
        country_code: record.geo.as_ref().map(|geo| geo.country_code.clone()),
        ..alert(kind, severity, title, description, &record.process, now_ms)
    }
}

fn alert(
    kind: AnomalyKind,
    severity: AlertSeverity,
    title: String,
    description: String,
    process: &ProcessInfo,
    now_ms: i64,
) -> AnomalyAlert {
    AnomalyAlert {
        id: uuid::Uuid::new_v4().to_string(),
        kind,
        severity,
        title,
        description,
        app_name: process.name.clone(),
        exe_path: process.exe_path.clone(),
        remote_ip: None,
        domain: None,
        country_code: None,
        timestamp_ms: now_ms,
        acknowledged: false,
    }
}

#[cfg(test)]
mod tests {
    use aegis_types::{GeoInfo, Protocol, RuleAction};

    use super::*;

    const APP: &str = "C:\\Apps\\tool.exe";
    const MB: u64 = 1024 * 1024;

    fn engine() -> AnomalyEngine {
        AnomalyEngine::new(AegisSettings::default(), HashMap::new())
    }

    /// An engine that already knows `APP` from connections to Germany.
    fn trained() -> AnomalyEngine {
        let countries = HashSet::from(["DE".to_owned()]);
        AnomalyEngine::new(
            AegisSettings::default(),
            HashMap::from([(APP.to_lowercase(), countries)]),
        )
    }

    fn connection(country: &str) -> ConnectionRecord {
        ConnectionRecord {
            id: "1".to_owned(),
            process: ProcessInfo {
                pid: 100,
                name: "tool.exe".to_owned(),
                exe_path: APP.to_owned(),
                publisher: None,
                is_signed: true,
                icon_base64: None,
            },
            protocol: Protocol::Tcp,
            direction: Direction::Outbound,
            local_ip: "10.0.0.2".to_owned(),
            local_port: 50000,
            remote_ip: "203.0.113.7".to_owned(),
            remote_port: 443,
            domain: Some("a.test".to_owned()),
            geo: Some(GeoInfo {
                country_code: country.to_owned(),
                country_name: format!("Country {country}"),
                city: None,
                latitude: 0.0,
                longitude: 0.0,
                asn: None,
                org: None,
            }),
            bytes_sent: 0,
            bytes_received: 0,
            upload_bps: 0,
            download_bps: 0,
            action: RuleAction::Allow,
            first_seen_ms: 0,
            last_seen_ms: 0,
            is_active: true,
        }
    }

    fn kinds(alerts: &[AnomalyAlert]) -> Vec<AnomalyKind> {
        alerts.iter().map(|alert| alert.kind).collect()
    }

    #[test]
    fn new_app_is_reported_once_with_its_target() {
        let mut engine = engine();
        let alerts = engine.on_connection(&connection("DE"), 5);
        assert_eq!(kinds(&alerts), [AnomalyKind::NewAppFirstSeen]);
        let alert = &alerts[0];
        assert_eq!((alert.exe_path.as_str(), alert.timestamp_ms), (APP, 5));
        assert_eq!(alert.remote_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(alert.domain.as_deref(), Some("a.test"));
        assert_eq!(alert.country_code.as_deref(), Some("DE"));

        let mut again = connection("DE");
        again.process.exe_path = APP.to_uppercase();
        assert!(
            engine.on_connection(&again, 6).is_empty(),
            "path case does not matter"
        );
    }

    #[test]
    fn stored_baseline_suppresses_the_new_app_alert() {
        assert!(trained().on_connection(&connection("DE"), 0).is_empty());
    }

    #[test]
    fn local_traffic_does_not_make_an_app_known() {
        let mut engine = engine();
        let mut local = connection(LOCAL_COUNTRY_CODE);
        local.remote_ip = "192.168.1.10".to_owned();
        assert!(engine.on_connection(&local, 0).is_empty());
        let alerts = engine.on_connection(&connection("DE"), 0);
        assert_eq!(kinds(&alerts), [AnomalyKind::NewAppFirstSeen]);
    }

    #[test]
    fn inbound_and_unidentified_connections_are_ignored() {
        let mut engine = engine();
        let mut inbound = connection("DE");
        inbound.direction = Direction::Inbound;
        inbound.remote_port = 4444;
        assert!(engine.on_connection(&inbound, 0).is_empty());

        let mut unidentified = connection("DE");
        unidentified.process.exe_path.clear();
        assert!(engine.on_connection(&unidentified, 0).is_empty());
    }

    #[test]
    fn new_country_is_reported_once_per_country() {
        let mut engine = trained();
        let alerts = engine.on_connection(&connection("FR"), 0);
        assert_eq!(kinds(&alerts), [AnomalyKind::NewCountryContacted]);
        assert_eq!(alerts[0].country_code.as_deref(), Some("FR"));
        assert!(engine.on_connection(&connection("FR"), 1).is_empty());
        assert_eq!(engine.on_connection(&connection("JP"), 2).len(), 1);
    }

    #[test]
    fn first_country_of_a_known_app_is_only_learned() {
        let mut engine = engine();
        let mut unknown_location = connection("DE");
        unknown_location.geo = None;
        engine.on_connection(&unknown_location, 0);
        assert!(engine.on_connection(&connection("DE"), 1).is_empty());
        assert_eq!(engine.on_connection(&connection("FR"), 2).len(), 1);
    }

    #[test]
    fn disabled_alerts_still_train_the_baseline() {
        let quiet = AegisSettings {
            alert_on_new_app: false,
            alert_on_new_country: false,
            ..Default::default()
        };
        let mut engine = AnomalyEngine::new(quiet, HashMap::new());
        assert!(engine.on_connection(&connection("DE"), 0).is_empty());
        assert!(engine.on_connection(&connection("FR"), 0).is_empty());

        engine.update_settings(AegisSettings::default());
        assert!(engine.on_connection(&connection("FR"), 0).is_empty());
        assert_eq!(engine.on_connection(&connection("JP"), 0).len(), 1);
    }

    #[test]
    fn upload_spike_sums_a_rolling_minute() {
        let mut engine = engine();
        let process = connection("DE").process;
        assert!(engine.on_upload(&process, 30 * MB, 0).is_none());
        assert!(
            engine.on_upload(&process, 20 * MB, 30_000).is_none(),
            "at the limit"
        );
        // The first upload has left the window by now.
        assert!(engine.on_upload(&process, 30 * MB, 60_000).is_none());
        let alert = engine.on_upload(&process, 1, 61_000).unwrap();
        assert_eq!(alert.kind, AnomalyKind::UploadSpike);
        assert!(alert.description.contains("50 MB"));
    }

    #[test]
    fn upload_spike_respects_cooldown_settings_and_app() {
        let mut engine = engine();
        let process = connection("DE").process;
        assert!(engine.on_upload(&process, 60 * MB, 0).is_some());
        assert!(engine.on_upload(&process, 60 * MB, 1_000).is_none());
        let other = ProcessInfo {
            exe_path: "C:\\other.exe".to_owned(),
            ..process.clone()
        };
        assert!(engine.on_upload(&other, 60 * MB, 1_000).is_some());
        assert!(engine
            .on_upload(&process, 60 * MB, UPLOAD_COOLDOWN_MS)
            .is_some());

        engine.update_settings(AegisSettings {
            upload_spike_threshold_mb_per_min: 0,
            ..Default::default()
        });
        assert!(engine
            .on_upload(&process, 999 * MB, 3 * UPLOAD_COOLDOWN_MS)
            .is_none());
    }

    #[test]
    fn unsigned_app_is_reported_once_a_day() {
        let mut engine = trained();
        let mut unsigned = connection("DE");
        unsigned.process.is_signed = false;
        assert_eq!(
            kinds(&engine.on_connection(&unsigned, 0)),
            [AnomalyKind::UnsignedAppNetwork]
        );
        assert!(engine.on_connection(&unsigned, HOUR_MS).is_empty());
        assert_eq!(
            engine.on_connection(&unsigned, UNSIGNED_COOLDOWN_MS).len(),
            1
        );
    }

    #[test]
    fn unsigned_detector_spares_system_folders_but_not_windows_temp() {
        let root = std::env::var("SystemRoot").unwrap();
        let mut engine = engine();
        let mut check = |path: String| {
            let mut unsigned = connection("DE");
            unsigned.process.is_signed = false;
            unsigned.process.exe_path = path;
            kinds(&engine.on_connection(&unsigned, 0)).contains(&AnomalyKind::UnsignedAppNetwork)
        };
        assert!(!check(format!("{root}\\SYSTEM32\\driver.exe")));
        assert!(
            !check("svchost.exe".to_owned()),
            "signature unknown, not missing"
        );
        assert!(check(format!("{root}\\Temp\\dropper.exe")));
        assert!(check(format!("{root}\\System32evil\\x.exe")));
    }

    #[test]
    fn risky_ports_are_reported_per_port_with_cooldown() {
        let mut engine = trained();
        for (port, ..) in RISKY_PORTS {
            let mut risky = connection("DE");
            risky.remote_port = *port;
            let alerts = engine.on_connection(&risky, 0);
            assert_eq!(kinds(&alerts), [AnomalyKind::SuspiciousPort], "port {port}");
            assert!(engine.on_connection(&risky, 1).is_empty());
            assert_eq!(engine.on_connection(&risky, PORT_COOLDOWN_MS).len(), 1);
        }
    }

    #[test]
    fn risky_ports_count_inside_the_lan_but_not_on_loopback() {
        let mut engine = engine();
        let mut risky = connection(LOCAL_COUNTRY_CODE);
        risky.remote_port = 23;
        risky.remote_ip = "127.0.0.1".to_owned();
        assert!(engine.on_connection(&risky, 0).is_empty());
        risky.remote_ip = "192.168.1.1".to_owned();
        assert_eq!(
            kinds(&engine.on_connection(&risky, 0)),
            [AnomalyKind::SuspiciousPort]
        );
    }

    #[test]
    fn allowlisted_ports_stay_silent() {
        let mut engine = trained();
        let mut risky = connection("DE");
        risky.remote_port = 9001;
        engine.allow_port(&APP.to_uppercase(), 9001);
        assert!(engine.on_connection(&risky, 0).is_empty());

        risky.remote_port = 4444;
        assert_eq!(
            engine.on_connection(&risky, 0).len(),
            1,
            "only the allowed port"
        );
    }

    #[test]
    fn rdp_client_is_allowed_only_while_signed() {
        let mut engine = trained();
        let mut rdp = connection("DE");
        rdp.remote_port = 3389;
        rdp.process.name = "mstsc.exe".to_owned();
        assert!(engine.on_connection(&rdp, 0).is_empty());
        rdp.process.is_signed = false;
        let alerts = engine.on_connection(&rdp, 0);
        assert!(kinds(&alerts).contains(&AnomalyKind::SuspiciousPort));
    }
}
