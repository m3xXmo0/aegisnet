//! The live telemetry engine: wires capture, enrichment and anomaly detection together.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aegis_types::{
    AegisSettings, AnomalyAlert, ConnectionRecord, GeoInfo, ProcessInfo, ThroughputSample,
};
use anyhow::{Context, Result};

use crate::anomaly::AnomalyEngine;
use crate::collector::{CaptureEvent, EtwSession};
use crate::dns::{DnsAnswer, IpToDomainCache};
use crate::flow_table::FlowTable;
use crate::geoip::GeoResolver;
use crate::process::ProcessResolver;
use crate::{iphelper, is_process_elevated, lock, read, write, TelemetryEngine};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const ENRICH_INTERVAL: Duration = Duration::from_millis(250);
/// Own addresses change when an adapter or VPN connects.
const ADDRESS_REFRESH: Duration = Duration::from_secs(10);
/// Oldest alerts are dropped beyond this if nobody drains them.
const MAX_QUEUED_ALERTS: usize = 1000;

/// Telemetry engine for the local Windows machine.
///
/// Elevated, it captures exact traffic through ETW. Otherwise, or if ETW fails, it discovers
/// connections by polling the IP Helper API once per second, without byte counts or domains.
pub struct WindowsTelemetryEngine {
    shared: Arc<Shared>,
    elevated: bool,
    workers: Mutex<Option<Workers>>,
}

type DnsListener = Box<dyn Fn(&DnsAnswer) + Send + Sync>;

struct Shared {
    flows: Mutex<FlowTable>,
    dns: IpToDomainCache,
    dns_listener: RwLock<Option<DnsListener>>,
    processes: ProcessResolver,
    geo: GeoResolver,
    anomalies: Mutex<AnomalyEngine>,
    alerts: Mutex<VecDeque<AnomalyAlert>>,
    latest: Mutex<Option<ThroughputSample>>,
    own_addresses: RwLock<HashSet<IpAddr>>,
}

impl WindowsTelemetryEngine {
    /// `baseline` maps the lowercase paths of apps that were online before to the countries they
    /// contacted. An empty map reports every app as new once.
    pub fn new(settings: AegisSettings, baseline: HashMap<String, HashSet<String>>) -> Self {
        Self {
            shared: Arc::new(Shared {
                flows: Mutex::default(),
                dns: IpToDomainCache::default(),
                dns_listener: RwLock::default(),
                processes: ProcessResolver::default(),
                geo: GeoResolver::new(settings.geoip_db_path.as_deref()),
                anomalies: Mutex::new(AnomalyEngine::new(settings, baseline)),
                alerts: Mutex::default(),
                latest: Mutex::default(),
                own_addresses: RwLock::default(),
            }),
            elevated: is_process_elevated(),
            workers: Mutex::default(),
        }
    }

    /// Stops port alerts for one executable and remote port.
    pub fn allow_port(&self, exe_path: &str, port: u16) {
        lock(&self.shared.anomalies).allow_port(exe_path, port);
    }

    /// Hands every captured DNS answer to `listener`, replacing the previous one.
    ///
    /// It runs on the capture thread so that domain rules learn an address with the least
    /// possible delay. While it runs no other event is processed, so it must be quick.
    pub fn on_dns_answer(&self, listener: impl Fn(&DnsAnswer) + Send + Sync + 'static) {
        *write(&self.shared.dns_listener) = Some(Box::new(listener));
    }
}

#[async_trait::async_trait]
impl TelemetryEngine for WindowsTelemetryEngine {
    /// Starts capturing. Does nothing if already running.
    async fn start(&self) -> Result<()> {
        let mut workers = lock(&self.workers);
        if workers.is_none() {
            *workers = Some(Workers::start(&self.shared, self.elevated)?);
        }
        Ok(())
    }

    /// Stops capturing and waits until the ETW session is gone. Does nothing if not running.
    async fn stop(&self) -> Result<()> {
        let workers = lock(&self.workers).take();
        tokio::task::spawn_blocking(move || drop(workers))
            .await
            .context("stopping telemetry failed")
    }

    fn is_elevated(&self) -> bool {
        self.elevated
    }

    fn active_connections(&self) -> Vec<ConnectionRecord> {
        lock(&self.shared.flows).records()
    }

    fn latest_sample(&self) -> Option<ThroughputSample> {
        *lock(&self.shared.latest)
    }

    fn resolve_geo(&self, ip: &str) -> Option<GeoInfo> {
        self.shared.geo.resolve(ip.parse().ok()?)
    }

    fn resolve_process(&self, pid: u32) -> Option<ProcessInfo> {
        self.shared.processes.resolve(pid)
    }

    fn describe_program(&self, exe_path: &str) -> ProcessInfo {
        self.shared.processes.describe_program(exe_path)
    }

    fn resolve_domain(&self, ip: &str) -> Option<String> {
        self.shared.dns.lookup(ip.parse().ok()?)
    }

    fn update_settings(&self, settings: AegisSettings) {
        self.shared.geo.configure(settings.geoip_db_path.as_deref());
        lock(&self.shared.anomalies).update_settings(settings);
    }

    fn drain_alerts(&self) -> Vec<AnomalyAlert> {
        lock(&self.shared.alerts).drain(..).collect()
    }
}

/// The background threads. Dropping this stops and joins them.
struct Workers {
    stop: Arc<StopSignal>,
    threads: Vec<JoinHandle<()>>,
}

impl Workers {
    fn start(shared: &Arc<Shared>, elevated: bool) -> Result<Self> {
        shared.refresh_own_addresses();
        let etw = if elevated { start_etw(shared) } else { None };

        let mut workers = Self {
            stop: Arc::default(),
            threads: Vec::new(),
        };
        let (state, stop) = (Arc::clone(shared), Arc::clone(&workers.stop));
        workers.spawn("aegis-sampler", move || state.run_sampler(etw, &stop))?;
        let (state, stop) = (Arc::clone(shared), Arc::clone(&workers.stop));
        workers.spawn("aegis-enrich", move || state.run_enrichment(&stop))?;
        Ok(workers)
    }

    fn spawn(&mut self, name: &str, body: impl FnOnce() + Send + 'static) -> Result<()> {
        let thread = std::thread::Builder::new()
            .name(name.to_owned())
            .spawn(body)
            .with_context(|| format!("starting thread {name} failed"))?;
        self.threads.push(thread);
        Ok(())
    }
}

impl Drop for Workers {
    fn drop(&mut self) {
        self.stop.set();
        for thread in self.threads.drain(..) {
            if thread.join().is_err() {
                tracing::error!("telemetry thread panicked");
            }
        }
    }
}

#[derive(Default)]
struct StopSignal {
    stopped: Mutex<bool>,
    changed: Condvar,
}

impl StopSignal {
    fn set(&self) {
        *lock(&self.stopped) = true;
        self.changed.notify_all();
    }

    fn is_set(&self) -> bool {
        *lock(&self.stopped)
    }

    /// Sleeps for `duration` or until the signal is set. Returns whether it is set.
    fn wait(&self, duration: Duration) -> bool {
        let guard = lock(&self.stopped);
        let (guard, _) = self
            .changed
            .wait_timeout_while(guard, duration, |stopped| !*stopped)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard
    }
}

fn start_etw(shared: &Arc<Shared>) -> Option<EtwSession> {
    let shared = Arc::clone(shared);
    EtwSession::start(move |event| shared.on_capture(event))
        .inspect_err(|error| tracing::warn!(%error, "ETW unavailable, polling connections instead"))
        .ok()
}

impl Shared {
    fn on_capture(&self, event: CaptureEvent) {
        match event {
            CaptureEvent::Network(raw) => {
                let event = raw.orient(&read(&self.own_addresses));
                lock(&self.flows).apply(&event, now_ms());
            }
            CaptureEvent::Dns(answer) => {
                if let Some(listener) = &*read(&self.dns_listener) {
                    listener(&answer);
                }
                self.dns.record(&answer);
            }
        }
    }

    /// Once per second: reconcile with the socket tables and publish a sample.
    fn run_sampler(&self, mut etw: Option<EtwSession>, stop: &StopSignal) {
        let mut last_tick = Instant::now();
        let mut last_refresh = last_tick;
        loop {
            if etw.as_ref().is_some_and(|session| !session.is_running()) {
                tracing::warn!("ETW session ended unexpectedly, polling connections instead");
                etw = None;
            }
            self.sync_sockets(etw.is_some());
            if last_refresh.elapsed() >= ADDRESS_REFRESH {
                self.refresh_own_addresses();
                last_refresh = Instant::now();
            }

            if stop.wait(SAMPLE_INTERVAL.saturating_sub(last_tick.elapsed())) {
                break;
            }
            let elapsed = last_tick.elapsed();
            last_tick = Instant::now();
            let sample = lock(&self.flows).tick(now_ms(), elapsed);
            *lock(&self.latest) = Some(sample);
        }
        // The session goes first, so that no late event reopens a flow.
        drop(etw);
        lock(&self.flows).close_all(now_ms());
        *lock(&self.latest) = None;
    }

    fn sync_sockets(&self, has_etw: bool) {
        match iphelper::snapshot() {
            Ok(mut sockets) => {
                // ETW reports UDP traffic with its real peers, which beats bare local ports.
                if has_etw {
                    sockets.udp.clear();
                }
                let sockets = sockets.tcp.into_iter().chain(sockets.udp);
                lock(&self.flows).sync(sockets, now_ms());
            }
            Err(error) => tracing::warn!(%error, "reading the socket tables failed"),
        }
    }

    fn refresh_own_addresses(&self) {
        match iphelper::local_addresses() {
            Ok(addresses) => *write(&self.own_addresses) = addresses,
            Err(error) => tracing::warn!(%error, "reading own addresses failed"),
        }
    }

    /// Runs apart from the sampler because signature checks can take a while.
    fn run_enrichment(&self, stop: &StopSignal) {
        while !stop.wait(ENRICH_INTERVAL) {
            self.enrich(stop);
        }
    }

    fn enrich(&self, stop: &StopSignal) {
        let pending = lock(&self.flows).pending(now_ms());
        for flow in pending {
            if stop.is_set() {
                return;
            }
            // The domain comes first, so that alerts can name it.
            if let Some(domain) = self.dns.lookup(flow.key.remote.ip()) {
                lock(&self.flows).set_domain(&flow, domain);
            }
            if !flow.needs_process {
                continue;
            }
            // shortcut: a process that exits within about a second of its first packet stays
            // unknown, subscribe to Microsoft-Windows-Kernel-Process if that matters.
            let process = self
                .processes
                .resolve(flow.key.pid)
                .unwrap_or_else(|| exited_process(flow.key.pid));
            let geo = self.geo.resolve(flow.key.remote.ip());
            let record = lock(&self.flows).identify(&flow, process, geo);
            if let Some(record) = record {
                let alerts = lock(&self.anomalies).on_connection(&record, now_ms());
                self.queue_alerts(alerts);
            }
        }

        let uploads = lock(&self.flows).drain_uploads();
        for (process, bytes) in uploads {
            let alert = lock(&self.anomalies).on_upload(&process, bytes, now_ms());
            self.queue_alerts(alert);
        }
    }

    fn queue_alerts(&self, new: impl IntoIterator<Item = AnomalyAlert>) {
        let mut alerts = lock(&self.alerts);
        alerts.extend(new);
        let excess = alerts.len().saturating_sub(MAX_QUEUED_ALERTS);
        alerts.drain(..excess);
    }
}

fn exited_process(pid: u32) -> ProcessInfo {
    ProcessInfo {
        pid,
        name: format!("Exited process (PID {pid})"),
        exe_path: String::new(),
        publisher: None,
        is_signed: false,
        icon_base64: None,
    }
}

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::{SocketAddr, TcpListener, TcpStream};

    use aegis_types::{AnomalyKind, Direction, Protocol};

    use super::*;
    use crate::collector::RawNetEvent;
    use crate::flow_table::NetEventKind;

    fn engine() -> WindowsTelemetryEngine {
        WindowsTelemetryEngine::new(AegisSettings::default(), HashMap::new())
    }

    fn wait_for<T>(what: &str, mut probe: impl FnMut() -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(value) = probe() {
                return value;
            }
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    fn find(engine: &WindowsTelemetryEngine, socket: SocketAddr) -> Option<ConnectionRecord> {
        engine.active_connections().into_iter().find(|record| {
            record.local_port == socket.port()
                && record.local_ip == socket.ip().to_string()
                && record.remote_port != 0
        })
    }

    #[tokio::test]
    async fn live_connection_appears_and_disappears() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let (client_addr, server_addr) =
            (client.local_addr().unwrap(), server.local_addr().unwrap());

        let engine = engine();
        engine.start().await.unwrap();
        engine.start().await.unwrap();

        let record = wait_for("the client socket", || find(&engine, client_addr));
        let exe = std::env::current_exe().unwrap();
        assert!(record
            .process
            .exe_path
            .eq_ignore_ascii_case(&exe.to_string_lossy()));
        assert_eq!(
            (record.direction, record.is_active),
            (Direction::Outbound, true)
        );
        assert_eq!(record.geo.unwrap().country_name, "Local Network");
        let server_side = wait_for("the server socket", || find(&engine, server_addr));
        assert_eq!(server_side.direction, Direction::Inbound);
        let sample = wait_for("a sample", || engine.latest_sample());
        assert!(sample.active_connections >= 2);

        drop((client, server));
        wait_for("the close", || {
            find(&engine, client_addr).filter(|r| !r.is_active)
        });

        engine.stop().await.unwrap();
        engine.stop().await.unwrap();
        assert!(engine
            .active_connections()
            .iter()
            .all(|record| !record.is_active));
        assert_eq!(engine.latest_sample(), None);

        engine.start().await.unwrap();
        wait_for("a sample after the restart", || engine.latest_sample());
        engine.stop().await.unwrap();
    }

    #[test]
    fn dns_answer_names_the_flow_and_its_alerts() {
        let engine = engine();
        let shared = &engine.shared;
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        *write(&shared.own_addresses) = HashSet::from(["10.0.0.2".parse().unwrap()]);

        shared.on_capture(CaptureEvent::Dns(DnsAnswer {
            domain: "a.test".to_owned(),
            addresses: vec![ip],
        }));
        shared.on_capture(CaptureEvent::Network(RawNetEvent {
            kind: NetEventKind::Send,
            protocol: Protocol::Tcp,
            pid: std::process::id(),
            bytes: 60 * 1024 * 1024,
            source: "10.0.0.2:50000".parse().unwrap(),
            destination: SocketAddr::new(ip, 4444),
        }));
        shared.enrich(&StopSignal::default());

        let record = engine.active_connections().remove(0);
        assert_eq!(record.domain.as_deref(), Some("a.test"));
        assert_eq!(record.bytes_sent, 60 * 1024 * 1024);
        let alerts = engine.drain_alerts();
        let kinds: Vec<_> = alerts.iter().map(|alert| alert.kind).collect();
        assert_eq!(
            kinds,
            [
                AnomalyKind::NewAppFirstSeen,
                AnomalyKind::UnsignedAppNetwork,
                AnomalyKind::SuspiciousPort,
                AnomalyKind::UploadSpike,
            ]
        );
        assert_eq!(alerts[0].domain.as_deref(), Some("a.test"));
        assert!(engine.drain_alerts().is_empty());
    }

    #[test]
    fn dns_answers_reach_the_listener() {
        let engine = engine();
        let (sender, received) = std::sync::mpsc::channel();
        engine.on_dns_answer(move |answer| sender.send(answer.clone()).unwrap());
        let answer = DnsAnswer {
            domain: "a.test".to_owned(),
            addresses: vec!["203.0.113.7".parse().unwrap()],
        };
        engine.shared.on_capture(CaptureEvent::Dns(answer.clone()));
        assert_eq!(received.try_recv(), Ok(answer.clone()));
        assert_eq!(
            engine.shared.dns.lookup(answer.addresses[0]).as_deref(),
            Some("a.test")
        );
    }

    #[test]
    fn flow_of_an_exited_process_is_kept_without_alerts() {
        let engine = engine();
        engine.shared.on_capture(CaptureEvent::Network(RawNetEvent {
            kind: NetEventKind::Send,
            protocol: Protocol::Udp,
            pid: u32::MAX - 2,
            bytes: 1,
            source: "10.0.0.2:50000".parse().unwrap(),
            destination: "203.0.113.7:443".parse().unwrap(),
        }));
        engine.shared.enrich(&StopSignal::default());
        assert!(engine.active_connections()[0]
            .process
            .name
            .starts_with("Exited process"));
        assert!(engine.drain_alerts().is_empty());
    }

    #[test]
    fn alert_queue_drops_the_oldest() {
        let engine = engine();
        let process = exited_process(1);
        let mut source = AnomalyEngine::new(AegisSettings::default(), HashMap::new());
        let alert = source.on_upload(&process, u64::from(u32::MAX), 0).unwrap();
        for n in 0..MAX_QUEUED_ALERTS as i64 + 5 {
            engine.shared.queue_alerts([AnomalyAlert {
                timestamp_ms: n,
                ..alert.clone()
            }]);
        }
        let alerts = engine.drain_alerts();
        assert_eq!(
            (alerts.len(), alerts[0].timestamp_ms),
            (MAX_QUEUED_ALERTS, 5)
        );
    }

    /// Run from an elevated shell: `cargo test -p aegis-core -- --ignored`
    #[tokio::test]
    #[ignore = "needs Administrator privileges"]
    async fn etw_counts_the_exact_bytes_of_a_loopback_transfer() {
        const SENT: usize = 300_000;
        assert!(
            is_process_elevated(),
            "run this test from an elevated shell"
        );
        let engine = engine();
        engine.start().await.unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        let reader = std::thread::spawn(move || {
            let mut received = vec![0; SENT];
            server.read_exact(&mut received).unwrap();
            server
        });
        client.write_all(&vec![7; SENT]).unwrap();
        let _server = reader.join().unwrap();

        let local = client.local_addr().unwrap();
        wait_for("all bytes", || {
            find(&engine, local).filter(|record| record.bytes_sent == SENT as u64)
        });
        engine.stop().await.unwrap();
    }
}
