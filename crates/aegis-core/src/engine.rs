//! The live telemetry engine: wires capture, enrichment and anomaly detection together.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aegis_types::{
    AegisSettings, AnomalyAlert, ConnectionRecord, GeoInfo, ProcessInfo, ThroughputSample,
};
use anyhow::{Context, Result};

use crate::anomaly::AnomalyEngine;
use crate::collector::{CaptureEvent, EtwSession};
use crate::dns::{DnsAnswer, IpToDomainCache};
use crate::flow_table::{FlowTable, IntervalSample};
use crate::geoip::GeoResolver;
use crate::process::ProcessResolver;
use crate::{iphelper, is_process_elevated, lock, read, write, TelemetryEngine};

const SAMPLE_INTERVAL: Duration = Duration::from_secs(1);
const ENRICH_INTERVAL: Duration = Duration::from_millis(250);
/// Own addresses change when an adapter or VPN connects.
const ADDRESS_REFRESH: Duration = Duration::from_secs(10);
/// Oldest alerts are dropped beyond this if nobody drains them.
const MAX_QUEUED_ALERTS: usize = 1000;
/// One hour. Oldest samples are dropped beyond this if nobody drains them.
const MAX_QUEUED_SAMPLES: usize = 3600;
/// DNS answers that may wait for the listener.
const MAX_QUEUED_ANSWERS: usize = 1024;

/// Telemetry engine for the local Windows machine.
///
/// Elevated, it captures exact traffic through ETW. Otherwise, or if ETW fails, it discovers
/// connections by polling the IP Helper API once per second, without byte counts or domains.
pub struct WindowsTelemetryEngine {
    shared: Arc<Shared>,
    elevated: bool,
    lifecycle: Arc<Lifecycle>,
}

type DnsListener = Box<dyn Fn(&DnsAnswer) + Send + Sync>;

struct Shared {
    flows: Mutex<FlowTable>,
    dns: IpToDomainCache,
    dns_listener: RwLock<Option<DnsListener>>,
    /// Answers the listener was too slow for since the last tick.
    missed_answers: AtomicU64,
    processes: ProcessResolver,
    geo: GeoResolver,
    anomalies: Mutex<AnomalyEngine>,
    alerts: Mutex<VecDeque<AnomalyAlert>>,
    latest: Mutex<Option<ThroughputSample>>,
    samples: Mutex<VecDeque<IntervalSample>>,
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
                missed_answers: AtomicU64::default(),
                processes: ProcessResolver::default(),
                geo: GeoResolver::new(settings.geoip_db_path.as_deref()),
                anomalies: Mutex::new(AnomalyEngine::new(settings, baseline)),
                alerts: Mutex::default(),
                latest: Mutex::default(),
                samples: Mutex::default(),
                own_addresses: RwLock::default(),
            }),
            elevated: is_process_elevated(),
            lifecycle: Arc::default(),
        }
    }

    /// Stops port alerts for one executable and remote port.
    pub fn allow_port(&self, exe_path: &str, port: u16) {
        lock(&self.shared.anomalies).allow_port(exe_path, port);
    }

    /// Hands every captured DNS answer to `listener`, replacing the previous one.
    ///
    /// It runs on a thread of its own, right after the capture. Answers are dropped with a warning
    /// if it falls more than `MAX_QUEUED_ANSWERS` behind.
    pub fn on_dns_answer(&self, listener: impl Fn(&DnsAnswer) + Send + Sync + 'static) {
        *write(&self.shared.dns_listener) = Some(Box::new(listener));
    }
}

#[async_trait::async_trait]
impl TelemetryEngine for WindowsTelemetryEngine {
    /// Starts capturing, after a stop in progress has finished. Does nothing if already running.
    async fn start(&self) -> Result<()> {
        let (lifecycle, shared) = (Arc::clone(&self.lifecycle), Arc::clone(&self.shared));
        let elevated = self.elevated;
        tokio::task::spawn_blocking(move || lifecycle.start(|| Workers::start(&shared, elevated)))
            .await
            .context("starting telemetry failed")?
    }

    /// Stops capturing and waits until the ETW session is gone, also if another call is already
    /// stopping it. Does nothing if not running.
    async fn stop(&self) -> Result<()> {
        let lifecycle = Arc::clone(&self.lifecycle);
        tokio::task::spawn_blocking(move || lifecycle.stop())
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

    fn drain_samples(&self) -> Vec<IntervalSample> {
        lock(&self.shared.samples).drain(..).collect()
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

/// Serializes starting and stopping.
///
/// Both belong on a blocking thread, where they reach their end even if the caller is cancelled.
#[derive(Default)]
struct Lifecycle {
    phase: Mutex<Phase>,
    changed: Condvar,
}

#[derive(Default)]
enum Phase {
    #[default]
    Stopped,
    Starting,
    Running(Workers),
    Stopping,
}

impl Lifecycle {
    /// Launches the workers unless they are running.
    fn start(&self, launch: impl FnOnce() -> Result<Workers>) -> Result<()> {
        let mut phase = self.settled();
        if matches!(*phase, Phase::Running(_)) {
            return Ok(());
        }
        *phase = Phase::Starting;
        drop(phase);
        let mut transition = Transition::to_stopped(self);
        transition.target = Phase::Running(launch()?);
        Ok(())
    }

    /// Returns once no worker is left.
    fn stop(&self) {
        let mut phase = self.settled();
        if let Phase::Running(workers) = std::mem::take(&mut *phase) {
            *phase = Phase::Stopping;
            drop(phase);
            let _transition = Transition::to_stopped(self);
            drop(workers);
        }
    }

    /// Waits until nobody is starting or stopping.
    fn settled(&self) -> MutexGuard<'_, Phase> {
        self.changed
            .wait_while(lock(&self.phase), |phase| {
                matches!(phase, Phase::Starting | Phase::Stopping)
            })
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// Enters `target` when dropped, so that no error or panic leaves the engine between two phases.
struct Transition<'a> {
    lifecycle: &'a Lifecycle,
    target: Phase,
}

impl<'a> Transition<'a> {
    fn to_stopped(lifecycle: &'a Lifecycle) -> Self {
        Self {
            lifecycle,
            target: Phase::Stopped,
        }
    }
}

impl Drop for Transition<'_> {
    fn drop(&mut self) {
        *lock(&self.lifecycle.phase) = std::mem::take(&mut self.target);
        self.lifecycle.changed.notify_all();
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
        let mut workers = Self {
            stop: Arc::default(),
            threads: Vec::new(),
        };
        // The ETW session owns the only sender, so the listener thread ends with it.
        let (answers, queue) = mpsc::sync_channel(MAX_QUEUED_ANSWERS);
        let (state, stop) = (Arc::clone(shared), Arc::clone(&workers.stop));
        workers.spawn("aegis-dns", move || state.run_dns_listener(&queue, &stop))?;
        let etw = elevated.then(|| start_etw(shared, answers)).flatten();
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
            .unwrap_or_else(PoisonError::into_inner);
        *guard
    }
}

fn start_etw(shared: &Arc<Shared>, answers: SyncSender<DnsAnswer>) -> Option<EtwSession> {
    let shared = Arc::clone(shared);
    EtwSession::start(move |event| shared.on_capture(event, &answers))
        .inspect_err(|error| tracing::warn!(%error, "ETW unavailable, polling connections instead"))
        .ok()
}

impl Shared {
    /// Runs on the capture thread: ETW drops events if this ever waits for something slow.
    fn on_capture(&self, event: CaptureEvent, answers: &SyncSender<DnsAnswer>) {
        match event {
            CaptureEvent::Network(raw) => {
                let event = raw.orient(&read(&self.own_addresses));
                lock(&self.flows).apply(&event, now_ms());
            }
            CaptureEvent::Dns(answer) => {
                self.dns.record(&answer);
                if let Err(TrySendError::Full(_)) = answers.try_send(answer) {
                    self.missed_answers.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    /// Feeds the listener until the capture ends.
    fn run_dns_listener(&self, answers: &Receiver<DnsAnswer>, stop: &StopSignal) {
        for answer in answers {
            if stop.is_set() {
                return;
            }
            if let Some(listener) = &*read(&self.dns_listener) {
                // One bad answer must not end the feed.
                if catch_unwind(AssertUnwindSafe(|| listener(&answer))).is_err() {
                    tracing::error!("DNS listener panicked");
                }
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
            let now = Instant::now();
            let sample = self.take_sample(now - last_tick);
            last_tick = now;
            *lock(&self.latest) = Some(sample.throughput);

            let missed = self.missed_answers.swap(0, Ordering::Relaxed);
            if missed > 0 {
                tracing::warn!(
                    missed,
                    "the DNS listener is too slow, domain rules have gaps"
                );
            }
        }
        // The session goes first, so that no late event reopens a flow.
        drop(etw);
        // The bytes since the last tick count too. Up to a second of them was still buffered by
        // ETW, so a shorter interval would show a peak that never was.
        self.take_sample(last_tick.elapsed().max(SAMPLE_INTERVAL));
        lock(&self.flows).close_all(now_ms());
        *lock(&self.latest) = None;
    }

    fn take_sample(&self, elapsed: Duration) -> IntervalSample {
        let sample = lock(&self.flows).tick(now_ms(), elapsed);
        push_bounded(&self.samples, [sample], MAX_QUEUED_SAMPLES);
        sample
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
        push_bounded(&self.alerts, new, MAX_QUEUED_ALERTS);
    }
}

/// Appends to a queue, whose oldest entries give way beyond `limit`.
fn push_bounded<T>(queue: &Mutex<VecDeque<T>>, new: impl IntoIterator<Item = T>, limit: usize) {
    let mut queue = lock(queue);
    queue.extend(new);
    let excess = queue.len().saturating_sub(limit);
    queue.drain(..excess);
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
    use std::sync::atomic::AtomicBool;

    use aegis_types::{AnomalyKind, Direction, Protocol};

    use super::*;
    use crate::collector::RawNetEvent;
    use crate::flow_table::NetEventKind;

    fn engine() -> WindowsTelemetryEngine {
        WindowsTelemetryEngine::new(AegisSettings::default(), HashMap::new())
    }

    /// Captures an event while nobody listens to DNS answers.
    fn capture(engine: &WindowsTelemetryEngine, event: CaptureEvent) {
        engine.shared.on_capture(event, &mpsc::sync_channel(1).0);
    }

    fn answer(domain: &str) -> DnsAnswer {
        DnsAnswer {
            domain: domain.to_owned(),
            addresses: vec!["203.0.113.7".parse().unwrap()],
        }
    }

    fn upload(bytes: u32) -> CaptureEvent {
        CaptureEvent::Network(RawNetEvent {
            kind: NetEventKind::Send,
            protocol: Protocol::Tcp,
            pid: std::process::id(),
            bytes,
            source: "10.0.0.2:50000".parse().unwrap(),
            destination: "203.0.113.7:4444".parse().unwrap(),
        })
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

    /// One thread that takes a while to end, and a flag that tells whether it lives.
    fn slow_workers() -> (Workers, Arc<AtomicBool>) {
        let alive = Arc::new(AtomicBool::new(true));
        let mut workers = Workers {
            stop: Arc::default(),
            threads: Vec::new(),
        };
        let (stop, flag) = (Arc::clone(&workers.stop), Arc::clone(&alive));
        let body = move || {
            while !stop.wait(Duration::from_secs(60)) {}
            std::thread::sleep(Duration::from_millis(300));
            flag.store(false, Ordering::SeqCst);
        };
        workers.spawn("slow", body).unwrap();
        (workers, alive)
    }

    fn run_slow_workers(engine: &WindowsTelemetryEngine) -> Arc<AtomicBool> {
        let (workers, alive) = slow_workers();
        engine.lifecycle.start(|| Ok(workers)).unwrap();
        alive
    }

    /// Begins to stop the engine and returns as soon as its threads were told to end.
    fn begin_stop(engine: &Arc<WindowsTelemetryEngine>) -> tokio::task::JoinHandle<Result<()>> {
        let stopping = Arc::clone(engine);
        let task = tokio::spawn(async move { stopping.stop().await });
        wait_for("the stop to begin", || {
            matches!(*lock(&engine.lifecycle.phase), Phase::Stopping).then_some(())
        });
        task
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_during_a_stop_waits_for_the_old_threads() {
        let engine = Arc::new(engine());
        let alive = run_slow_workers(&engine);
        let stop = begin_stop(&engine);
        engine.start().await.unwrap();
        assert!(!alive.load(Ordering::SeqCst), "two runs overlap");
        stop.await.unwrap().unwrap();
        wait_for("a sample of the new run", || engine.latest_sample());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn start_after_a_cancelled_stop_waits_for_the_old_threads() {
        let engine = Arc::new(engine());
        let alive = run_slow_workers(&engine);
        begin_stop(&engine).abort();
        engine.start().await.unwrap();
        assert!(!alive.load(Ordering::SeqCst), "two runs overlap");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn every_stop_returns_only_after_the_threads_ended() {
        let engine = Arc::new(engine());
        let alive = run_slow_workers(&engine);
        let first = begin_stop(&engine);
        engine.stop().await.unwrap();
        assert!(
            !alive.load(Ordering::SeqCst),
            "the second stop did not wait"
        );
        first.await.unwrap().unwrap();
    }

    #[test]
    fn calls_during_a_start_wait_for_it() {
        let lifecycle = Lifecycle::default();
        let (workers, alive) = slow_workers();
        std::thread::scope(|scope| {
            let (lifecycle, alive) = (&lifecycle, &alive);
            let (starting, started) = mpsc::channel();
            scope.spawn(move || {
                let launch = || {
                    starting.send(()).unwrap();
                    std::thread::sleep(Duration::from_millis(100));
                    Ok(workers)
                };
                lifecycle.start(launch).unwrap();
            });
            started.recv().unwrap();
            assert!(matches!(*lock(&lifecycle.phase), Phase::Starting));
            lifecycle.start(|| panic!("launched twice")).unwrap();
            lifecycle.stop();
            assert!(!alive.load(Ordering::SeqCst), "the stop missed the start");
        });
        assert!(matches!(*lock(&lifecycle.phase), Phase::Stopped));
    }

    #[test]
    fn failed_or_panicking_start_can_be_repeated() {
        let lifecycle = Lifecycle::default();
        assert!(lifecycle.start(|| anyhow::bail!("no luck")).is_err());
        let panicking = AssertUnwindSafe(|| lifecycle.start(|| panic!("worse")));
        assert!(catch_unwind(panicking).is_err());
        lifecycle.start(|| Ok(slow_workers().0)).unwrap();
        assert!(matches!(*lock(&lifecycle.phase), Phase::Running(_)));
        lifecycle.stop();
    }

    #[test]
    fn slow_dns_listener_does_not_hold_up_capture() {
        const EXCESS: usize = 10;
        let engine = engine();
        let (release, blocked) = mpsc::channel::<()>();
        let blocked = Mutex::new(blocked);
        engine.on_dns_answer(move |_| {
            let _ = lock(&blocked).recv();
        });
        let (answers, queue) = mpsc::sync_channel(MAX_QUEUED_ANSWERS);
        let shared = Arc::clone(&engine.shared);
        let listener =
            std::thread::spawn(move || shared.run_dns_listener(&queue, &StopSignal::default()));

        let shared = Arc::clone(&engine.shared);
        let (done, captured) = mpsc::channel();
        std::thread::spawn(move || {
            for _ in 0..MAX_QUEUED_ANSWERS + EXCESS {
                shared.on_capture(CaptureEvent::Dns(answer("a.test")), &answers);
            }
            done.send(())
        });
        let captured = captured.recv_timeout(Duration::from_secs(2));
        drop(release);
        captured.expect("the capture thread waits for the listener");
        listener.join().unwrap();

        // The listener may have taken one answer out of the queue before it blocked.
        let missed = engine.shared.missed_answers.load(Ordering::Relaxed) as usize;
        assert!((EXCESS - 1..=EXCESS).contains(&missed), "missed {missed}");
        assert_eq!(
            engine
                .shared
                .dns
                .lookup("203.0.113.7".parse().unwrap())
                .unwrap(),
            "a.test"
        );
    }

    #[test]
    fn panicking_dns_listener_gets_the_next_answer() {
        let engine = engine();
        let (sender, received) = mpsc::channel();
        engine.on_dns_answer(move |answer| {
            sender.send(answer.domain.clone()).unwrap();
            assert_ne!(answer.domain, "bad.test");
        });
        let (answers, queue) = mpsc::sync_channel(2);
        for domain in ["bad.test", "good.test"] {
            engine
                .shared
                .on_capture(CaptureEvent::Dns(answer(domain)), &answers);
        }
        drop(answers);
        engine
            .shared
            .run_dns_listener(&queue, &StopSignal::default());
        assert_eq!(
            received.try_iter().collect::<Vec<_>>(),
            ["bad.test", "good.test"]
        );
    }

    #[test]
    fn dns_listener_ends_with_the_stop_signal_despite_a_full_queue() {
        let engine = engine();
        engine.on_dns_answer(|_| panic!("called after the stop"));
        let (answers, queue) = mpsc::sync_channel(1);
        engine
            .shared
            .on_capture(CaptureEvent::Dns(answer("a.test")), &answers);
        let stop = StopSignal::default();
        stop.set();
        // `answers` is still open, so only the signal can end this.
        engine.shared.run_dns_listener(&queue, &stop);
    }

    #[test]
    fn no_sampled_byte_is_lost_between_two_drains() {
        let engine = engine();
        let stop = StopSignal::default();
        std::thread::scope(|scope| {
            scope.spawn(|| engine.shared.run_sampler(None, &stop));
            for bytes in [1_000, 200, 30] {
                capture(&engine, upload(bytes));
                let before = engine.latest_sample();
                wait_for("the next tick", || {
                    engine.latest_sample().filter(|s| Some(*s) != before)
                });
            }
            // Too late for a regular tick.
            capture(&engine, upload(4));
            stop.set();
        });

        let samples = engine.drain_samples();
        // A tick right between a capture and its wait adds an empty sample.
        let sent = samples.iter().map(|sample| sample.bytes_sent);
        let sent: Vec<u64> = sent.filter(|&bytes| bytes > 0).collect();
        assert_eq!(sent, [1_000, 200, 30, 4]);
        assert!(samples
            .iter()
            .all(|sample| sample.interval >= SAMPLE_INTERVAL));
        assert!(engine.drain_samples().is_empty());
    }

    #[test]
    fn sample_queue_drops_the_oldest() {
        let engine = engine();
        for bytes in 0..MAX_QUEUED_SAMPLES as u32 + 5 {
            capture(&engine, upload(bytes));
            engine.shared.take_sample(SAMPLE_INTERVAL);
        }
        let samples = engine.drain_samples();
        assert_eq!(
            (samples.len(), samples[0].bytes_sent),
            (MAX_QUEUED_SAMPLES, 5)
        );
    }

    #[test]
    fn dns_answer_names_the_flow_and_its_alerts() {
        let engine = engine();
        let shared = &engine.shared;
        *write(&shared.own_addresses) = HashSet::from(["10.0.0.2".parse().unwrap()]);

        capture(&engine, CaptureEvent::Dns(answer("a.test")));
        capture(&engine, upload(60 * 1024 * 1024));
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
        let (sender, received) = mpsc::channel();
        engine.on_dns_answer(move |answer| sender.send(answer.clone()).unwrap());
        let answer = answer("a.test");
        let (answers, queue) = mpsc::sync_channel(1);
        engine
            .shared
            .on_capture(CaptureEvent::Dns(answer.clone()), &answers);
        drop(answers);
        engine
            .shared
            .run_dns_listener(&queue, &StopSignal::default());
        assert_eq!(received.try_recv(), Ok(answer.clone()));
        assert_eq!(
            engine.shared.dns.lookup(answer.addresses[0]).as_deref(),
            Some("a.test")
        );
    }

    #[test]
    fn flow_of_an_exited_process_is_kept_without_alerts() {
        let engine = engine();
        let event = CaptureEvent::Network(RawNetEvent {
            kind: NetEventKind::Send,
            protocol: Protocol::Udp,
            pid: u32::MAX - 2,
            bytes: 1,
            source: "10.0.0.2:50000".parse().unwrap(),
            destination: "203.0.113.7:443".parse().unwrap(),
        });
        capture(&engine, event);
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
