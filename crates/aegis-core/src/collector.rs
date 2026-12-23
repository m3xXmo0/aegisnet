//! Real-time ETW capture of network and DNS events. Requires Administrator privileges.

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{offset_of, size_of, ManuallyDrop};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use aegis_types::Protocol;
use windows::core::{w, Error, GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_CTX_CLOSE_PENDING, ERROR_MORE_DATA, ERROR_SUCCESS,
};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};

use crate::dns::DnsAnswer;
use crate::flow_table::{FlowKey, NetEvent, NetEventKind};
use crate::lock;

/// Fixed so that a session leaked by a crash can be found and replaced.
const SESSION_NAME: PCWSTR = w!("AegisNet-Telemetry");
/// Microsoft-Windows-Kernel-Network
const KERNEL_NETWORK: GUID = GUID::from_u128(0x7DD42A49_5329_4832_8DFD_43D979153A88);
/// Microsoft-Windows-DNS-Client
const DNS_CLIENT: GUID = GUID::from_u128(0x1C95126E_7EEA_49A9_A3FE_A378B03DDB4D);
const INVALID_TRACE: u64 = u64::MAX;
/// How long the capture thread gets to end, first by itself and then after its trace was closed.
const SHUTDOWN_PATIENCE: Duration = Duration::from_secs(2);

/// A decoded event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureEvent {
    Network(RawNetEvent),
    Dns(DnsAnswer),
}

/// A kernel network event before its endpoints are sorted into local and remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawNetEvent {
    pub kind: NetEventKind,
    pub protocol: Protocol,
    pub pid: u32,
    pub bytes: u32,
    pub source: SocketAddr,
    pub destination: SocketAddr,
}

impl RawNetEvent {
    /// Decides which endpoint is ours.
    ///
    /// Most events name the local side as source, even for received data. UDP receives name the
    /// sender instead, so the machine's own addresses settle it.
    pub fn orient(&self, own_addresses: &HashSet<IpAddr>) -> NetEvent {
        let is_own = |addr: &SocketAddr| own_addresses.contains(&addr.ip());
        // Broadcast and multicast receives match no own address at all.
        let from_peer = !is_own(&self.source)
            && (is_own(&self.destination)
                || (self.protocol == Protocol::Udp && self.kind == NetEventKind::Receive));
        let (local, remote) = if from_peer {
            (self.destination, self.source)
        } else {
            (self.source, self.destination)
        };
        NetEvent {
            kind: self.kind,
            key: FlowKey {
                pid: self.pid,
                protocol: self.protocol,
                local,
                remote,
            },
            bytes: self.bytes,
        }
    }
}

/// Receives the events until it is taken out.
type Sink = Mutex<Option<Box<dyn Fn(CaptureEvent) + Send>>>;

/// A running trace session. Dropping it stops the session and ends its thread, within a few
/// seconds even if Windows refuses to stop the session.
pub struct EtwSession {
    controller: Option<TraceController>,
    trace: Option<OpenTrace>,
    consumer: Option<JoinHandle<()>>,
    sink: Arc<Sink>,
}

impl EtwSession {
    /// Starts capturing. `sink` runs on the capture thread and must return quickly.
    pub fn start(sink: impl Fn(CaptureEvent) + Send + 'static) -> windows::core::Result<Self> {
        let controller = TraceController::start()?;
        controller.enable(&KERNEL_NETWORK)?;
        controller.enable(&DNS_CLIENT)?;

        let sink: Arc<Sink> = Arc::new(Mutex::new(Some(Box::new(sink))));
        let trace = OpenTrace::open(&sink)?;
        // The trace stays here, where closing it can cancel a ProcessTrace that does not return.
        let (handle, context) = (trace.0, Arc::clone(&sink));
        let consumer = std::thread::Builder::new()
            .name("aegis-etw".to_owned())
            .spawn(move || process_trace(handle, &context))
            .map_err(Error::from)?;
        Ok(Self {
            controller: Some(controller),
            trace: Some(trace),
            consumer: Some(consumer),
            sink,
        })
    }

    /// False once the session ended, for example because another tool stopped it.
    pub fn is_running(&self) -> bool {
        self.consumer
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        let stopped = self.controller.take().is_some_and(TraceController::stop);
        let trace = self.trace.take();
        if let Some(consumer) = self.consumer.take() {
            end_consumer(consumer, stopped, || drop(trace));
        }
        // A thread left behind must not deliver into the next session.
        lock(&self.sink).take();
    }
}

/// Ends the thread that sits in ProcessTrace, without ever waiting for it forever. Returns whether
/// it ended.
///
/// ProcessTrace returns by itself once a `stopped` session has delivered its last buffers. If it
/// does not, `close` cancels it by closing the trace.
fn end_consumer(consumer: JoinHandle<()>, stopped: bool, close: impl FnOnce()) -> bool {
    let drained = stopped && ends_in_time(&consumer);
    if !drained {
        tracing::warn!("ETW processing did not end with its session, closing the trace");
    }
    close();
    if !drained && !ends_in_time(&consumer) {
        tracing::error!("ETW thread does not end, leaving it behind");
        return false;
    }
    if consumer.join().is_err() {
        tracing::error!("ETW thread panicked");
    }
    true
}

fn ends_in_time(thread: &JoinHandle<()>) -> bool {
    let deadline = Instant::now() + SHUTDOWN_PATIENCE;
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

/// `EVENT_TRACE_PROPERTIES` with the space for the session name that ETW expects behind it.
#[repr(C)]
struct SessionProperties {
    header: EVENT_TRACE_PROPERTIES,
    name: [u16; 128],
}

impl SessionProperties {
    fn new() -> Self {
        let mut header = EVENT_TRACE_PROPERTIES::default();
        header.Wnode.BufferSize = size_of::<Self>() as u32;
        header.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        // Timestamps from the performance counter keep events of different CPUs in order.
        header.Wnode.ClientContext = 1;
        header.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        header.BufferSize = 64; // KB
        header.MinimumBuffers = 32;
        header.MaximumBuffers = 256;
        header.FlushTimer = 1; // second
        header.LoggerNameOffset = offset_of!(Self, name) as u32;
        Self {
            header,
            name: [0; 128],
        }
    }
}

/// Owns the trace session itself.
struct TraceController(CONTROLTRACE_HANDLE);

impl TraceController {
    fn start() -> windows::core::Result<Self> {
        match Self::try_start() {
            Err(error) if error.code() == ERROR_ALREADY_EXISTS.to_hresult() => {
                tracing::warn!("replacing an ETW session left behind by a previous run");
                stop_session(CONTROLTRACE_HANDLE::default());
                Self::try_start()
            }
            result => result,
        }
    }

    fn try_start() -> windows::core::Result<Self> {
        let mut handle = CONTROLTRACE_HANDLE::default();
        let mut properties = SessionProperties::new();
        // SAFETY: `properties` is one `repr(C)` allocation whose size and name offset are stored
        // in its header, and ETW copies it before returning. The session is stopped on drop.
        unsafe {
            StartTraceW(&mut handle, SESSION_NAME, (&raw mut properties).cast()).ok()?;
        }
        Ok(Self(handle))
    }

    fn enable(&self, provider: &GUID) -> windows::core::Result<()> {
        // SAFETY: the session handle is live and `provider` outlives the call. Keyword masks of
        // zero mean "all events".
        unsafe {
            EnableTraceEx2(
                self.0,
                provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
                TRACE_LEVEL_INFORMATION as u8,
                0,
                0,
                0,
                None,
            )
        }
        .ok()
    }

    /// Returns whether the session has stopped.
    fn stop(self) -> bool {
        stop_session(ManuallyDrop::new(self).0)
    }
}

impl Drop for TraceController {
    fn drop(&mut self) {
        stop_session(self.0);
    }
}

/// Stops a session by handle, or by name if the handle is zero. Returns whether that worked.
fn stop_session(handle: CONTROLTRACE_HANDLE) -> bool {
    let name = if handle.Value == 0 {
        SESSION_NAME
    } else {
        PCWSTR::null()
    };
    let mut properties = SessionProperties::new();
    // SAFETY: `properties` is laid out as described in `try_start` and receives the final
    // statistics. A stale handle or name only produces an error code.
    let status = unsafe {
        ControlTraceW(
            handle,
            name,
            (&raw mut properties).cast(),
            EVENT_TRACE_CONTROL_STOP,
        )
    };
    // ERROR_MORE_DATA: stopped, but the statistics did not fit.
    let stopped = status == ERROR_SUCCESS || status == ERROR_MORE_DATA;
    if !stopped {
        tracing::warn!(error = %Error::from(status), "stopping the ETW session failed");
    }
    let lost = properties
        .header
        .EventsLost
        .saturating_add(properties.header.RealTimeBuffersLost);
    if lost > 0 {
        tracing::warn!(lost, "ETW dropped events, byte counts are too low");
    }
    stopped
}

/// Owns the consuming end of the session. Dropping it cancels a running [`process_trace`].
struct OpenTrace(PROCESSTRACE_HANDLE);

impl OpenTrace {
    /// Connects `sink` to the session. The caller must keep it alive for longer than the result.
    fn open(sink: &Sink) -> windows::core::Result<Self> {
        let mut logfile = EVENT_TRACE_LOGFILEW {
            LoggerName: PWSTR(SESSION_NAME.as_ptr().cast_mut()),
            Context: (&raw const *sink).cast_mut().cast::<c_void>(),
            ..Default::default()
        };
        logfile.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.Anonymous2.EventRecordCallback = Some(on_event);
        // SAFETY: `logfile` is live for the call and its name is a static string ETW only reads.
        // No callback runs before `process_trace`, which borrows `sink` for as long as it runs.
        let handle = unsafe { OpenTraceW(&mut logfile) };
        if handle.Value == INVALID_TRACE {
            return Err(Error::from_win32());
        }
        Ok(Self(handle))
    }
}

impl Drop for OpenTrace {
    fn drop(&mut self) {
        // SAFETY: the handle came from OpenTraceW and is closed exactly once. ETW allows this
        // while ProcessTrace runs on another thread: it then returns after its current buffers.
        let status = unsafe { CloseTrace(self.0) };
        if status != ERROR_SUCCESS && status != ERROR_CTX_CLOSE_PENDING {
            tracing::warn!(error = %Error::from(status), "closing the ETW trace failed");
        }
    }
}

/// Delivers events to `_sink`, which `trace` was opened with, until the session stops or the trace
/// is closed.
fn process_trace(trace: PROCESSTRACE_HANDLE, _sink: &Sink) {
    // SAFETY: a handle closed before or during the call only makes it return. All callbacks run
    // within the call, so the borrowed sink outlives them.
    let status = unsafe { ProcessTrace(&[trace], None, None) };
    if status != ERROR_SUCCESS {
        tracing::warn!(error = %Error::from(status), "ETW processing ended with an error");
    }
}

/// # Safety
/// Only ETW may call this, with a record from a trace opened by [`OpenTrace::open`].
unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record for the duration of the callback.
    let record = unsafe { &*record };
    // SAFETY: `UserContext` is the `Context` given to OpenTraceW: a `Sink` that the capture
    // thread, on which this runs, borrows until ProcessTrace has returned.
    let sink = unsafe { &*record.UserContext.cast::<Sink>() };
    let payload = if record.UserData.is_null() {
        &[][..]
    } else {
        // SAFETY: ETW guarantees `UserDataLength` readable bytes at `UserData` during the
        // callback; bytes need no alignment and the slice does not escape.
        unsafe {
            std::slice::from_raw_parts(
                record.UserData.cast::<u8>().cast_const(),
                usize::from(record.UserDataLength),
            )
        }
    };
    let header = &record.EventHeader;
    let id = header.EventDescriptor.Id;
    let event = match header.ProviderId {
        KERNEL_NETWORK => parse_network(id, payload).map(CaptureEvent::Network),
        DNS_CLIENT => parse_dns(id, payload).map(CaptureEvent::Dns),
        _ => None,
    };
    if let Some(event) = event {
        // A panic must not unwind into ETW.
        let deliver = || {
            if let Some(sink) = &*lock(sink) {
                sink(event);
            }
        };
        if catch_unwind(AssertUnwindSafe(deliver)).is_err() {
            tracing::error!("ETW event handler panicked");
        }
    }
}

/// Reads little-endian fields from an event payload.
struct Payload<'a>(&'a [u8]);

impl<'a> Payload<'a> {
    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (field, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*field)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_le_bytes)
    }

    /// Ports are in network byte order.
    fn port(&mut self) -> Option<u16> {
        self.array().map(u16::from_be_bytes)
    }

    /// Null-terminated UTF-16 text.
    fn text(&mut self) -> Option<String> {
        let units: Vec<u16> = self
            .0
            .as_chunks::<2>()
            .0
            .iter()
            .map(|unit| u16::from_le_bytes(*unit))
            .take_while(|&unit| unit != 0)
            .collect();
        self.0 = self.0.get((units.len() + 1) * 2..)?;
        Some(String::from_utf16_lossy(&units))
    }
}

/// Decodes a Microsoft-Windows-Kernel-Network event.
///
/// All relevant events start with `PID, size, daddr, saddr, dport, sport`. Retransmissions and
/// protocol-internal copies are skipped because their bytes were already counted.
fn parse_network(id: u16, payload: &[u8]) -> Option<RawNetEvent> {
    use NetEventKind::{Accept, Connect, Disconnect, Receive, Send};
    let (protocol, kind, is_v6) = match id {
        10 => (Protocol::Tcp, Send, false),
        11 => (Protocol::Tcp, Receive, false),
        12 => (Protocol::Tcp, Connect, false),
        13 => (Protocol::Tcp, Disconnect, false),
        15 => (Protocol::Tcp, Accept, false),
        26 => (Protocol::Tcp, Send, true),
        27 => (Protocol::Tcp, Receive, true),
        28 => (Protocol::Tcp, Connect, true),
        29 => (Protocol::Tcp, Disconnect, true),
        31 => (Protocol::Tcp, Accept, true),
        42 => (Protocol::Udp, Send, false),
        43 => (Protocol::Udp, Receive, false),
        58 => (Protocol::Udp, Send, true),
        59 => (Protocol::Udp, Receive, true),
        _ => return None,
    };
    let mut payload = Payload(payload);
    let pid = payload.u32()?;
    let bytes = payload.u32()?;
    let mut address = || -> Option<IpAddr> {
        Some(if is_v6 {
            Ipv6Addr::from(payload.array::<16>()?).to_canonical()
        } else {
            Ipv4Addr::from(payload.array::<4>()?).into()
        })
    };
    let destination = address()?;
    let source = address()?;
    let destination = SocketAddr::new(destination, payload.port()?);
    let source = SocketAddr::new(source, payload.port()?);
    Some(RawNetEvent {
        kind,
        protocol,
        pid,
        bytes,
        source,
        destination,
    })
}

/// Decodes a successful A or AAAA lookup from a Microsoft-Windows-DNS-Client event.
fn parse_dns(id: u16, payload: &[u8]) -> Option<DnsAnswer> {
    const TYPE_A: u32 = 1;
    const TYPE_AAAA: u32 = 28;
    // Query completed, answered from the cache, answer received. The 8 bytes behind the type
    // are the query options (3008, 3018) or two interface numbers (3020).
    if !matches!(id, 3008 | 3018 | 3020) {
        return None;
    }
    let mut payload = Payload(payload);
    let name = payload.text()?;
    let query_type = payload.u32()?;
    payload.array::<8>()?;
    let status = payload.u32()?;
    if status != 0 || !matches!(query_type, TYPE_A | TYPE_AAAA) {
        return None;
    }
    // For example "type:  5 cdn.example.net;::ffff:203.0.113.7;2001:db8::1;"
    let addresses: Vec<IpAddr> = payload
        .text()?
        .split(';')
        .filter_map(|result| result.trim().parse::<IpAddr>().ok())
        .map(|ip| ip.to_canonical())
        // Ad blockers answer with these for thousands of names.
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
        .collect();
    let domain = name.trim_end_matches('.').to_lowercase();
    (!domain.is_empty() && !addresses.is_empty()).then_some(DnsAnswer { domain, addresses })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc;

    use super::*;

    fn v4_payload(pid: u32, bytes: u32, destination: &str, source: &str) -> Vec<u8> {
        let (destination, source): (std::net::SocketAddrV4, std::net::SocketAddrV4) =
            (destination.parse().unwrap(), source.parse().unwrap());
        let mut payload = Vec::new();
        payload.extend(pid.to_le_bytes());
        payload.extend(bytes.to_le_bytes());
        payload.extend(destination.ip().octets());
        payload.extend(source.ip().octets());
        payload.extend(destination.port().to_be_bytes());
        payload.extend(source.port().to_be_bytes());
        payload.extend([0; 8]); // seqnum, connid
        payload
    }

    fn utf16(text: &str) -> Vec<u8> {
        text.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    fn dns_payload(name: &str, query_type: u32, status: u32, results: &str) -> Vec<u8> {
        let mut payload = utf16(name);
        payload.extend(query_type.to_le_bytes());
        payload.extend([0; 8]);
        payload.extend(status.to_le_bytes());
        payload.extend(utf16(results));
        payload
    }

    fn own() -> HashSet<IpAddr> {
        HashSet::from(["10.0.0.2".parse().unwrap()])
    }

    #[test]
    fn decodes_every_subscribed_event_id() {
        use NetEventKind::*;
        let payload = v4_payload(42, 1500, "203.0.113.7:443", "10.0.0.2:50000");
        for (id, protocol, kind) in [
            (10, Protocol::Tcp, Send),
            (11, Protocol::Tcp, Receive),
            (12, Protocol::Tcp, Connect),
            (13, Protocol::Tcp, Disconnect),
            (15, Protocol::Tcp, Accept),
            (42, Protocol::Udp, Send),
            (43, Protocol::Udp, Receive),
        ] {
            let event = parse_network(id, &payload).unwrap();
            assert_eq!((event.protocol, event.kind), (protocol, kind), "event {id}");
            assert_eq!((event.pid, event.bytes), (42, 1500));
            assert_eq!(event.destination, "203.0.113.7:443".parse().unwrap());
            assert_eq!(event.source, "10.0.0.2:50000".parse().unwrap());
        }
        for id in [14, 16, 17, 18, 49] {
            assert_eq!(
                parse_network(id, &payload),
                None,
                "event {id} is not traffic"
            );
        }
    }

    #[test]
    fn decodes_ipv6_events() {
        let (destination, source): (Ipv6Addr, Ipv6Addr) = (
            "2001:db8::7".parse().unwrap(),
            "2001:db8::2".parse().unwrap(),
        );
        let mut payload = Vec::new();
        payload.extend(42u32.to_le_bytes());
        payload.extend(99u32.to_le_bytes());
        payload.extend(destination.octets());
        payload.extend(source.octets());
        payload.extend(443u16.to_be_bytes());
        payload.extend(50000u16.to_be_bytes());
        for id in [26, 27, 28, 29, 31, 58, 59] {
            let event = parse_network(id, &payload).unwrap();
            assert_eq!(event.destination, SocketAddr::new(destination.into(), 443));
            assert_eq!(event.source, SocketAddr::new(source.into(), 50000));
        }
    }

    #[test]
    fn truncated_payloads_are_rejected() {
        let network = v4_payload(1, 1, "203.0.113.7:443", "10.0.0.2:50000");
        for length in 0..20 {
            assert_eq!(parse_network(10, &network[..length]), None);
        }
        assert!(parse_network(10, &network[..20]).is_some());

        let dns = dns_payload("a.test", 1, 0, "203.0.113.7;");
        for length in 0..dns.len() {
            assert_eq!(parse_dns(3008, &dns[..length]), None);
        }
    }

    #[test]
    fn own_address_decides_which_side_is_local() {
        let (us, peer) = ("10.0.0.2:50000", "203.0.113.7:443");
        // TCP receives name the local side as source, UDP receives name the sender.
        for (id, destination, source) in [(10, peer, us), (11, peer, us), (43, us, peer)] {
            let event = parse_network(id, &v4_payload(1, 1, destination, source)).unwrap();
            let key = event.orient(&own()).key;
            assert_eq!(key.local, us.parse().unwrap(), "event {id}");
            assert_eq!(key.remote, peer.parse().unwrap(), "event {id}");
        }
    }

    #[test]
    fn multicast_receive_names_the_sender_as_remote() {
        let payload = v4_payload(1, 1, "224.0.0.251:5353", "10.0.0.9:5353");
        let key = parse_network(43, &payload).unwrap().orient(&own()).key;
        assert_eq!(key.remote, "10.0.0.9:5353".parse().unwrap());
    }

    #[test]
    fn dns_answer_lists_all_addresses_for_the_queried_name() {
        let results = "type:  5 cdn.example.net;::ffff:203.0.113.7;2001:db8::1;";
        for id in [3008, 3018, 3020] {
            let answer = parse_dns(id, &dns_payload("WWW.Example.com.", 1, 0, results)).unwrap();
            assert_eq!(answer.domain, "www.example.com");
            let expected: Vec<IpAddr> = vec![
                "203.0.113.7".parse().unwrap(),
                "2001:db8::1".parse().unwrap(),
            ];
            assert_eq!(answer.addresses, expected);
        }
    }

    #[test]
    fn useless_dns_events_are_skipped() {
        let ok = |payload: Vec<u8>, id| parse_dns(id, &payload).is_some();
        assert!(
            !ok(dns_payload("a.test", 1, 0, "203.0.113.7;"), 3006),
            "query start"
        );
        assert!(!ok(dns_payload("a.test", 1, 9003, ""), 3008), "NXDOMAIN");
        assert!(
            !ok(dns_payload("a.test", 65, 0, "203.0.113.7;"), 3008),
            "HTTPS record"
        );
        assert!(
            !ok(dns_payload("ads.test", 1, 0, "0.0.0.0;"), 3008),
            "blocked by hosts file"
        );
        assert!(
            !ok(dns_payload("a.test", 1, 0, "type:  5 b.test;"), 3008),
            "no address"
        );
    }

    /// Runs `end_consumer` under a watchdog, so that a hang fails the test instead of blocking it.
    fn end(consumer: JoinHandle<()>, stopped: bool, close: impl FnOnce() + Send + 'static) -> bool {
        let (done, result) = mpsc::channel();
        std::thread::spawn(move || done.send(end_consumer(consumer, stopped, close)));
        result
            .recv_timeout(3 * SHUTDOWN_PATIENCE)
            .expect("the shutdown hangs")
    }

    /// A thread that blocks like ProcessTrace until the returned sender is dropped.
    fn blocked_consumer() -> (mpsc::Sender<()>, JoinHandle<()>) {
        let (release, blocked) = mpsc::channel::<()>();
        let consumer = std::thread::spawn(move || {
            let _ = blocked.recv();
        });
        (release, consumer)
    }

    #[test]
    fn closing_the_trace_ends_a_consumer_whose_session_cannot_be_stopped() {
        let (release, consumer) = blocked_consumer();
        let start = Instant::now();
        assert!(end(consumer, false, move || drop(release)));
        assert!(
            start.elapsed() < SHUTDOWN_PATIENCE,
            "nothing is left to drain, so the trace is closed at once"
        );
    }

    #[test]
    fn closing_the_trace_ends_a_consumer_that_outlives_its_stopped_session() {
        let (release, consumer) = blocked_consumer();
        assert!(end(consumer, true, move || drop(release)));
    }

    #[test]
    fn consumer_that_never_ends_is_left_behind() {
        let (_release, consumer) = blocked_consumer();
        assert!(!end(consumer, false, || ()));
    }

    #[test]
    fn stopped_session_is_drained_before_the_trace_closes() {
        let drained = Arc::new(AtomicBool::new(false));
        let (in_consumer, at_close) = (Arc::clone(&drained), Arc::clone(&drained));
        let consumer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            in_consumer.store(true, Ordering::SeqCst);
        });
        assert!(end(consumer, true, move || {
            assert!(at_close.load(Ordering::SeqCst), "closed too early");
        }));
    }

    /// Calls the ETW callback the way ProcessTrace does.
    fn raise(sink: &Sink, provider: GUID, id: u16, payload: &[u8]) {
        let mut record = EVENT_RECORD::default();
        record.EventHeader.ProviderId = provider;
        record.EventHeader.EventDescriptor.Id = id;
        record.UserContext = (&raw const *sink).cast_mut().cast();
        record.UserData = payload.as_ptr().cast_mut().cast();
        record.UserDataLength = payload.len() as u16;
        // SAFETY: the record, its payload and its sink are live for the call.
        unsafe { on_event(&mut record) };
    }

    #[test]
    fn thread_left_behind_no_longer_delivers() {
        let (sender, received) = mpsc::channel();
        let sink: Arc<Sink> = Arc::new(Mutex::new(Some(Box::new(move |event| {
            sender.send(event).unwrap()
        }))));
        let payload = v4_payload(42, 1500, "203.0.113.7:443", "10.0.0.2:50000");
        raise(&sink, KERNEL_NETWORK, 10, &payload);
        assert!(matches!(received.try_recv(), Ok(CaptureEvent::Network(_))));

        drop(EtwSession {
            controller: None,
            trace: None,
            consumer: None,
            sink: Arc::clone(&sink),
        });
        raise(&sink, KERNEL_NETWORK, 10, &payload);
        assert_eq!(received.try_recv(), Err(mpsc::TryRecvError::Disconnected));
    }

    /// Run from an elevated shell: `cargo test -p aegis-core -- --ignored --test-threads 1`
    #[test]
    #[ignore = "needs Administrator privileges"]
    fn session_that_windows_does_not_stop_still_shuts_down() {
        let mut session = EtwSession::start(|_| ()).unwrap();
        // A stale handle makes ControlTraceW fail while the real session keeps running.
        let real = session
            .controller
            .replace(TraceController(CONTROLTRACE_HANDLE {
                Value: u64::MAX - 1,
            }));
        let consumer = session.consumer.take().unwrap();
        let trace = session.trace.take();
        let stopped = session.controller.take().unwrap().stop();
        assert!(!stopped);
        assert!(end(consumer, stopped, || drop(trace)));
        drop(real);
    }

    #[test]
    fn session_name_space_follows_the_header() {
        let properties = SessionProperties::new();
        assert_eq!(
            properties.header.LoggerNameOffset as usize,
            size_of::<EVENT_TRACE_PROPERTIES>()
        );
        assert_eq!(
            properties.header.Wnode.BufferSize as usize,
            size_of::<SessionProperties>()
        );
        assert!(properties.name.iter().all(|&unit| unit == 0));
    }
}
