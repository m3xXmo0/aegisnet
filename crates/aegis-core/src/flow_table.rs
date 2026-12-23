//! Active 5-tuple flows, byte accounting and per-second bandwidth.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::Duration;

use aegis_types::{
    ConnectionRecord, Direction, GeoInfo, ProcessInfo, Protocol, RuleAction, ThroughputSample,
};

use crate::iphelper::SocketEntry;

/// UDP has no close, so silence ends a flow.
const UDP_IDLE_MS: i64 = 30_000;
/// Only for TCP flows whose close was never reported; Windows' own table vouches for the others.
const TCP_IDLE_MS: i64 = 120_000;
/// ETW delivers events up to a second or so late. A socket must be gone for longer than that, or
/// its delayed connect event would look like a new connection.
const VANISH_GRACE_MS: i64 = 2_000;
/// How long closed flows stay visible, so consumers can pick up their final byte counts.
const RETAIN_CLOSED_MS: i64 = 60_000;
/// DNS and network events arrive through different buffers, so a domain may show up late.
const DOMAIN_WAIT_MS: i64 = 10_000;
/// Upper bound against floods from spoofed peers. Totals keep counting beyond it.
const MAX_FLOWS: usize = 50_000;

/// Identity of a flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub pid: u32,
    pub protocol: Protocol,
    pub local: SocketAddr,
    pub remote: SocketAddr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetEventKind {
    Send,
    Receive,
    Connect,
    Accept,
    Disconnect,
}

/// A network event captured by ETW.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NetEvent {
    pub kind: NetEventKind,
    pub key: FlowKey,
    pub bytes: u32,
}

/// A flow that still lacks its process, or that is young enough to wait for its domain.
#[derive(Debug, Clone)]
pub(crate) struct PendingFlow {
    pub id: String,
    pub key: FlowKey,
    pub needs_process: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Active,
    /// Timed out; new traffic revives it.
    Idle {
        since_ms: i64,
    },
    /// Closed for good; the same 5-tuple now means a new connection.
    Closed {
        since_ms: i64,
    },
}

#[derive(Debug)]
struct Flow {
    id: String,
    key: FlowKey,
    direction: Direction,
    state: State,
    first_seen_ms: i64,
    last_seen_ms: i64,
    bytes_sent: u64,
    bytes_received: u64,
    /// Bytes since the last tick.
    tick_sent: u64,
    tick_received: u64,
    upload_bps: u64,
    download_bps: u64,
    /// Sent bytes not yet handed to the upload spike detector.
    unreported_sent: u64,
    /// Number of the last socket snapshot that listed this flow, 0 if none did.
    snapshot: u64,
    process: Option<ProcessInfo>,
    geo: Option<GeoInfo>,
    domain: Option<String>,
}

/// One sampling interval with its exact byte counts, of which the rates are only the average.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntervalSample {
    pub throughput: ThroughputSample,
    /// Length of the interval, which ends at `throughput.timestamp_ms`.
    pub interval: Duration,
    pub bytes_sent: u64,
    pub bytes_received: u64,
}

/// Tracks flows from ETW events and socket snapshots.
#[derive(Debug, Default)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    /// Closed flows whose 5-tuple is in use again.
    replaced: Vec<Flow>,
    snapshot: u64,
    tick_sent: u64,
    tick_received: u64,
}

impl FlowTable {
    /// Applies one ETW event.
    pub fn apply(&mut self, event: &NetEvent, now_ms: i64) {
        let key = event.key;
        let bytes = u64::from(event.bytes);
        match event.kind {
            NetEventKind::Connect => self.open(key, Direction::Outbound, now_ms),
            NetEventKind::Accept => self.open(key, Direction::Inbound, now_ms),
            NetEventKind::Disconnect => self.close(&key, now_ms),
            NetEventKind::Send => {
                if !key.remote.ip().is_loopback() {
                    self.tick_sent += bytes;
                }
                if let Some(flow) = self.touch(key, Direction::Outbound, now_ms) {
                    flow.bytes_sent += bytes;
                    flow.tick_sent += bytes;
                    flow.unreported_sent += bytes;
                }
            }
            NetEventKind::Receive => {
                if !key.remote.ip().is_loopback() {
                    self.tick_received += bytes;
                }
                // A capture can start mid-flow: data arriving at an ephemeral port is a reply.
                let direction = if is_ephemeral(key.local.port()) {
                    Direction::Outbound
                } else {
                    Direction::Inbound
                };
                if let Some(flow) = self.touch(key, direction, now_ms) {
                    flow.bytes_received += bytes;
                    flow.tick_received += bytes;
                }
            }
        }
    }

    /// Reconciles the table with the sockets Windows lists right now.
    pub fn sync(&mut self, sockets: impl IntoIterator<Item = SocketEntry>, now_ms: i64) {
        self.snapshot += 1;
        for socket in sockets {
            let direction = if socket.inbound {
                Direction::Inbound
            } else {
                Direction::Outbound
            };
            let state = self.flows.get(&socket.key).map(|flow| flow.state);
            match state {
                // ETW saw the close; Windows still lists the half-closed remainder.
                Some(State::Closed { .. }) if socket.closing => continue,
                Some(State::Closed { .. }) => self.open(socket.key, direction, now_ms),
                _ => {}
            }
            let snapshot = self.snapshot;
            if let Some(flow) = self.touch(socket.key, direction, now_ms) {
                flow.snapshot = snapshot;
            }
        }
        for flow in self.flows.values_mut() {
            let vanished = flow.snapshot != 0
                && flow.snapshot != self.snapshot
                && now_ms - flow.last_seen_ms > VANISH_GRACE_MS;
            if vanished && flow.state == State::Active {
                flow.state = State::Closed { since_ms: now_ms };
            }
        }
    }

    /// Ends the current interval: updates all rates, ages flows and returns the global sample.
    ///
    /// Loopback traffic never touches the network and is left out of the sample.
    pub fn tick(&mut self, now_ms: i64, elapsed: Duration) -> IntervalSample {
        let per_second = |bytes: u64| (bytes as f64 / elapsed.as_secs_f64().max(0.001)) as u64;
        let mut active_connections = 0;
        for flow in self.flows.values_mut().chain(&mut self.replaced) {
            flow.upload_bps = per_second(std::mem::take(&mut flow.tick_sent));
            flow.download_bps = per_second(std::mem::take(&mut flow.tick_received));
            let idle_limit = match flow.key.protocol {
                Protocol::Tcp => TCP_IDLE_MS,
                _ => UDP_IDLE_MS,
            };
            if flow.state == State::Active && now_ms - flow.last_seen_ms > idle_limit {
                flow.state = State::Idle { since_ms: now_ms };
            }
            if flow.state == State::Active && !flow.key.remote.ip().is_unspecified() {
                active_connections += 1;
            }
        }
        self.flows.retain(|_, flow| !flow.expired(now_ms));
        self.replaced.retain(|flow| !flow.expired(now_ms));

        let bytes_sent = std::mem::take(&mut self.tick_sent);
        let bytes_received = std::mem::take(&mut self.tick_received);
        IntervalSample {
            throughput: ThroughputSample {
                timestamp_ms: now_ms,
                upload_bps: per_second(bytes_sent),
                download_bps: per_second(bytes_received),
                active_connections,
                // The firewall owns this number.
                blocked_count: 0,
            },
            interval: elapsed,
            bytes_sent,
            bytes_received,
        }
    }

    /// Marks everything closed, for when capture stops and nothing is known any more.
    pub fn close_all(&mut self, now_ms: i64) {
        for flow in self
            .flows
            .values_mut()
            .filter(|flow| flow.state == State::Active)
        {
            flow.finish(now_ms);
        }
    }

    /// Records of all identified flows: the active ones and those closed in the last minute.
    pub fn records(&self) -> Vec<ConnectionRecord> {
        self.flows
            .values()
            .chain(&self.replaced)
            .filter_map(Flow::record)
            .collect()
    }

    pub(crate) fn pending(&self, now_ms: i64) -> Vec<PendingFlow> {
        self.flows
            .values()
            .chain(&self.replaced)
            .filter(|flow| {
                flow.process.is_none()
                    || (flow.domain.is_none() && now_ms - flow.first_seen_ms < DOMAIN_WAIT_MS)
            })
            .map(|flow| PendingFlow {
                id: flow.id.clone(),
                key: flow.key,
                needs_process: flow.process.is_none(),
            })
            .collect()
    }

    /// Attaches process and location. Returns the now complete record.
    pub(crate) fn identify(
        &mut self,
        pending: &PendingFlow,
        process: ProcessInfo,
        geo: Option<GeoInfo>,
    ) -> Option<ConnectionRecord> {
        let flow = self.find(pending)?;
        flow.process = Some(process);
        flow.geo = geo;
        flow.record()
    }

    pub(crate) fn set_domain(&mut self, pending: &PendingFlow, domain: String) {
        if let Some(flow) = self.find(pending) {
            flow.domain = Some(domain);
        }
    }

    /// Bytes sent off this machine per identified flow since the previous call.
    pub(crate) fn drain_uploads(&mut self) -> Vec<(ProcessInfo, u64)> {
        self.flows
            .values_mut()
            .chain(&mut self.replaced)
            .filter(|flow| flow.unreported_sent > 0 && !flow.key.remote.ip().is_loopback())
            .filter_map(|flow| {
                let process = flow.process.clone()?;
                Some((process, std::mem::take(&mut flow.unreported_sent)))
            })
            .collect()
    }

    fn find(&mut self, pending: &PendingFlow) -> Option<&mut Flow> {
        self.flows
            .get_mut(&pending.key)
            .filter(|flow| flow.id == pending.id)
            .or_else(|| self.replaced.iter_mut().find(|flow| flow.id == pending.id))
    }

    /// Starts a connection, setting aside a closed one with the same 5-tuple.
    fn open(&mut self, key: FlowKey, direction: Direction, now_ms: i64) {
        if matches!(
            self.flows.get(&key),
            Some(Flow {
                state: State::Closed { .. },
                ..
            })
        ) {
            self.replaced.extend(self.flows.remove(&key));
        }
        if let Some(flow) = self.touch(key, direction, now_ms) {
            // The explicit event beats a direction guessed from earlier data.
            flow.direction = direction;
        }
    }

    fn close(&mut self, key: &FlowKey, now_ms: i64) {
        // The kernel may close a connection on behalf of another PID, so match without it too.
        let known = self.flows.contains_key(key);
        let flow = if known {
            self.flows.get_mut(key)
        } else {
            self.flows.values_mut().find(|flow| {
                FlowKey {
                    pid: key.pid,
                    ..flow.key
                } == *key
            })
        };
        if let Some(flow) = flow {
            flow.finish(now_ms);
        }
    }

    /// Returns the flow for `key`, creating or reviving it. `None` when the table is full.
    fn touch(&mut self, key: FlowKey, direction: Direction, now_ms: i64) -> Option<&mut Flow> {
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_FLOWS {
            return None;
        }
        let flow = self
            .flows
            .entry(key)
            .or_insert_with(|| Flow::new(key, direction, now_ms));
        flow.last_seen_ms = now_ms;
        if matches!(flow.state, State::Idle { .. }) {
            flow.state = State::Active;
        }
        Some(flow)
    }
}

impl Flow {
    fn new(key: FlowKey, direction: Direction, now_ms: i64) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            key,
            direction,
            state: State::Active,
            first_seen_ms: now_ms,
            last_seen_ms: now_ms,
            bytes_sent: 0,
            bytes_received: 0,
            tick_sent: 0,
            tick_received: 0,
            upload_bps: 0,
            download_bps: 0,
            unreported_sent: 0,
            snapshot: 0,
            process: None,
            geo: None,
            domain: None,
        }
    }

    fn finish(&mut self, now_ms: i64) {
        self.state = State::Closed { since_ms: now_ms };
    }

    fn expired(&self, now_ms: i64) -> bool {
        match self.state {
            State::Active => false,
            State::Idle { since_ms } | State::Closed { since_ms } => {
                now_ms - since_ms > RETAIN_CLOSED_MS
            }
        }
    }

    fn record(&self) -> Option<ConnectionRecord> {
        Some(ConnectionRecord {
            id: self.id.clone(),
            process: self.process.clone()?,
            protocol: self.key.protocol,
            direction: self.direction,
            local_ip: self.key.local.ip().to_string(),
            local_port: self.key.local.port(),
            remote_ip: self.key.remote.ip().to_string(),
            remote_port: self.key.remote.port(),
            domain: self.domain.clone(),
            geo: self.geo.clone(),
            bytes_sent: self.bytes_sent,
            bytes_received: self.bytes_received,
            upload_bps: self.upload_bps,
            download_bps: self.download_bps,
            action: RuleAction::Allow,
            first_seen_ms: self.first_seen_ms,
            last_seen_ms: self.last_seen_ms,
            is_active: self.state == State::Active,
        })
    }
}

/// Whether Windows hands out this port to clients (its default dynamic range).
pub(crate) fn is_ephemeral(port: u16) -> bool {
    port >= 49152
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    fn key(protocol: Protocol, remote: &str) -> FlowKey {
        FlowKey {
            pid: 100,
            protocol,
            local: "10.0.0.2:50000".parse().unwrap(),
            remote: remote.parse().unwrap(),
        }
    }

    fn tcp() -> FlowKey {
        key(Protocol::Tcp, "203.0.113.7:443")
    }

    fn event(kind: NetEventKind, key: FlowKey, bytes: u32) -> NetEvent {
        NetEvent { kind, key, bytes }
    }

    fn listed(key: FlowKey) -> SocketEntry {
        SocketEntry {
            key,
            inbound: false,
            closing: false,
        }
    }

    fn process(name: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 100,
            name: name.to_owned(),
            exe_path: format!("C:\\Apps\\{name}"),
            publisher: None,
            is_signed: true,
            icon_base64: None,
        }
    }

    /// Identifies every flow and returns all records, oldest first.
    fn records(table: &mut FlowTable) -> Vec<ConnectionRecord> {
        for pending in table.pending(i64::MAX / 2) {
            table.identify(&pending, process("app.exe"), None);
        }
        let mut records = table.records();
        records.sort_by_key(|record| record.first_seen_ms);
        records
    }

    #[test]
    fn events_of_one_flow_add_up() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Connect, tcp(), 0), 1_000);
        table.apply(&event(NetEventKind::Send, tcp(), 100), 1_100);
        table.apply(&event(NetEventKind::Send, tcp(), 50), 1_200);
        table.apply(&event(NetEventKind::Receive, tcp(), 4_000), 1_300);

        let records = records(&mut table);
        assert_eq!(records.len(), 1);
        let flow = &records[0];
        assert_eq!((flow.bytes_sent, flow.bytes_received), (150, 4_000));
        assert_eq!((flow.first_seen_ms, flow.last_seen_ms), (1_000, 1_300));
        assert_eq!(
            (flow.direction, flow.is_active),
            (Direction::Outbound, true)
        );
    }

    #[test]
    fn different_pids_and_remotes_are_separate_flows() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 1), 0);
        table.apply(
            &event(NetEventKind::Send, FlowKey { pid: 200, ..tcp() }, 1),
            0,
        );
        table.apply(
            &event(NetEventKind::Send, key(Protocol::Tcp, "203.0.113.8:443"), 1),
            0,
        );
        assert_eq!(table.tick(1_000, SECOND).throughput.active_connections, 3);
    }

    #[test]
    fn tick_reports_bytes_per_second_and_resets() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 1_000), 0);
        table.apply(&event(NetEventKind::Receive, tcp(), 8_000), 0);

        // The interval was two seconds long, so rates are half the byte counts.
        let sample = table.tick(2_000, 2 * SECOND).throughput;
        assert_eq!((sample.upload_bps, sample.download_bps), (500, 4_000));
        let flow = &records(&mut table)[0];
        assert_eq!((flow.upload_bps, flow.download_bps), (500, 4_000));

        let sample = table.tick(3_000, SECOND).throughput;
        assert_eq!((sample.upload_bps, sample.download_bps), (0, 0));
        assert_eq!(table.records()[0].bytes_received, 8_000);
    }

    #[test]
    fn tick_reports_the_exact_bytes_that_rates_round_away() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 1_001), 0);
        table.apply(&event(NetEventKind::Receive, tcp(), 7), 0);
        let sample = table.tick(2_000, 2 * SECOND);
        assert_eq!((sample.bytes_sent, sample.bytes_received), (1_001, 7));
        assert_eq!(sample.interval, 2 * SECOND);
        assert_eq!(sample.throughput.upload_bps, 500);

        let sample = table.tick(3_000, SECOND);
        assert_eq!((sample.bytes_sent, sample.bytes_received), (0, 0));
    }

    #[test]
    fn loopback_is_listed_but_not_counted_as_network_traffic() {
        let mut table = FlowTable::default();
        let loopback = key(Protocol::Tcp, "127.0.0.1:8080");
        table.apply(&event(NetEventKind::Send, loopback, 1_000), 0);
        assert_eq!(table.tick(1_000, SECOND).throughput.upload_bps, 0);
        assert_eq!(records(&mut table)[0].upload_bps, 1_000);
        assert!(table.drain_uploads().is_empty());
    }

    #[test]
    fn disconnect_closes_even_when_reported_for_another_pid() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 1), 0);
        table.apply(
            &event(NetEventKind::Disconnect, FlowKey { pid: 0, ..tcp() }, 0),
            10,
        );
        assert!(!records(&mut table)[0].is_active);
        assert_eq!(table.tick(1_000, SECOND).throughput.active_connections, 0);
    }

    #[test]
    fn late_data_counts_but_does_not_reopen_a_closed_connection() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 1), 0);
        table.apply(&event(NetEventKind::Disconnect, tcp(), 0), 10);
        table.apply(&event(NetEventKind::Receive, tcp(), 7), 20);
        let flow = &records(&mut table)[0];
        assert_eq!((flow.is_active, flow.bytes_received), (false, 7));
    }

    #[test]
    fn reused_five_tuple_starts_a_new_record_and_keeps_the_old_one() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 11), 0);
        table.apply(&event(NetEventKind::Disconnect, tcp(), 0), 10);
        table.apply(&event(NetEventKind::Connect, tcp(), 0), 20);
        table.apply(&event(NetEventKind::Send, tcp(), 22), 30);

        let records = records(&mut table);
        let summary: Vec<_> = records
            .iter()
            .map(|r| (r.bytes_sent, r.is_active))
            .collect();
        assert_eq!(summary, [(11, false), (22, true)]);
        assert_ne!(records[0].id, records[1].id);
    }

    #[test]
    fn udp_flow_goes_idle_revives_and_is_finally_dropped() {
        let mut table = FlowTable::default();
        let udp = key(Protocol::Udp, "203.0.113.7:443");
        table.apply(&event(NetEventKind::Send, udp, 1), 0);
        assert_eq!(
            table
                .tick(UDP_IDLE_MS, SECOND)
                .throughput
                .active_connections,
            1
        );
        assert_eq!(
            table
                .tick(UDP_IDLE_MS + 1, SECOND)
                .throughput
                .active_connections,
            0
        );

        let id = records(&mut table)[0].id.clone();
        table.apply(&event(NetEventKind::Send, udp, 1), 40_000);
        let revived = &table.records()[0];
        assert_eq!((&revived.id, revived.is_active), (&id, true));

        table.tick(80_000, SECOND);
        table.tick(80_000 + RETAIN_CLOSED_MS + 1, SECOND);
        assert!(table.records().is_empty());
    }

    #[test]
    fn snapshot_keeps_silent_connections_alive_until_they_vanish() {
        let mut table = FlowTable::default();
        table.sync([listed(tcp())], 0);
        table.sync([listed(tcp())], TCP_IDLE_MS + 1);
        assert_eq!(
            table
                .tick(TCP_IDLE_MS + 1, SECOND)
                .throughput
                .active_connections,
            1
        );

        let gone = TCP_IDLE_MS + VANISH_GRACE_MS + 2;
        table.sync([], gone);
        assert_eq!(table.tick(gone, SECOND).throughput.active_connections, 0);
        assert_eq!(records(&mut table).len(), 1);
    }

    #[test]
    fn delayed_events_of_a_vanished_socket_do_not_duplicate_it() {
        let mut table = FlowTable::default();
        table.sync([listed(tcp())], 0);
        table.sync([], 1_000);
        table.apply(&event(NetEventKind::Connect, tcp(), 0), 1_100);
        table.apply(&event(NetEventKind::Send, tcp(), 9), 1_100);
        table.apply(&event(NetEventKind::Disconnect, tcp(), 0), 1_100);
        let records = records(&mut table);
        assert_eq!(records.len(), 1);
        assert_eq!((records[0].bytes_sent, records[0].is_active), (9, false));
    }

    #[test]
    fn snapshot_does_not_close_flows_it_never_listed() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Connect, tcp(), 0), 0);
        table.sync([], 10);
        assert!(records(&mut table)[0].is_active);
    }

    #[test]
    fn half_closed_socket_does_not_reopen_a_connection_etw_saw_closing() {
        let mut table = FlowTable::default();
        table.sync([listed(tcp())], 0);
        table.apply(&event(NetEventKind::Disconnect, tcp(), 0), 10);
        table.sync(
            [SocketEntry {
                closing: true,
                ..listed(tcp())
            }],
            20,
        );
        assert!(!records(&mut table)[0].is_active);

        table.sync([listed(tcp())], 30);
        assert_eq!(records(&mut table).len(), 2);
    }

    #[test]
    fn direction_is_guessed_from_the_port_until_an_event_states_it() {
        let mut table = FlowTable::default();
        let server = FlowKey {
            local: "10.0.0.2:80".parse().unwrap(),
            ..tcp()
        };
        table.apply(&event(NetEventKind::Receive, server, 1), 0);
        table.apply(&event(NetEventKind::Receive, tcp(), 1), 1);
        let directions: Vec<_> = records(&mut table).iter().map(|r| r.direction).collect();
        assert_eq!(directions, [Direction::Inbound, Direction::Outbound]);

        table.apply(&event(NetEventKind::Accept, tcp(), 0), 2);
        assert_eq!(records(&mut table)[1].direction, Direction::Inbound);
    }

    #[test]
    fn udp_listeners_are_listed_but_are_not_connections() {
        let mut table = FlowTable::default();
        table.sync([listed(key(Protocol::Udp, "0.0.0.0:0"))], 0);
        assert_eq!(table.tick(1_000, SECOND).throughput.active_connections, 0);
        assert_eq!(records(&mut table).len(), 1);
    }

    #[test]
    fn pending_waits_for_the_domain_only_while_the_flow_is_young() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 1), 0);
        let pending = table.pending(0).remove(0);
        assert!(pending.needs_process);
        assert!(table.records().is_empty(), "unidentified flows stay hidden");

        table.identify(&pending, process("app.exe"), None);
        assert!(!table.pending(DOMAIN_WAIT_MS - 1)[0].needs_process);
        assert!(table.pending(DOMAIN_WAIT_MS).is_empty());

        table.set_domain(&pending, "a.test".to_owned());
        assert!(table.pending(0).is_empty());
        assert_eq!(table.records()[0].domain.as_deref(), Some("a.test"));
    }

    #[test]
    fn uploads_are_reported_once_and_wait_for_identification() {
        let mut table = FlowTable::default();
        table.apply(&event(NetEventKind::Send, tcp(), 500), 0);
        assert!(table.drain_uploads().is_empty());
        records(&mut table);
        assert_eq!(table.drain_uploads(), [(process("app.exe"), 500)]);
        assert!(table.drain_uploads().is_empty());
    }

    #[test]
    fn flow_count_is_bounded_while_totals_stay_exact() {
        let mut table = FlowTable::default();
        for n in 0..MAX_FLOWS as u32 + 5 {
            let remote = SocketAddr::new(std::net::Ipv4Addr::from(0x0B00_0000 + n).into(), 53);
            let flood = FlowKey {
                remote,
                ..key(Protocol::Udp, "0.0.0.0:0")
            };
            table.apply(&event(NetEventKind::Receive, flood, 1), 0);
        }
        let sample = table.tick(0, SECOND).throughput;
        assert_eq!(sample.active_connections as usize, MAX_FLOWS);
        assert_eq!(sample.download_bps as usize, MAX_FLOWS + 5);
    }
}
