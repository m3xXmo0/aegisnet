//! Unprivileged connection discovery through the IP Helper API.

use std::collections::HashSet;
use std::ffi::c_void;
use std::mem::{align_of, size_of};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use aegis_types::Protocol;
use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR, WIN32_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetExtendedTcpTable, GetExtendedUdpTable, GetUnicastIpAddressTable,
    MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID, MIB_TCP_STATE, MIB_TCP_STATE_CLOSE_WAIT,
    MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_RCVD, MIB_TCP_STATE_SYN_SENT,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UNICASTIPADDRESS_TABLE,
    TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, AF_UNSPEC};

use crate::flow_table::FlowKey;

/// A socket currently listed by Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketEntry {
    pub key: FlowKey,
    /// The connection arrived at a listening port of this machine.
    pub inbound: bool,
    /// The peer has already closed its side.
    pub closing: bool,
}

/// All live sockets at one point in time.
#[derive(Debug, Default)]
pub struct SocketSnapshot {
    pub tcp: Vec<SocketEntry>,
    /// Bound UDP sockets. Windows does not know their peers, so the remote is `0.0.0.0:0`.
    pub udp: Vec<SocketEntry>,
}

struct TcpRow {
    pid: u32,
    state: MIB_TCP_STATE,
    local: SocketAddr,
    remote: SocketAddr,
}

/// Reads the IPv4 and IPv6 socket tables. Fails as a whole so that a missing table is never
/// mistaken for closed connections.
pub fn snapshot() -> windows::core::Result<SocketSnapshot> {
    let v4 = u32::from(AF_INET.0);
    let v6 = u32::from(AF_INET6.0);

    let mut tcp = Vec::new();
    // SAFETY: TCP_TABLE_OWNER_PID_ALL with AF_INET yields MIB_TCPROW_OWNER_PID rows, and
    // `read_rows` passes a buffer of the stated size.
    let rows = unsafe {
        read_rows::<MIB_TCPROW_OWNER_PID>(|table, size| {
            GetExtendedTcpTable(table, size, false, v4, TCP_TABLE_OWNER_PID_ALL, 0)
        })?
    };
    tcp.extend(rows.iter().map(|row| TcpRow {
        pid: row.dwOwningPid,
        state: MIB_TCP_STATE(row.dwState as i32),
        local: v4_addr(row.dwLocalAddr, row.dwLocalPort),
        remote: v4_addr(row.dwRemoteAddr, row.dwRemotePort),
    }));
    // SAFETY: as above; AF_INET6 yields MIB_TCP6ROW_OWNER_PID rows.
    let rows = unsafe {
        read_rows::<MIB_TCP6ROW_OWNER_PID>(|table, size| {
            GetExtendedTcpTable(table, size, false, v6, TCP_TABLE_OWNER_PID_ALL, 0)
        })?
    };
    tcp.extend(rows.iter().map(|row| TcpRow {
        pid: row.dwOwningPid,
        state: MIB_TCP_STATE(row.dwState as i32),
        local: v6_addr(row.ucLocalAddr, row.dwLocalPort),
        remote: v6_addr(row.ucRemoteAddr, row.dwRemotePort),
    }));

    // SAFETY: as above; UDP_TABLE_OWNER_PID with AF_INET yields MIB_UDPROW_OWNER_PID rows.
    let rows = unsafe {
        read_rows::<MIB_UDPROW_OWNER_PID>(|table, size| {
            GetExtendedUdpTable(table, size, false, v4, UDP_TABLE_OWNER_PID, 0)
        })?
    };
    let mut udp: Vec<_> = rows
        .iter()
        .map(|row| udp_entry(row.dwOwningPid, v4_addr(row.dwLocalAddr, row.dwLocalPort)))
        .collect();
    // SAFETY: as above; AF_INET6 yields MIB_UDP6ROW_OWNER_PID rows.
    let rows = unsafe {
        read_rows::<MIB_UDP6ROW_OWNER_PID>(|table, size| {
            GetExtendedUdpTable(table, size, false, v6, UDP_TABLE_OWNER_PID, 0)
        })?
    };
    udp.extend(
        rows.iter()
            .map(|row| udp_entry(row.dwOwningPid, v6_addr(row.ucLocalAddr, row.dwLocalPort))),
    );

    Ok(SocketSnapshot {
        tcp: connections(&tcp),
        udp,
    })
}

/// Keeps live connections and derives their direction from the listening ports.
fn connections(rows: &[TcpRow]) -> Vec<SocketEntry> {
    let listening: HashSet<u16> = rows
        .iter()
        .filter(|row| row.state == MIB_TCP_STATE_LISTEN)
        .map(|row| row.local.port())
        .collect();
    rows.iter()
        // States after a local close are left out: their owner is done with the connection.
        .filter(|row| {
            matches!(
                row.state,
                MIB_TCP_STATE_ESTAB
                    | MIB_TCP_STATE_SYN_SENT
                    | MIB_TCP_STATE_SYN_RCVD
                    | MIB_TCP_STATE_CLOSE_WAIT
            )
        })
        .map(|row| SocketEntry {
            key: FlowKey {
                pid: row.pid,
                protocol: Protocol::Tcp,
                local: row.local,
                remote: row.remote,
            },
            inbound: listening.contains(&row.local.port()),
            closing: row.state == MIB_TCP_STATE_CLOSE_WAIT,
        })
        .collect()
}

fn udp_entry(pid: u32, local: SocketAddr) -> SocketEntry {
    let unspecified = match local.ip() {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    };
    let remote = SocketAddr::new(unspecified, 0);
    SocketEntry {
        key: FlowKey {
            pid,
            protocol: Protocol::Udp,
            local,
            remote,
        },
        inbound: !crate::flow_table::is_ephemeral(local.port()),
        closing: false,
    }
}

/// Addresses assigned to this machine's network interfaces.
pub fn local_addresses() -> windows::core::Result<HashSet<IpAddr>> {
    /// Frees a table that the IP Helper API allocated.
    struct MibTable(*mut MIB_UNICASTIPADDRESS_TABLE);
    impl Drop for MibTable {
        fn drop(&mut self) {
            // SAFETY: the pointer came from GetUnicastIpAddressTable and is freed exactly once.
            unsafe { FreeMibTable(self.0.cast_const().cast()) };
        }
    }

    let mut table = std::ptr::null_mut();
    // SAFETY: `table` is a valid out-pointer; on success it owns an API allocation.
    unsafe { GetUnicastIpAddressTable(AF_UNSPEC, &mut table) }.ok()?;
    let table = MibTable(table);
    // SAFETY: on success the table holds `NumEntries` initialized rows starting at `Table`. The
    // slice is built from the raw table pointer and only used while the guard is alive.
    let rows = unsafe {
        std::slice::from_raw_parts(
            (&raw const (*table.0).Table)
                .cast::<windows::Win32::NetworkManagement::IpHelper::MIB_UNICASTIPADDRESS_ROW>(),
            (*table.0).NumEntries as usize,
        )
    };
    Ok(rows
        .iter()
        .filter_map(|row| {
            // SAFETY: `si_family` is valid in every variant of the union and names the active one.
            unsafe {
                match row.Address.si_family {
                    AF_INET => Some(IpAddr::V4(Ipv4Addr::from(
                        row.Address.Ipv4.sin_addr.S_un.S_addr.to_ne_bytes(),
                    ))),
                    AF_INET6 => Some(IpAddr::V6(Ipv6Addr::from(
                        row.Address.Ipv6.sin6_addr.u.Byte,
                    ))),
                    _ => None,
                }
            }
        })
        .collect())
}

/// Calls a table function until its buffer is large enough and copies out the rows.
///
/// # Safety
/// `call` must fill the buffer with a `u32` row count directly followed by that many `Row`s, and
/// `Row` must be a plain Win32 struct that is valid for any bit pattern.
unsafe fn read_rows<Row: Copy>(
    mut call: impl FnMut(Option<*mut c_void>, &mut u32) -> u32,
) -> windows::core::Result<Vec<Row>> {
    const { assert!(align_of::<Row>() <= align_of::<u32>()) };
    const HEADER: usize = size_of::<u32>();

    let mut buffer: Vec<u32> = Vec::new();
    let mut size = 0u32;
    // The table can grow between the size query and the read, hence the retries.
    for _ in 0..8 {
        let table = (!buffer.is_empty()).then(|| buffer.as_mut_ptr().cast::<c_void>());
        match WIN32_ERROR(call(table, &mut size)) {
            NO_ERROR if buffer.is_empty() => return Ok(Vec::new()),
            NO_ERROR => {
                let capacity = (buffer.len() * HEADER - HEADER) / size_of::<Row>();
                let count = (buffer[0] as usize).min(capacity);
                // SAFETY: `count` rows fit into the buffer behind the header (checked above), the
                // buffer is 4-byte aligned like `Row`, and the caller vouches for the contents.
                let rows = unsafe {
                    std::slice::from_raw_parts(buffer.as_ptr().add(1).cast::<Row>(), count)
                };
                return Ok(rows.to_vec());
            }
            ERROR_INSUFFICIENT_BUFFER => {
                // Some headroom for sockets opened in the meantime.
                size += 4096;
                buffer = vec![0; (size as usize).div_ceil(HEADER)];
            }
            error => return Err(error.into()),
        }
    }
    Err(ERROR_INSUFFICIENT_BUFFER.into())
}

/// Addresses and ports are stored in network byte order; the port uses the low 16 bits.
fn v4_addr(addr: u32, port: u32) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V4(Ipv4Addr::from(addr.to_ne_bytes())),
        u16::from_be(port as u16),
    )
}

fn v6_addr(addr: [u8; 16], port: u32) -> SocketAddr {
    SocketAddr::new(
        Ipv6Addr::from(addr).to_canonical(),
        u16::from_be(port as u16),
    )
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream, UdpSocket};

    use super::*;

    #[test]
    fn finds_live_tcp_connections_of_both_families_with_direction() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let listener = TcpListener::bind(bind).unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (server, _) = listener.accept().unwrap();

            let tcp = snapshot().unwrap().tcp;
            for (socket, inbound) in [(&client, false), (&server, true)] {
                let key = FlowKey {
                    pid: std::process::id(),
                    protocol: Protocol::Tcp,
                    local: socket.local_addr().unwrap(),
                    remote: socket.peer_addr().unwrap(),
                };
                let entry = tcp
                    .iter()
                    .find(|entry| entry.key == key)
                    .expect("socket is listed");
                assert_eq!((entry.inbound, entry.closing), (inbound, false));
            }
        }
    }

    #[test]
    fn finds_bound_udp_sockets_of_both_families() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let socket = UdpSocket::bind(bind).unwrap();
            let local = socket.local_addr().unwrap();
            let udp = snapshot().unwrap().udp;
            let entry = udp
                .iter()
                .find(|entry| entry.key.local == local)
                .expect("listed");
            assert_eq!(entry.key.pid, std::process::id());
            assert!(entry.key.remote.ip().is_unspecified());
        }
    }

    #[test]
    fn local_addresses_contain_loopback() {
        assert!(local_addresses()
            .unwrap()
            .contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
    }

    #[test]
    fn sockets_without_a_live_owner_are_skipped() {
        let row = |state| TcpRow {
            pid: 1,
            state,
            local: "10.0.0.2:50000".parse().unwrap(),
            remote: "203.0.113.7:443".parse().unwrap(),
        };
        // 11 is TIME_WAIT.
        assert!(connections(&[row(MIB_TCP_STATE(11)), row(MIB_TCP_STATE_LISTEN)]).is_empty());
        assert!(connections(&[row(MIB_TCP_STATE_CLOSE_WAIT)])[0].closing);
    }
}
