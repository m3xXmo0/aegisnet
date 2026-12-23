//! User-mode WFP session: provider, sublayer and transactional filter updates.
//!
//! The session is dynamic, so Windows deletes everything it registered when the handle closes,
//! even if the process crashes. AegisNet therefore can never leave a machine without network,
//! and in return enforces rules only while it is running.

use crate::engine::{BlockedConnection, FilterBackend, SkipReason};
use crate::error::FirewallError;
use crate::rules::{v4_mask, FilterSpec};
use aegis_types::{Direction, Protocol};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ptr;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::time::{Duration, Instant};
use windows::core::{w, GUID, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

type Result<T> = std::result::Result<T, FirewallError>;

// Never change these: they are how AegisNet recognizes its own objects from earlier runs.
static SESSION_KEY: GUID = GUID::from_u128(0x78c4d910_23e3_4e7a_9059_27f4677f3d4b);
static PROVIDER_KEY: GUID = GUID::from_u128(0xed89c942_480c_4eb0_9042_18aaa75335cd);
static SUBLAYER_KEY: GUID = GUID::from_u128(0xc488447e_ff4b_4f5c_80ba_299f19c2a998);

/// Above the Windows Defender Firewall sublayers, so AegisNet blocks are decided first.
const SUBLAYER_WEIGHT: u16 = 0xF000;
const TXN_TIMEOUT_MS: u32 = 5_000;
/// Further drops are lost if nobody collects them. Other firewalls' drops count too.
const MAX_QUEUED_DROPS: usize = 4096;
/// WFP reports drops with a delay, so a deleted filter is remembered for this long.
const DROP_DELIVERY: Duration = Duration::from_secs(30);

const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];

fn layer(direction: Direction, ipv6: bool) -> GUID {
    match (direction, ipv6) {
        (Direction::Outbound, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        (Direction::Outbound, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        (Direction::Inbound, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        (Direction::Inbound, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

fn check(operation: &'static str, code: u32) -> Result<()> {
    if code == 0 {
        return Ok(());
    }
    Err(FirewallError::Wfp {
        operation,
        code,
        message: HRESULT::from_win32(code).message(),
    })
}

/// Like [`check`], but treats `missing` (an object that is already gone) as success.
fn check_delete(operation: &'static str, code: u32, missing: HRESULT) -> Result<()> {
    if code == missing.0 as u32 {
        return Ok(());
    }
    check(operation, code)
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

/// WFP structs take mutable string pointers but the API only reads through them.
fn static_pwstr(s: PCWSTR) -> PWSTR {
    PWSTR(s.0.cast_mut())
}

fn display_data(name: PCWSTR) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: static_pwstr(name),
        description: PWSTR::null(),
    }
}

/// Owns an open filter engine handle.
struct EngineHandle(HANDLE);

// SAFETY: the handle is an RPC binding without thread affinity, and `WfpSession` is only ever
// used through `&mut self`, so moving it to another thread cannot race.
unsafe impl Send for EngineHandle {}

impl EngineHandle {
    /// Fails with `FWP_E_ALREADY_EXISTS` while another session uses the same non-zero `key`.
    fn open(key: GUID, flags: u32) -> Result<Self> {
        let session = FWPM_SESSION0 {
            sessionKey: key,
            displayData: display_data(w!("AegisNet")),
            flags,
            txnWaitTimeoutInMSec: TXN_TIMEOUT_MS,
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // SAFETY: `session` (with its 'static name) and `handle` are aligned locals that outlive
        // the call. The handle is only wrapped, and later closed, if the call succeeded.
        let code = unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        };
        check("FwpmEngineOpen0", code)?;
        Ok(Self(handle))
    }
}

impl Drop for EngineHandle {
    fn drop(&mut self) {
        // SAFETY: `self.0` came from a successful FwpmEngineOpen0 and is closed only here.
        let code = unsafe { FwpmEngineClose0(self.0) };
        if let Err(error) = check("FwpmEngineClose0", code) {
            tracing::warn!(%error, "closing the WFP session failed");
        }
    }
}

/// An open transaction, aborted on drop unless committed.
struct Transaction<'a> {
    engine: &'a EngineHandle,
    committed: bool,
}

impl<'a> Transaction<'a> {
    fn begin(engine: &'a EngineHandle) -> Result<Self> {
        // SAFETY: the borrowed engine handle stays open for the lifetime of the transaction.
        check("FwpmTransactionBegin0", unsafe {
            FwpmTransactionBegin0(engine.0, 0)
        })?;
        Ok(Self {
            engine,
            committed: false,
        })
    }

    fn commit(mut self) -> Result<()> {
        // SAFETY: the engine handle is open and this transaction is in progress on it. If the
        // commit fails, `committed` stays false and `Drop` aborts.
        check("FwpmTransactionCommit0", unsafe {
            FwpmTransactionCommit0(self.engine.0)
        })?;
        self.committed = true;
        Ok(())
    }
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.committed {
            // SAFETY: the engine handle outlives `self`. If the transaction is already gone the
            // call only returns an error, which leaves nothing to clean up.
            unsafe { FwpmTransactionAbort0(self.engine.0) };
        }
    }
}

/// Memory allocated by the WFP API.
struct FwpmBox<T>(*mut T);

impl<T> Drop for FwpmBox<T> {
    fn drop(&mut self) {
        let mut memory: *mut c_void = self.0.cast();
        if !memory.is_null() {
            // SAFETY: a non-null pointer was allocated by a Fwpm* call and is freed only here.
            unsafe { FwpmFreeMemory0(&mut memory) };
        }
    }
}

fn app_id(exe_path: &str) -> Result<FwpmBox<FWP_BYTE_BLOB>> {
    let path = wide(exe_path);
    let mut blob = FwpmBox(ptr::null_mut());
    // SAFETY: `path` is NUL-terminated and outlives the call; the returned allocation is owned
    // by `blob`, which frees it on drop.
    let code = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(path.as_ptr()), &mut blob.0) };
    check("FwpmGetAppIdFromFileName0", code)?;
    Ok(blob)
}

struct FilterEnum<'a> {
    engine: &'a EngineHandle,
    handle: HANDLE,
}

impl Drop for FilterEnum<'_> {
    fn drop(&mut self) {
        // SAFETY: `handle` was created on this still open engine and is destroyed only here.
        unsafe { FwpmFilterDestroyEnumHandle0(self.engine.0, self.handle) };
    }
}

/// Ids of all filters in `layer` that belong to the AegisNet provider.
fn own_filters(engine: &EngineHandle, layer: GUID) -> Result<Vec<u64>> {
    const BATCH: u32 = 256;
    let template = FWPM_FILTER_ENUM_TEMPLATE0 {
        providerKey: ptr::from_ref(&PROVIDER_KEY).cast_mut(),
        layerKey: layer,
        enumType: FWP_FILTER_ENUM_OVERLAPPING,
        flags: FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
        actionMask: u32::MAX,
        ..Default::default()
    };
    let mut handle = HANDLE::default();
    // SAFETY: `template` and the static provider key it points to outlive the call and are only
    // read; the handle is destroyed by `FilterEnum`.
    let code = unsafe { FwpmFilterCreateEnumHandle0(engine.0, Some(&template), &mut handle) };
    check("FwpmFilterCreateEnumHandle0", code)?;
    let filters = FilterEnum { engine, handle };

    let mut ids = Vec::new();
    loop {
        let mut entries = FwpmBox(ptr::null_mut());
        let mut count = 0;
        // SAFETY: both handles are open; the returned array is owned and freed by `entries`.
        let code =
            unsafe { FwpmFilterEnum0(engine.0, filters.handle, BATCH, &mut entries.0, &mut count) };
        check("FwpmFilterEnum0", code)?;
        for index in 0..count as usize {
            // SAFETY: on success `entries` holds `count` aligned, valid filter pointers, which
            // stay allocated until `entries` drops at the end of this iteration.
            ids.push(unsafe { (**entries.0.add(index)).filterId });
        }
        if count < BATCH {
            return Ok(ids);
        }
    }
}

fn delete_filter(engine: &EngineHandle, id: u64) -> Result<()> {
    // SAFETY: the engine handle is open and `id` is passed by value.
    let code = unsafe { FwpmFilterDeleteById0(engine.0, id) };
    check_delete("FwpmFilterDeleteById0", code, FWP_E_FILTER_NOT_FOUND)
}

fn add_filter(
    engine: &EngineHandle,
    spec: &FilterSpec,
    app_id: Option<&FwpmBox<FWP_BYTE_BLOB>>,
) -> Result<u64> {
    let name = wide(&format!("AegisNet rule {}", spec.rule_id));
    let mut weight = spec.weight;
    let mut v4 = FWP_V4_ADDR_AND_MASK::default();
    let mut v6 = FWP_V6_ADDR_AND_MASK::default();

    let mut conditions = Vec::with_capacity(4);
    let mut equals = |field, kind, value| {
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: FWP_MATCH_EQUAL,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: kind,
                Anonymous: value,
            },
        });
    };
    if let Some(app_id) = app_id {
        equals(
            FWPM_CONDITION_ALE_APP_ID,
            FWP_BYTE_BLOB_TYPE,
            FWP_CONDITION_VALUE0_0 { byteBlob: app_id.0 },
        );
    }
    // A /0 network matches the whole family, which the layer already selects.
    if let Some(net) = spec.remote.filter(|net| net.prefix() > 0) {
        let (kind, value) = match net.addr() {
            IpAddr::V4(addr) => {
                // WFP expects IPv4 addresses and masks in host byte order.
                v4.addr = addr.into();
                v4.mask = v4_mask(net.prefix());
                (
                    FWP_V4_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v4AddrMask: &mut v4,
                    },
                )
            }
            IpAddr::V6(addr) => {
                v6.addr = addr.octets();
                v6.prefixLength = net.prefix();
                (
                    FWP_V6_ADDR_MASK,
                    FWP_CONDITION_VALUE0_0 {
                        v6AddrMask: &mut v6,
                    },
                )
            }
        };
        equals(FWPM_CONDITION_IP_REMOTE_ADDRESS, kind, value);
    }
    if let Some(port) = spec.remote_port {
        equals(
            FWPM_CONDITION_IP_REMOTE_PORT,
            FWP_UINT16,
            FWP_CONDITION_VALUE0_0 { uint16: port },
        );
    }
    if let Some(protocol) = spec.protocol {
        equals(
            FWPM_CONDITION_IP_PROTOCOL,
            FWP_UINT8,
            FWP_CONDITION_VALUE0_0 { uint8: protocol },
        );
    }

    if spec.except_loopback {
        conditions.push(FWPM_FILTER_CONDITION0 {
            fieldKey: FWPM_CONDITION_FLAGS,
            matchType: FWP_MATCH_FLAGS_NONE_SET,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: FWP_UINT32,
                Anonymous: FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                },
            },
        });
    }

    // A block is final. A permit stays overridable, so it never punches a hole into
    // Windows Defender Firewall.
    let (action, flags) = if spec.block {
        (FWP_ACTION_BLOCK, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT)
    } else {
        (FWP_ACTION_PERMIT, FWPM_FILTER_FLAG_NONE)
    };
    let filter = FWPM_FILTER0 {
        displayData: FWPM_DISPLAY_DATA0 {
            name: PWSTR(name.as_ptr().cast_mut()),
            description: PWSTR::null(),
        },
        flags,
        providerKey: ptr::from_ref(&PROVIDER_KEY).cast_mut(),
        layerKey: layer(spec.direction, spec.ipv6),
        subLayerKey: SUBLAYER_KEY,
        weight: FWP_VALUE0 {
            r#type: FWP_UINT64,
            Anonymous: FWP_VALUE0_0 {
                uint64: &mut weight,
            },
        },
        numFilterConditions: conditions.len() as u32,
        filterCondition: conditions.as_mut_ptr(),
        action: FWPM_ACTION0 {
            r#type: action,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut id = 0;
    // SAFETY: everything `filter` points to (`name`, `weight`, `v4`/`v6`, `conditions`, the app
    // id blob, the static provider key) is aligned, outlives the call and is copied by WFP. Each
    // union field written matches its type tag.
    let code = unsafe {
        FwpmFilterAdd0(
            engine.0,
            &filter,
            PSECURITY_DESCRIPTOR::default(),
            Some(&mut id),
        )
    };
    check("FwpmFilterAdd0", code)?;
    Ok(id)
}

/// Deletes the filters, sublayer and provider a previous run left behind. Needs a non-dynamic
/// session: dynamic ones may only delete what they added themselves.
fn remove_leftovers(engine: &EngineHandle) -> Result<()> {
    let transaction = Transaction::begin(engine)?;
    for layer in LAYERS {
        for id in own_filters(engine, layer)? {
            tracing::info!(id, "removing stale WFP filter");
            delete_filter(engine, id)?;
        }
    }
    // SAFETY: the engine handle is open and the static key outlives the call.
    let code = unsafe { FwpmSubLayerDeleteByKey0(engine.0, &SUBLAYER_KEY) };
    check_delete("FwpmSubLayerDeleteByKey0", code, FWP_E_SUBLAYER_NOT_FOUND)?;
    // SAFETY: as above.
    let code = unsafe { FwpmProviderDeleteByKey0(engine.0, &PROVIDER_KEY) };
    check_delete("FwpmProviderDeleteByKey0", code, FWP_E_PROVIDER_NOT_FOUND)?;
    transaction.commit()
}

/// Adds the AegisNet provider and sublayer, which live as long as the session if it is dynamic.
fn register(engine: &EngineHandle) -> Result<()> {
    let transaction = Transaction::begin(engine)?;
    let provider = FWPM_PROVIDER0 {
        providerKey: PROVIDER_KEY,
        displayData: display_data(w!("AegisNet")),
        ..Default::default()
    };
    // SAFETY: `provider` and its 'static name outlive the call, which copies them; a null
    // security descriptor selects the default one.
    let code = unsafe { FwpmProviderAdd0(engine.0, &provider, PSECURITY_DESCRIPTOR::default()) };
    check("FwpmProviderAdd0", code)?;

    let sublayer = FWPM_SUBLAYER0 {
        subLayerKey: SUBLAYER_KEY,
        displayData: display_data(w!("AegisNet Firewall Rules")),
        providerKey: ptr::from_ref(&PROVIDER_KEY).cast_mut(),
        weight: SUBLAYER_WEIGHT,
        ..Default::default()
    };
    // SAFETY: as for the provider; the provider key it points to is static and only read.
    let code = unsafe { FwpmSubLayerAdd0(engine.0, &sublayer, PSECURITY_DESCRIPTOR::default()) };
    check("FwpmSubLayerAdd0", code)?;
    transaction.commit()
}

/// A dropped connection and the id of the filter behind it, which may belong to anyone.
type NetDrop = (u64, BlockedConnection);

/// Listens to the drops of all WFP filters. Fields are dropped in order: the engine closes
/// before the sender is freed.
struct DropMonitor {
    engine: EngineHandle,
    subscription: HANDLE,
    received: Receiver<NetDrop>,
    /// WFP holds a pointer to it for as long as the subscription exists.
    _sender: Box<SyncSender<NetDrop>>,
}

// SAFETY: like the engine handle, the subscription handle has no thread affinity and is only
// used through the owning `DropMonitor`. The sender may be used from any thread by itself.
unsafe impl Send for DropMonitor {}

impl DropMonitor {
    fn open() -> Result<Self> {
        let engine = EngineHandle::open(GUID::zeroed(), FWPM_SESSION_FLAG_DYNAMIC)?;
        let (sender, received) = sync_channel(MAX_QUEUED_DROPS);
        let sender = Box::new(sender);
        // Without conditions it selects every event.
        let mut template = FWPM_NET_EVENT_ENUM_TEMPLATE0::default();
        let request = FWPM_NET_EVENT_SUBSCRIPTION0 {
            enumTemplate: &mut template,
            ..Default::default()
        };
        let mut subscription = HANDLE::default();
        // SAFETY: `request` and `template` are aligned locals that WFP copies during the call.
        // The context points into the boxed sender, whose address is stable and which `Self`
        // keeps alive until the subscription has ended.
        let code = unsafe {
            FwpmNetEventSubscribe1(
                engine.0,
                &request,
                Some(on_net_event),
                Some(ptr::from_ref::<SyncSender<NetDrop>>(&sender).cast()),
                &mut subscription,
            )
        };
        check("FwpmNetEventSubscribe1", code)?;
        Ok(Self {
            engine,
            subscription,
            received,
            _sender: sender,
        })
    }
}

impl Drop for DropMonitor {
    fn drop(&mut self) {
        // SAFETY: both handles are open and the subscription is ended only here. The call waits
        // for a running callback, which cannot deadlock because `on_net_event` takes no locks.
        let code = unsafe { FwpmNetEventUnsubscribe0(self.engine.0, self.subscription) };
        if let Err(error) = check("FwpmNetEventUnsubscribe0", code) {
            tracing::warn!(%error, "ending the WFP event subscription failed");
        }
    }
}

/// # Safety
/// Only WFP may call this, for a subscription made by [`DropMonitor::open`].
unsafe extern "system" fn on_net_event(context: *mut c_void, event: *const FWPM_NET_EVENT2) {
    // SAFETY: `context` is the boxed sender, which outlives the subscription and is only used
    // through shared references. WFP passes a valid event for the duration of the callback.
    let (sender, event) = unsafe { (&*context.cast::<SyncSender<NetDrop>>(), &*event) };
    // SAFETY: the event comes from WFP.
    if let Some(drop) = unsafe { parse_drop(event) } {
        // WFP must not be held up, so a full queue loses the event.
        let _ = sender.try_send(drop);
    }
}

/// Decodes a drop. The direction is a placeholder that the filter behind it settles.
///
/// # Safety
/// The type tag, header flags, pointers and sizes in `event` must be consistent, as in every
/// event that WFP delivers.
unsafe fn parse_drop(event: &FWPM_NET_EVENT2) -> Option<NetDrop> {
    const NEEDED: u32 = FWPM_NET_EVENT_FLAG_IP_VERSION_SET
        | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET
        | FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
        | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET;
    let header = &event.header;
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP || header.flags & NEEDED != NEEDED {
        return None;
    }
    // SAFETY: the type tag, checked above, names this union member; it is null or valid.
    let drop = unsafe { event.Anonymous.classifyDrop.as_ref() }?;
    let (local, remote): (IpAddr, IpAddr) = match header.ipVersion {
        // SAFETY: both addresses are set and `ipVersion` names the member. IPv4 addresses are in
        // host byte order.
        FWP_IP_VERSION_V4 => unsafe {
            (
                Ipv4Addr::from(header.Anonymous1.localAddrV4).into(),
                Ipv4Addr::from(header.Anonymous2.remoteAddrV4).into(),
            )
        },
        // SAFETY: as above; IPv6 addresses are plain byte arrays. Those of dual-stack sockets may
        // be mapped IPv4 addresses.
        FWP_IP_VERSION_V6 => unsafe {
            (
                Ipv6Addr::from(header.Anonymous1.localAddrV6.byteArray16).to_canonical(),
                Ipv6Addr::from(header.Anonymous2.remoteAddrV6.byteArray16).to_canonical(),
            )
        },
        _ => return None,
    };
    let protocol = match header.ipProtocol {
        6 => Protocol::Tcp,
        17 => Protocol::Udp,
        1 | 58 => Protocol::Icmp,
        _ => Protocol::Other,
    };
    let port = |flag, port| {
        // ICMP events carry type and code in the port fields.
        let is_set = header.flags & flag != 0 && protocol != Protocol::Icmp;
        if is_set {
            port
        } else {
            0
        }
    };
    let app_id = &header.appId;
    let exe_path = if header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0 && !app_id.data.is_null() {
        // SAFETY: the blob holds `size` readable bytes during the callback. They are read as
        // bytes, which need no alignment, and copied out.
        let bytes = unsafe { std::slice::from_raw_parts(app_id.data, app_id.size as usize) };
        let units = bytes.as_chunks::<2>().0.iter();
        let units = units.map(|unit| u16::from_ne_bytes(*unit));
        String::from_utf16_lossy(&units.take_while(|unit| *unit != 0).collect::<Vec<_>>())
    } else {
        String::new()
    };
    let connection = BlockedConnection {
        exe_path,
        protocol,
        direction: Direction::Outbound,
        local: SocketAddr::new(
            local,
            port(FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET, header.localPort),
        ),
        remote: SocketAddr::new(
            remote,
            port(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET, header.remotePort),
        ),
    };
    Some((drop.filterId, connection))
}

/// The AegisNet filters by the ids that drops refer to.
#[derive(Default)]
struct FilterLog {
    applied: HashMap<FilterSpec, u64>,
    /// Deleted filters whose drops may still be on their way, and since when.
    retired: HashMap<u64, (Direction, Instant)>,
}

impl FilterLog {
    /// Follows a committed transaction that deleted all filters but `wanted` and made `added`.
    fn replace(
        &mut self,
        wanted: &HashSet<&FilterSpec>,
        added: Vec<(FilterSpec, u64)>,
        now: Instant,
    ) {
        self.applied.retain(|spec, id| {
            let keep = wanted.contains(spec);
            if !keep {
                self.retired.insert(*id, (spec.direction, now));
            }
            keep
        });
        self.applied.extend(added);
    }

    /// Picks the drops that AegisNet filters caused.
    fn own_drops(
        &mut self,
        drops: impl Iterator<Item = NetDrop>,
        now: Instant,
    ) -> Vec<BlockedConnection> {
        let retired = self.retired.iter().map(|(id, (d, _))| (*id, *d));
        let applied = self.applied.iter().map(|(spec, id)| (*id, spec.direction));
        let own: HashMap<u64, Direction> = retired.chain(applied).collect();
        let blocked = drops
            .filter_map(|(filter_id, connection)| {
                let direction = *own.get(&filter_id)?;
                Some(BlockedConnection {
                    direction,
                    ..connection
                })
            })
            .collect();
        // Only now: the drops above may have waited here for longer than WFP took.
        self.retired
            .retain(|_, (_, since)| now.duration_since(*since) < DROP_DELIVERY);
        blocked
    }
}

/// Why a rule is skipped whose executable has no app id.
fn skip_reason(error: &FirewallError) -> SkipReason {
    const FILE_NOT_FOUND: u32 = ERROR_FILE_NOT_FOUND.0;
    const PATH_NOT_FOUND: u32 = ERROR_PATH_NOT_FOUND.0;
    match error {
        FirewallError::Wfp {
            code: FILE_NOT_FOUND | PATH_NOT_FOUND,
            ..
        } => SkipReason::ExecutableNotFound,
        error => SkipReason::ExecutableUnavailable {
            message: error.to_string(),
        },
    }
}

/// An elevated WFP session holding the AegisNet provider, sublayer and filters.
pub(crate) struct WfpSession {
    engine: EngineHandle,
    filters: FilterLog,
    /// `None` if drops cannot be observed. Filters work without it.
    drops: Option<DropMonitor>,
}

impl WfpSession {
    /// Opens the session, removes leftovers of earlier runs and registers provider and sublayer.
    /// Fails if another running AegisNet instance holds the session.
    pub(crate) fn open() -> Result<Self> {
        // Claimed first, so the cleanup below cannot hit a live instance's filters.
        let engine = EngineHandle::open(SESSION_KEY, FWPM_SESSION_FLAG_DYNAMIC)?;
        remove_leftovers(&EngineHandle::open(GUID::zeroed(), 0)?)?;
        register(&engine)?;
        let drops = DropMonitor::open()
            .inspect_err(|error| tracing::warn!(%error, "blocked connections are not counted"))
            .ok();
        tracing::info!("WFP session opened");
        Ok(Self {
            engine,
            filters: FilterLog::default(),
            drops,
        })
    }
}

impl FilterBackend for WfpSession {
    fn sync(&mut self, desired: &[FilterSpec]) -> Result<BTreeMap<String, SkipReason>> {
        let mut skipped = BTreeMap::new();
        let mut app_ids: HashMap<&str, Result<FwpmBox<FWP_BYTE_BLOB>>> = HashMap::new();
        let applied = &self.filters.applied;
        let wanted: HashSet<&FilterSpec> = desired.iter().collect();
        let mut added = Vec::new();

        // Opened even without changes: this is what detects a session lost in the meantime.
        let transaction = Transaction::begin(&self.engine)?;
        for (spec, id) in applied {
            if !wanted.contains(spec) {
                delete_filter(&self.engine, *id)?;
            }
        }
        for spec in desired.iter().filter(|s| !applied.contains_key(s)) {
            let app_id = match spec.exe_path.as_deref() {
                Some(path) => match app_ids.entry(path).or_insert_with(|| app_id(path)) {
                    Ok(app_id) => Some(&*app_id),
                    // Adding the filter without the app condition would hit every program.
                    Err(error) => {
                        skipped.insert(spec.rule_id.clone(), skip_reason(error));
                        continue;
                    }
                },
                None => None,
            };
            added.push((spec.clone(), add_filter(&self.engine, spec, app_id)?));
        }
        transaction.commit()?;

        self.filters.replace(&wanted, added, Instant::now());
        Ok(skipped)
    }

    fn drain_blocked(&mut self) -> Vec<BlockedConnection> {
        let monitor = self.drops.iter();
        let drops = monitor.flat_map(|monitor| monitor.received.try_iter());
        self.filters.own_drops(drops, Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AegisFirewall, EnforcementStatus, FirewallConfig, FirewallEngine};
    use aegis_types::{CreateFirewallRuleRequest, FirewallRuleTarget, RuleAction};
    use std::net::{TcpListener, TcpStream, ToSocketAddrs};
    use std::os::windows::io::AsRawSocket;
    use std::sync::Mutex;
    use windows::Win32::Foundation::FWP_E_ALREADY_EXISTS;
    use windows::Win32::Networking::WinSock::{setsockopt, IPPROTO_IPV6, IPV6_V6ONLY, SOCKET};

    /// Only one session at a time may use the real session key.
    static REAL_SESSION: Mutex<()> = Mutex::new(());

    /// A TCP rule for the outbound connections of this test executable.
    fn request(
        action: RuleAction,
        priority: u16,
        cidr: Option<&str>,
        port: Option<u16>,
    ) -> CreateFirewallRuleRequest {
        CreateFirewallRuleRequest {
            name: "aegis-firewall test".into(),
            action,
            target: FirewallRuleTarget {
                exe_path: Some(std::env::current_exe().unwrap().to_str().unwrap().into()),
                remote_ip: None,
                remote_cidr: cidr.map(Into::into),
                domain: None,
                remote_port: port,
                protocol: Some(Protocol::Tcp),
                direction: Some(Direction::Outbound),
            },
            priority: Some(priority),
            notes: None,
            expires_at_ms: None,
        }
    }

    fn start() -> AegisFirewall {
        AegisFirewall::new(FirewallConfig {
            is_elevated: true,
            enabled: true,
            ask_to_connect_enabled: false,
            default_outbound_action: RuleAction::Allow,
            rules: Vec::new(),
        })
    }

    /// Connects to IPv4 loopback the way programs with one socket for both families do.
    fn connects_dual_stack(port: u16) -> bool {
        let socket = tokio::net::TcpSocket::new_v6().unwrap();
        // SAFETY: `socket` keeps the handle open during the call, which only reads the four
        // bytes of the option value.
        let code = unsafe {
            setsockopt(
                SOCKET(socket.as_raw_socket() as usize),
                IPPROTO_IPV6.0,
                IPV6_V6ONLY,
                Some(&0u32.to_ne_bytes()),
            )
        };
        assert_eq!(code, 0, "{}", std::io::Error::last_os_error());
        let target = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), port);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let connected = runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(500), socket.connect(target)).await
        });
        matches!(connected, Ok(Ok(_)))
    }

    #[test]
    fn app_id_resolves_existing_executables_only() {
        let exe = std::env::current_exe().unwrap();
        let blob = app_id(exe.to_str().unwrap()).unwrap();
        // SAFETY: `blob` holds a live allocation returned by a successful call.
        assert!(unsafe { (*blob.0).size } > 0);

        let missing = app_id(r"C:\aegisnet\does-not-exist.exe").err().unwrap();
        assert_eq!(skip_reason(&missing), SkipReason::ExecutableNotFound);
        let denied = check("Op", 5).unwrap_err();
        let message = denied.to_string();
        assert_eq!(
            skip_reason(&denied),
            SkipReason::ExecutableUnavailable { message }
        );
    }

    #[test]
    fn drops_are_attributed_to_filters_deleted_in_the_meantime() {
        let filter = |rule_id: &str, direction| FilterSpec {
            rule_id: rule_id.into(),
            block: true,
            weight: 1,
            direction,
            ipv6: false,
            exe_path: None,
            remote: None,
            remote_port: None,
            protocol: None,
            except_loopback: false,
        };
        let drop_by = |filter_id| {
            let connection = BlockedConnection {
                exe_path: String::new(),
                protocol: Protocol::Tcp,
                direction: Direction::Outbound,
                local: "10.0.0.2:50000".parse().unwrap(),
                remote: "203.0.113.7:443".parse().unwrap(),
            };
            (filter_id, connection)
        };
        let (old, new) = (
            filter("old", Direction::Inbound),
            filter("new", Direction::Outbound),
        );
        let start = Instant::now();
        let mut log = FilterLog::default();
        log.replace(&HashSet::from([&old]), vec![(old.clone(), 1)], start);
        log.replace(&HashSet::from([&new]), vec![(new.clone(), 2)], start);
        let mut directions = |ids: &[u64], now| -> Vec<_> {
            let drops = log.own_drops(ids.iter().copied().map(drop_by), now);
            drops.iter().map(|c| c.direction).collect()
        };

        let both = [Direction::Inbound, Direction::Outbound];
        assert_eq!(directions(&[1, 99, 2], start), both, "99 is not ours");
        // WFP may still have been holding this one back.
        assert_eq!(directions(&[1], start), [Direction::Inbound]);
        // Collected late, but received in time.
        assert_eq!(directions(&[1], start + DROP_DELIVERY).len(), 1);
        assert!(directions(&[1], start + DROP_DELIVERY).is_empty());
        assert_eq!(directions(&[2], start + DROP_DELIVERY).len(), 1);
    }

    #[test]
    fn check_reports_operation_and_code() {
        assert_eq!(check("Op", 0), Ok(()));
        let error = check("Op", 5).unwrap_err();
        assert!(error.to_string().starts_with("Op failed with 0x00000005: "));
        let not_found = FWP_E_FILTER_NOT_FOUND.0 as u32;
        assert_eq!(
            check_delete("Op", not_found, FWP_E_FILTER_NOT_FOUND),
            Ok(())
        );
        assert!(check_delete("Op", 5, FWP_E_FILTER_NOT_FOUND).is_err());
    }

    #[test]
    fn session_key_admits_only_one_session_at_a_time() {
        let key = GUID::from_u128(0x2f0c_1d1e_7a5b_4c39_9d1a_0b6e_53c4_8f27);
        let first = EngineHandle::open(key, FWPM_SESSION_FLAG_DYNAMIC).unwrap();
        let second = EngineHandle::open(key, FWPM_SESSION_FLAG_DYNAMIC);
        let already_exists = FWP_E_ALREADY_EXISTS.0 as u32;
        assert!(matches!(
            second.err(),
            Some(FirewallError::Wfp { code, .. }) if code == already_exists
        ));
        drop(first);
        assert!(EngineHandle::open(key, FWPM_SESSION_FLAG_DYNAMIC).is_ok());
    }

    #[test]
    fn drop_event_is_decoded() {
        let exe = std::env::current_exe().unwrap();
        let app = app_id(exe.to_str().unwrap()).unwrap();
        let mut drop = FWPM_NET_EVENT_CLASSIFY_DROP2 {
            filterId: 42,
            ..Default::default()
        };
        let mut event = FWPM_NET_EVENT2 {
            r#type: FWPM_NET_EVENT_TYPE_CLASSIFY_DROP,
            Anonymous: FWPM_NET_EVENT2_0 {
                classifyDrop: &mut drop,
            },
            ..Default::default()
        };
        let header = &mut event.header;
        header.flags = FWPM_NET_EVENT_FLAG_IP_VERSION_SET
            | FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET
            | FWPM_NET_EVENT_FLAG_LOCAL_ADDR_SET
            | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
            | FWPM_NET_EVENT_FLAG_LOCAL_PORT_SET
            | FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET
            | FWPM_NET_EVENT_FLAG_APP_ID_SET;
        header.ipVersion = FWP_IP_VERSION_V4;
        header.ipProtocol = 6;
        header.Anonymous1.localAddrV4 = 0x0A00_0002;
        header.Anonymous2.remoteAddrV4 = 0xCB00_7107;
        (header.localPort, header.remotePort) = (50_000, 443);
        // SAFETY: `app` holds a live allocation, which outlives `event`.
        header.appId = unsafe { *app.0 };

        // SAFETY: flags, tag and pointers were set consistently above.
        let (filter_id, blocked) = unsafe { parse_drop(&event) }.unwrap();
        assert_eq!((filter_id, blocked.protocol), (42, Protocol::Tcp));
        assert_eq!(blocked.local, "10.0.0.2:50000".parse().unwrap());
        assert_eq!(blocked.remote, "203.0.113.7:443".parse().unwrap());
        let path = blocked.exe_path;
        assert!(path.starts_with(r"\device\"), "{path}");
        let resolved = crate::engine::win32_path(&path);
        assert!(resolved.eq_ignore_ascii_case(exe.to_str().unwrap()));
        assert_eq!(crate::engine::win32_path("System"), "System");

        event.header.ipVersion = FWP_IP_VERSION_V6;
        event.header.ipProtocol = 58;
        let ip: Ipv6Addr = "2001:db8::1".parse().unwrap();
        event.header.Anonymous2.remoteAddrV6.byteArray16 = ip.octets();
        event.header.flags &= !FWPM_NET_EVENT_FLAG_APP_ID_SET;
        // SAFETY: as above.
        let (_, ping) = unsafe { parse_drop(&event) }.unwrap();
        assert_eq!(ping.remote, SocketAddr::new(ip.into(), 0));
        assert_eq!(
            (ping.protocol, ping.exe_path.as_str()),
            (Protocol::Icmp, "")
        );

        let mapped: Ipv6Addr = "::ffff:203.0.113.7".parse().unwrap();
        event.header.Anonymous2.remoteAddrV6.byteArray16 = mapped.octets();
        // SAFETY: as above.
        let (_, dual_stack) = unsafe { parse_drop(&event) }.unwrap();
        assert_eq!(dual_stack.remote, "203.0.113.7:0".parse().unwrap());

        event.r#type = FWPM_NET_EVENT_TYPE_IKEEXT_MM_FAILURE;
        // SAFETY: the tag no longer matches, so the union is not read.
        assert!(unsafe { parse_drop(&event) }.is_none());
    }

    /// Cuts the whole machine off the network for a moment; run it like the test below.
    #[test]
    #[ignore = "requires Administrator"]
    fn elevated_default_block_stops_and_reports_unknown_traffic() {
        let _session = REAL_SESSION.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let local = listener.local_addr().unwrap();
        // Reserved for documentation, so nobody answers.
        let outside: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let connect = |addr| TcpStream::connect_timeout(&addr, Duration::from_millis(500));
        let is_blocked = || {
            let error = connect(outside).unwrap_err();
            error.kind() == std::io::ErrorKind::PermissionDenied
        };
        assert!(!is_blocked(), "something else blocks this program");

        let exe = std::env::current_exe().unwrap();
        let firewall = AegisFirewall::new(FirewallConfig {
            is_elevated: true,
            enabled: true,
            ask_to_connect_enabled: false,
            default_outbound_action: RuleAction::Block,
            rules: Vec::new(),
        });
        let status = firewall.enforcement_status();
        assert!(
            matches!(status, EnforcementStatus::Active { .. }),
            "{status:?}"
        );
        assert!(is_blocked(), "the default policy had no effect");
        assert!(connect(local).is_ok(), "loopback must stay open");
        assert!(
            "www.iana.org:443".to_socket_addrs().is_ok(),
            "names must still resolve"
        );

        let deadline = Instant::now() + Duration::from_secs(10);
        let reported = loop {
            let blocked = firewall.drain_blocked();
            if let Some(found) = blocked.into_iter().find(|c| c.remote == outside) {
                break found;
            }
            assert!(Instant::now() < deadline, "the drop was not reported");
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(reported.direction, Direction::Outbound);
        assert_eq!(reported.protocol, Protocol::Tcp);
        assert!(reported
            .exe_path
            .eq_ignore_ascii_case(exe.to_str().unwrap()));

        let allow = CreateFirewallRuleRequest {
            name: "aegis-firewall test".into(),
            action: RuleAction::Allow,
            target: FirewallRuleTarget {
                exe_path: Some(exe.to_str().unwrap().into()),
                remote_ip: None,
                remote_cidr: None,
                domain: None,
                remote_port: None,
                protocol: None,
                direction: None,
            },
            priority: Some(0),
            notes: None,
            expires_at_ms: None,
        };
        firewall.add_rule(allow).unwrap();
        assert!(!is_blocked(), "a rule must beat the default policy");
    }

    /// Exercises the real filter engine; run from an elevated shell with
    /// `cargo test -p aegis-firewall -- --ignored`. Only affects this test executable.
    #[test]
    #[ignore = "requires Administrator"]
    fn elevated_rules_block_and_release_real_connections() {
        let _session = REAL_SESSION.lock().unwrap_or_else(|e| e.into_inner());
        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let v6 = TcpListener::bind("[::1]:0").unwrap();
        let connects = |addr: SocketAddr| {
            TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
        };
        let (v4, v6) = (v4.local_addr().unwrap(), v6.local_addr().unwrap());

        // Leave static objects behind, as a run without a dynamic session would.
        let exe = std::env::current_exe().unwrap();
        let blob = app_id(exe.to_str().unwrap()).unwrap();
        let leftover = FilterSpec {
            rule_id: "leftover".into(),
            block: true,
            weight: 1,
            direction: Direction::Outbound,
            ipv6: false,
            exe_path: None,
            remote: None,
            remote_port: Some(v4.port()),
            protocol: Some(6),
            except_loopback: false,
        };
        let crashed = EngineHandle::open(GUID::zeroed(), 0).unwrap();
        remove_leftovers(&crashed).unwrap();
        register(&crashed).unwrap();
        add_filter(&crashed, &leftover, Some(&blob)).unwrap();
        drop(crashed);
        assert!(!connects(v4), "leftover filter is not active");

        let firewall = start();
        assert_eq!(
            firewall.enforcement_status(),
            EnforcementStatus::Active {
                skipped_rules: Vec::new()
            }
        );
        assert!(connects(v4) && connects(v6), "leftover filter survived");
        assert!(matches!(
            start().enforcement_status(),
            EnforcementStatus::Unavailable { .. }
        ));

        let range = request(RuleAction::Block, 100, Some("127.0.0.0/8"), Some(v4.port()));
        let block_v4 = firewall.add_rule(range).unwrap();
        assert!(!connects(v4), "IPv4 CIDR + port block had no effect");
        assert!(connects(v6), "IPv4 rule leaked into IPv6");

        firewall
            .add_rule(request(RuleAction::Block, 100, Some("::1/128"), None))
            .unwrap();
        assert!(!connects(v6), "IPv6 block had no effect");

        let allow = firewall
            .add_rule(request(RuleAction::Allow, 200, None, None))
            .unwrap();
        assert!(connects(v4) && connects(v6), "priority was not honored");
        firewall.delete_rule(&allow.id).unwrap();
        assert!(!connects(v4));

        firewall.toggle_rule(&block_v4.id, false).unwrap();
        assert!(connects(v4), "disabled rule still blocks");
        firewall.toggle_rule(&block_v4.id, true).unwrap();
        assert!(!connects(v4));

        drop(firewall);
        assert!(connects(v4) && connects(v6), "filters outlived the session");
    }

    #[test]
    #[ignore = "requires Administrator"]
    fn elevated_drops_are_reported_after_their_rule_is_gone() {
        let _session = REAL_SESSION.lock().unwrap_or_else(|e| e.into_inner());
        // Reserved for documentation, so nobody answers.
        let outside: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let firewall = start();
        let block = request(RuleAction::Block, 100, Some("203.0.113.0/24"), None);
        let rule = firewall.add_rule(block).unwrap();
        let error = TcpStream::connect_timeout(&outside, Duration::from_millis(500)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
        firewall.delete_rule(&rule.id).unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        while !firewall.drain_blocked().iter().any(|c| c.remote == outside) {
            assert!(Instant::now() < deadline, "the drop was not reported");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    #[test]
    #[ignore = "requires Administrator"]
    fn elevated_ipv4_rules_stop_dual_stack_sockets() {
        let _session = REAL_SESSION.lock().unwrap_or_else(|e| e.into_inner());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        assert!(
            connects_dual_stack(port),
            "something else blocks this program"
        );

        let firewall = start();
        let status = firewall.enforcement_status();
        assert!(
            matches!(status, EnforcementStatus::Active { .. }),
            "{status:?}"
        );
        for cidr in ["127.0.0.1/32", "127.0.0.0/8", "0.0.0.0/0"] {
            let block = request(RuleAction::Block, 100, Some(cidr), None);
            let rule = firewall.add_rule(block).unwrap();
            assert!(!connects_dual_stack(port), "{cidr} let the socket through");
            firewall.delete_rule(&rule.id).unwrap();
            assert!(connects_dual_stack(port), "{cidr} was not lifted");
        }
    }
}
