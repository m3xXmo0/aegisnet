//! User-mode WFP session: provider, sublayer and transactional filter updates.
//!
//! The session is dynamic, so Windows deletes everything it registered when the handle closes,
//! even if the process crashes. AegisNet therefore can never leave a machine without network,
//! and in return enforces rules only while it is running.

use crate::engine::FilterBackend;
use crate::error::FirewallError;
use crate::rules::{v4_mask, FilterSpec};
use aegis_types::Direction;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ffi::c_void;
use std::net::IpAddr;
use std::ptr;
use windows::core::{w, GUID, HRESULT, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND, FWP_E_SUBLAYER_NOT_FOUND, HANDLE,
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

/// An elevated WFP session holding the AegisNet provider, sublayer and filters.
pub(crate) struct WfpSession {
    engine: EngineHandle,
    applied: HashMap<FilterSpec, u64>,
}

impl WfpSession {
    /// Opens the session, removes leftovers of earlier runs and registers provider and sublayer.
    /// Fails if another running AegisNet instance holds the session.
    pub(crate) fn open() -> Result<Self> {
        // Claimed first, so the cleanup below cannot hit a live instance's filters.
        let engine = EngineHandle::open(SESSION_KEY, FWPM_SESSION_FLAG_DYNAMIC)?;
        remove_leftovers(&EngineHandle::open(GUID::zeroed(), 0)?)?;
        register(&engine)?;
        tracing::info!("WFP session opened");
        Ok(Self {
            engine,
            applied: HashMap::new(),
        })
    }
}

impl FilterBackend for WfpSession {
    fn sync(&mut self, desired: &[FilterSpec]) -> Result<BTreeSet<String>> {
        let mut skipped = BTreeSet::new();
        let mut app_ids: HashMap<&str, Option<FwpmBox<FWP_BYTE_BLOB>>> = HashMap::new();
        let wanted: HashSet<&FilterSpec> = desired.iter().collect();
        let mut added = Vec::new();

        // Opened even without changes: this is what detects a session lost in the meantime.
        let transaction = Transaction::begin(&self.engine)?;
        for (spec, id) in &self.applied {
            if !wanted.contains(spec) {
                delete_filter(&self.engine, *id)?;
            }
        }
        for spec in desired.iter().filter(|s| !self.applied.contains_key(s)) {
            let app_id = match spec.exe_path.as_deref() {
                Some(path) => {
                    let resolved = app_ids.entry(path).or_insert_with(|| {
                        app_id(path)
                            .inspect_err(|error| tracing::debug!(path, %error, "no app id"))
                            .ok()
                    });
                    if resolved.is_none() {
                        // Adding the filter without the app condition would hit every program.
                        skipped.insert(spec.rule_id.clone());
                        continue;
                    }
                    resolved.as_ref()
                }
                None => None,
            };
            added.push((spec.clone(), add_filter(&self.engine, spec, app_id)?));
        }
        transaction.commit()?;

        self.applied.retain(|spec, _| wanted.contains(spec));
        self.applied.extend(added);
        Ok(skipped)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AegisFirewall, EnforcementStatus, FirewallConfig, FirewallEngine};
    use aegis_types::{CreateFirewallRuleRequest, FirewallRuleTarget, Protocol, RuleAction};
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::time::Duration;
    use windows::Win32::Foundation::FWP_E_ALREADY_EXISTS;

    #[test]
    fn app_id_resolves_existing_executables_only() {
        let exe = std::env::current_exe().unwrap();
        let blob = app_id(exe.to_str().unwrap()).unwrap();
        // SAFETY: `blob` holds a live allocation returned by a successful call.
        assert!(unsafe { (*blob.0).size } > 0);

        let missing = app_id(r"C:\aegisnet\does-not-exist.exe").err().unwrap();
        assert!(matches!(missing, FirewallError::Wfp { code: 2 | 3, .. }));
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

    /// Exercises the real filter engine; run from an elevated shell with
    /// `cargo test -p aegis-firewall -- --ignored`. Only affects this test executable.
    #[test]
    #[ignore = "requires Administrator"]
    fn elevated_rules_block_and_release_real_connections() {
        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let v6 = TcpListener::bind("[::1]:0").unwrap();
        let connects = |addr: SocketAddr| {
            TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok()
        };
        let (v4, v6) = (v4.local_addr().unwrap(), v6.local_addr().unwrap());
        let request = |action, priority, cidr: Option<&str>, port| CreateFirewallRuleRequest {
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
        };

        let start = || {
            AegisFirewall::new(FirewallConfig {
                is_elevated: true,
                enabled: true,
                ask_to_connect_enabled: false,
                rules: Vec::new(),
            })
        };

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
                skipped_rule_ids: Vec::new()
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
}
