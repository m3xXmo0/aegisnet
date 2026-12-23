//! PID to executable, publisher and signature resolution with a reuse-safe cache.

use std::collections::HashMap;
use std::mem::size_of;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime};

use aegis_types::ProcessInfo;
use windows::core::PWSTR;
use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, FILETIME, STILL_ACTIVE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::authenticode::{self, Signature};
use crate::handle::OwnedHandle;
use crate::lock;

/// How long a cache entry is trusted, as long as its PID is not reused.
const REVALIDATE_AFTER: Duration = Duration::from_secs(2);
/// Entries nobody asked for in this long are dropped.
const EVICT_AFTER: Duration = Duration::from_secs(300);
/// Longest path the Win32 API can return, in UTF-16 units.
const MAX_PATH_UTF16: usize = 32_768;

struct CachedProcess {
    info: ProcessInfo,
    /// Creation time, which tells a reused PID apart. `None` when the process can't be opened.
    created: Option<u64>,
    checked: Instant,
}

/// Identity of a file version, so a replaced executable is verified again.
type FileStamp = (u64, Option<SystemTime>);

/// Thread-safe resolver for process metadata.
#[derive(Default)]
pub struct ProcessResolver {
    processes: Mutex<HashMap<u32, CachedProcess>>,
    signatures: Mutex<HashMap<String, (FileStamp, Signature)>>,
}

impl ProcessResolver {
    /// Resolves a PID. Returns `None` when no such process exists.
    ///
    /// The first lookup of an executable verifies its signature and can take some 100 ms.
    /// Protected processes that deny access still resolve, with their bare image name as path.
    pub fn resolve(&self, pid: u32) -> Option<ProcessInfo> {
        match pid {
            0 => return Some(kernel_process(0, "System Idle Process")),
            4 => return Some(kernel_process(4, "System")),
            _ => {}
        }
        let hit = lock(&self.processes)
            .get(&pid)
            .filter(|hit| hit.checked.elapsed() < REVALIDATE_AFTER)
            .map(|hit| (hit.info.clone(), hit.created));
        if let Some((info, created)) = hit {
            if !is_reused(pid, created) {
                return Some(info);
            }
        }

        let Some(image) = query_image(pid) else {
            lock(&self.processes).remove(&pid);
            return None;
        };
        let known = lock(&self.processes)
            .get(&pid)
            .filter(|hit| {
                hit.created == image.created && hit.info.exe_path.eq_ignore_ascii_case(&image.path)
            })
            .map(|hit| hit.info.clone());
        // The lock is released here: signature checks are slow and must not block other lookups.
        let info = known.unwrap_or_else(|| self.describe(pid, image.path));

        let mut processes = lock(&self.processes);
        processes.retain(|_, entry| entry.checked.elapsed() < EVICT_AFTER);
        processes.insert(
            pid,
            CachedProcess {
                info: info.clone(),
                created: image.created,
                checked: Instant::now(),
            },
        );
        Some(info)
    }

    /// Describes a program by its path, or by a bare name such as "System", without a PID.
    pub fn describe_program(&self, exe_path: &str) -> ProcessInfo {
        match exe_path {
            "" => ProcessInfo {
                name: "Unknown program".to_owned(),
                ..self.describe(0, String::new())
            },
            "System" => kernel_process(0, exe_path),
            _ => self.describe(0, exe_path.to_owned()),
        }
    }

    fn describe(&self, pid: u32, path: String) -> ProcessInfo {
        let signature = self.signature(&path);
        ProcessInfo {
            pid,
            name: file_name(&path),
            exe_path: path,
            publisher: signature.publisher,
            is_signed: signature.is_signed,
            icon_base64: None,
        }
    }

    fn signature(&self, path: &str) -> Signature {
        let Ok(meta) = std::fs::metadata(path) else {
            return Signature::default();
        };
        let stamp = (meta.len(), meta.modified().ok());
        if let Some((cached, signature)) = lock(&self.signatures).get(path) {
            if *cached == stamp {
                return signature.clone();
            }
        }
        let signature = authenticode::inspect(Path::new(path));
        lock(&self.signatures).insert(path.to_owned(), (stamp, signature.clone()));
        signature
    }
}

/// Whether `exe_path` is a real file path rather than the bare name of an inaccessible process.
pub(crate) fn has_known_image(info: &ProcessInfo) -> bool {
    Path::new(&info.exe_path).is_absolute()
}

fn kernel_process(pid: u32, name: &str) -> ProcessInfo {
    ProcessInfo {
        pid,
        name: name.to_owned(),
        exe_path: name.to_owned(),
        publisher: Some("Microsoft Windows".to_owned()),
        is_signed: true,
        icon_base64: None,
    }
}

fn file_name(path: &str) -> String {
    Path::new(path).file_name().map_or_else(
        || path.to_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

struct Image {
    path: String,
    created: Option<u64>,
}

fn query_image(pid: u32) -> Option<Image> {
    match open_image(pid) {
        Ok(image) => image,
        // Access denied or a protected process: the process list still knows its name.
        Err(_) => image_name_from_snapshot(pid).map(|path| Image {
            path,
            created: None,
        }),
    }
}

/// Whether `pid` belongs to another process by now than the one created at `created`.
fn is_reused(pid: u32, created: Option<u64>) -> bool {
    match open_process(pid).and_then(|process| creation_time(&process)) {
        Ok(now) => created != Some(now),
        // shortcut: a process that denies access hides its creation time, so one that replaces
        // another such process goes unnoticed for REVALIDATE_AFTER. NtQuerySystemInformation
        // lists the creation times of all processes if that matters.
        Err(error) if error.code() == ERROR_ACCESS_DENIED.to_hresult() => created.is_some(),
        // Nobody has the PID now, so a late question still means its last owner.
        Err(_) => false,
    }
}

fn open_process(pid: u32) -> windows::core::Result<OwnedHandle> {
    // SAFETY: plain value arguments; the returned handle is owned by the guard right away.
    unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.map(OwnedHandle)
}

fn creation_time(process: &OwnedHandle) -> windows::core::Result<u64> {
    let mut created = FILETIME::default();
    let (mut exited, mut kernel, mut user) = Default::default();
    // SAFETY: the handle is open and all four out-pointers are live, aligned FILETIMEs.
    unsafe { GetProcessTimes(process.0, &mut created, &mut exited, &mut kernel, &mut user)? };
    Ok(u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime))
}

/// `Ok(None)` means the process has exited but something still holds a handle to it.
fn open_image(pid: u32) -> windows::core::Result<Option<Image>> {
    let process = open_process(pid)?;
    let mut exit_code = 0u32;
    // SAFETY: the handle is open and `exit_code` is a valid out-pointer.
    unsafe { GetExitCodeProcess(process.0, &mut exit_code)? };
    if exit_code != STILL_ACTIVE.0 as u32 {
        return Ok(None);
    }

    let mut buffer = vec![0u16; MAX_PATH_UTF16];
    let mut length = buffer.len() as u32;
    // SAFETY: `buffer` outlives the call and `length` holds its capacity in UTF-16 units.
    unsafe {
        QueryFullProcessImageNameW(
            process.0,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut length,
        )?;
    }
    Ok(Some(Image {
        path: String::from_utf16_lossy(&buffer[..length as usize]),
        created: Some(creation_time(&process)?),
    }))
}

fn image_name_from_snapshot(pid: u32) -> Option<String> {
    list_processes()
        .ok()?
        .into_iter()
        .find_map(|(id, name)| (id == pid).then_some(name))
}

/// PID and bare image name of every running process, readable without any privileges.
fn list_processes() -> windows::core::Result<Vec<(u32, String)>> {
    // SAFETY: plain value arguments; the returned handle is owned by the guard right away.
    let snapshot = OwnedHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)? });
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut processes = Vec::new();
    // SAFETY: `entry.dwSize` is set as the API requires and `entry` outlives the call.
    let mut next = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while next.is_ok() {
        let name = &entry.szExeFile;
        let length = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        processes.push((
            entry.th32ProcessID,
            String::from_utf16_lossy(&name[..length]),
        ));
        // SAFETY: same live snapshot handle and correctly sized entry as above.
        next = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    Ok(processes)
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};

    use super::*;

    #[test]
    fn resolves_the_current_process_with_its_real_path() {
        let info = ProcessResolver::default()
            .resolve(std::process::id())
            .unwrap();
        let exe = std::env::current_exe().unwrap();
        assert!(info.exe_path.eq_ignore_ascii_case(&exe.to_string_lossy()));
        assert_eq!(info.name, exe.file_name().unwrap().to_string_lossy());
        assert!(!info.is_signed, "cargo test binaries carry no signature");
        assert!(has_known_image(&info));
    }

    #[test]
    fn kernel_pids_resolve_without_an_image_path() {
        let resolver = ProcessResolver::default();
        for (pid, name) in [(0, "System Idle Process"), (4, "System")] {
            let info = resolver.resolve(pid).unwrap();
            assert_eq!((info.name.as_str(), info.is_signed), (name, true));
            assert!(!has_known_image(&info));
        }
    }

    #[test]
    fn programs_are_described_without_a_pid() {
        let resolver = ProcessResolver::default();
        let own = resolver.resolve(std::process::id()).unwrap();
        let described = resolver.describe_program(&own.exe_path);
        assert_eq!(described, ProcessInfo { pid: 0, ..own });
        assert!(resolver.describe_program("System").is_signed);
        assert_eq!(resolver.describe_program("").name, "Unknown program");
    }

    #[test]
    fn protected_processes_resolve_by_name_at_least() {
        // csrss.exe is a protected process that refuses OpenProcess to standard users.
        let processes = list_processes().unwrap();
        let (pid, name) = processes
            .iter()
            .find(|(_, name)| name.eq_ignore_ascii_case("csrss.exe"))
            .expect("csrss.exe runs in every Windows session");
        let info = ProcessResolver::default().resolve(*pid).unwrap();
        assert!(info.name.eq_ignore_ascii_case(name));
    }

    #[test]
    fn unknown_pid_is_none() {
        // Windows PIDs are multiples of four.
        assert!(ProcessResolver::default().resolve(u32::MAX - 2).is_none());
    }

    #[test]
    fn exited_process_leaves_the_cache_after_revalidation() {
        let resolver = ProcessResolver::default();
        let mut child = Command::new("cmd")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        assert!(resolver
            .resolve(pid)
            .unwrap()
            .name
            .eq_ignore_ascii_case("cmd.exe"));

        child.kill().unwrap();
        child.wait().unwrap();
        lock(&resolver.processes).get_mut(&pid).unwrap().checked -= REVALIDATE_AFTER;
        assert!(resolver.resolve(pid).is_none());
        assert!(lock(&resolver.processes).is_empty());
    }

    /// Makes the cache believe that `pid` belonged to another process a moment ago.
    fn pretend_reuse(resolver: &ProcessResolver, pid: u32) {
        resolver.resolve(pid).unwrap();
        let mut processes = lock(&resolver.processes);
        let entry = processes.get_mut(&pid).unwrap();
        entry.created = Some(1);
        entry.info.name = "stale.exe".to_owned();
    }

    #[test]
    fn reused_pid_is_resolved_again_at_once() {
        let resolver = ProcessResolver::default();
        let pid = std::process::id();
        pretend_reuse(&resolver, pid);
        assert_ne!(resolver.resolve(pid).unwrap().name, "stale.exe");
    }

    #[test]
    fn pid_reused_by_a_protected_process_is_resolved_again_at_once() {
        let resolver = ProcessResolver::default();
        let (pid, _) = list_processes()
            .unwrap()
            .into_iter()
            .find(|(_, name)| name.eq_ignore_ascii_case("csrss.exe"))
            .unwrap();
        pretend_reuse(&resolver, pid);
        assert_ne!(resolver.resolve(pid).unwrap().name, "stale.exe");
    }

    #[test]
    fn exited_process_is_still_named_until_its_pid_is_reused() {
        let resolver = ProcessResolver::default();
        let mut child = Command::new("cmd")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        let running = resolver.resolve(pid);
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(resolver.resolve(pid), running, "its handle is still open");
        drop(child);
        assert_eq!(resolver.resolve(pid), running, "nobody has the PID");
    }
}
