//! Authenticode verification (embedded and catalog signatures) and publisher lookup.
//!
//! Verification is strictly offline: revocation is not checked and no URLs are fetched.

use std::ffi::c_void;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::io::AsRawHandle;
use std::path::Path;

use windows::core::{w, HSTRING, PCWSTR};
use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows::Win32::Security::Cryptography::{CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE};
use windows::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};

/// Signature state of an executable.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Signature {
    /// True only when Windows trusts the signature and it matches the file content.
    pub is_signed: bool,
    /// Certificate subject for trusted files, else the unverified `CompanyName` resource.
    pub publisher: Option<String>,
}

/// Checks the embedded signature, then the system catalogs, then falls back to version info.
pub(crate) fn inspect(path: &Path) -> Signature {
    let wide = HSTRING::from(path.as_os_str());
    match verify_embedded(&wide).or_else(|| verify_catalog(path, &wide)) {
        Some(publisher) => Signature {
            is_signed: true,
            publisher: publisher.or_else(|| company_name(&wide)),
        },
        None => Signature {
            is_signed: false,
            publisher: company_name(&wide),
        },
    }
}

/// `Some(publisher)` when the signature embedded in the file is trusted.
fn verify_embedded(path: &HSTRING) -> Option<Option<String>> {
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(path.as_ptr()),
        ..Default::default()
    };
    let mut data = trust_data();
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.Anonymous = WINTRUST_DATA_0 { pFile: &mut file };
    // SAFETY: `data` points at `file`, which points at `path`; both outlive the call.
    unsafe { verify(data) }
}

/// `Some(publisher)` when a trusted system catalog lists the file's hash.
///
/// Most Windows components are signed this way and carry no embedded signature.
fn verify_catalog(path: &Path, wide: &HSTRING) -> Option<Option<String>> {
    let file = File::open(path).ok()?;
    let file_handle = HANDLE(file.as_raw_handle());
    [w!("SHA256"), w!("SHA1")]
        .into_iter()
        .find_map(|algorithm| verify_catalog_hash(file_handle, wide, algorithm))
}

fn verify_catalog_hash(file: HANDLE, path: &HSTRING, algorithm: PCWSTR) -> Option<Option<String>> {
    let admin = CatalogAdmin::acquire(algorithm)?;

    let mut length = 0u32;
    // SAFETY: `admin` and `file` are open; a null buffer asks for the required length only. The
    // call reports the length through the out-pointer even when it returns an error.
    let _ = unsafe { CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut length, None, 0) };
    if length == 0 {
        return None;
    }
    let mut hash = vec![0u8; length as usize];
    // SAFETY: `hash` has exactly the `length` bytes requested above and outlives the call.
    unsafe {
        CryptCATAdminCalcHashFromFileHandle2(admin.0, file, &mut length, Some(hash.as_mut_ptr()), 0)
    }
    .ok()?;
    hash.truncate(length as usize);

    // SAFETY: `admin` is open and `hash` outlives the call. The context is owned by the guard.
    let context = unsafe { CryptCATAdminEnumCatalogFromHash(admin.0, &hash, 0, None) };
    if context == 0 {
        return None;
    }
    let catalog = CatalogContext {
        admin: &admin,
        context,
    };

    let mut info = CATALOG_INFO {
        cbStruct: size_of::<CATALOG_INFO>() as u32,
        ..Default::default()
    };
    // SAFETY: the catalog context is alive and `info.cbStruct` is set as the API requires.
    unsafe { CryptCATCatalogInfoFromContext(catalog.context, &mut info, 0) }.ok()?;

    // Catalog members are tagged with the uppercase hex form of their hash.
    let tag: String = hash.iter().map(|byte| format!("{byte:02X}")).collect();
    let tag = HSTRING::from(tag);
    let mut member = WINTRUST_CATALOG_INFO {
        cbStruct: size_of::<WINTRUST_CATALOG_INFO>() as u32,
        pcwszCatalogFilePath: PCWSTR(info.wszCatalogFile.as_ptr()),
        pcwszMemberTag: PCWSTR(tag.as_ptr()),
        pcwszMemberFilePath: PCWSTR(path.as_ptr()),
        hMemberFile: file,
        pbCalculatedFileHash: hash.as_mut_ptr(),
        cbCalculatedFileHash: length,
        hCatAdmin: admin.0,
        ..Default::default()
    };
    let mut data = trust_data();
    data.dwUnionChoice = WTD_CHOICE_CATALOG;
    data.Anonymous = WINTRUST_DATA_0 {
        pCatalog: &mut member,
    };
    // SAFETY: everything `member` points at (catalog path, tag, file path, hash) and the open
    // file, catalog and admin handles live until the end of this function.
    unsafe { verify(data) }
}

fn trust_data() -> WINTRUST_DATA {
    WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL,
        ..Default::default()
    }
}

/// Runs the generic Authenticode policy and reads the signer from its state.
///
/// # Safety
/// The subject that `data` points to must stay valid for the whole call.
unsafe fn verify(data: WINTRUST_DATA) -> Option<Option<String>> {
    let mut state = TrustState(data);
    // SAFETY: the caller guarantees the subject pointers. The state that this call allocates is
    // released by `TrustState::drop`, whether or not verification succeeds.
    let status = unsafe { state.call() };
    (status == 0).then(|| state.signer_name())
}

/// Owns the verification state behind `hWVTStateData`.
struct TrustState(WINTRUST_DATA);

impl TrustState {
    /// # Safety
    /// The subject pointers inside `self.0` must be valid.
    unsafe fn call(&mut self) -> i32 {
        let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        // SAFETY: `action` and `self.0` are live, correctly sized structs; the null window is
        // allowed because the UI is disabled.
        unsafe {
            WinVerifyTrust(
                HWND::default(),
                &mut action,
                (&raw mut self.0).cast::<c_void>(),
            )
        }
    }

    fn signer_name(&self) -> Option<String> {
        // SAFETY: the state handle comes from a successful verify call and is only closed on
        // drop. The returned pointers belong to that state and are null-checked before use.
        unsafe {
            let provider = WTHelperProvDataFromStateData(self.0.hWVTStateData);
            if provider.is_null() {
                return None;
            }
            let signer = WTHelperGetProvSignerFromChain(provider, 0, false, 0);
            if signer.is_null() {
                return None;
            }
            let cert = WTHelperGetProvCertFromChain(signer, 0);
            if cert.is_null() || (*cert).pCert.is_null() {
                return None;
            }
            let mut name = [0u16; 256];
            let length = CertGetNameStringW(
                (*cert).pCert,
                CERT_NAME_SIMPLE_DISPLAY_TYPE,
                0,
                None,
                Some(&mut name),
            ) as usize;
            // The length includes the terminating null; 1 means "no name".
            (length > 1).then(|| String::from_utf16_lossy(&name[..length - 1]))
        }
    }
}

impl Drop for TrustState {
    fn drop(&mut self) {
        self.0.dwStateAction = WTD_STATEACTION_CLOSE;
        // SAFETY: closing uses the same struct as the verify call and frees its state once. The
        // close action reads the state handle, not the subject.
        unsafe { self.call() };
    }
}

/// Owns a catalog administrator context.
struct CatalogAdmin(isize);

impl CatalogAdmin {
    fn acquire(algorithm: PCWSTR) -> Option<Self> {
        let mut admin = 0isize;
        // SAFETY: `admin` is a valid out-pointer and `algorithm` a static null-terminated string.
        unsafe { CryptCATAdminAcquireContext2(&mut admin, None, algorithm, None, 0) }.ok()?;
        Some(Self(admin))
    }
}

impl Drop for CatalogAdmin {
    fn drop(&mut self) {
        // SAFETY: the context was acquired in `acquire` and is released exactly once.
        let _ = unsafe { CryptCATAdminReleaseContext(self.0, 0) };
    }
}

/// Owns a catalog context; the borrow keeps its administrator context open for longer.
struct CatalogContext<'a> {
    admin: &'a CatalogAdmin,
    context: isize,
}

impl Drop for CatalogContext<'_> {
    fn drop(&mut self) {
        // SAFETY: both handles are open, and this one is released exactly once.
        let _ = unsafe { CryptCATAdminReleaseCatalogContext(self.admin.0, self.context, 0) };
    }
}

/// `CompanyName` from the PE version resource. Anyone can write anything there.
fn company_name(path: &HSTRING) -> Option<String> {
    // SAFETY: `path` is null-terminated and outlives the call.
    let size = unsafe { GetFileVersionInfoSizeW(path, None) };
    if size == 0 {
        return None;
    }
    // The block holds 32-bit aligned structures, hence `u32` elements.
    let mut block = vec![0u32; (size as usize).div_ceil(4)];
    // SAFETY: `block` provides at least `size` writable, 4-byte aligned bytes.
    unsafe { GetFileVersionInfoW(path, 0, size, block.as_mut_ptr().cast()) }.ok()?;

    let translations = query_words(&block, "\\VarFileInfo\\Translation", 1)?;
    translations.as_chunks::<2>().0.iter().find_map(|pair| {
        let key = format!(
            "\\StringFileInfo\\{:04x}{:04x}\\CompanyName",
            pair[0], pair[1]
        );
        let text = query_words(&block, &key, 2)?;
        let end = text.iter().position(|&c| c == 0).unwrap_or(text.len());
        let name = String::from_utf16_lossy(&text[..end]).trim().to_owned();
        (!name.is_empty()).then_some(name)
    })
}

/// Looks up a version value as UTF-16 units. `unit` is the byte size the API counts in: 2 for
/// strings, 1 for binary values.
fn query_words<'a>(block: &'a [u32], key: &str, unit: usize) -> Option<&'a [u16]> {
    let key = HSTRING::from(key);
    let mut value: *mut c_void = std::ptr::null_mut();
    let mut length = 0u32;
    // SAFETY: `block` was filled by GetFileVersionInfoW and `key` is null-terminated; both
    // out-pointers are valid for the call.
    let found =
        unsafe { VerQueryValueW(block.as_ptr().cast(), &key, &mut value, &mut length) }.as_bool();
    if !found || value.is_null() {
        return None;
    }
    // The file controls these offsets, so check them against the block instead of trusting them.
    let start = (value as usize).checked_sub(block.as_ptr() as usize)?;
    let words = length as usize * unit / 2;
    if start % 2 != 0 || start.checked_add(words * 2)? > size_of_val(block) {
        return None;
    }
    // SAFETY: the range is 2-byte aligned and inside `block` (checked above), and the returned
    // slice borrows `block`.
    Some(unsafe { std::slice::from_raw_parts(value.cast::<u16>(), words) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn system32(file: &str) -> std::path::PathBuf {
        Path::new(&std::env::var_os("SystemRoot").unwrap())
            .join("System32")
            .join(file)
    }

    #[test]
    fn windows_component_is_signed_by_microsoft() {
        let signature = inspect(&system32("svchost.exe"));
        assert!(signature.is_signed);
        assert!(signature.publisher.unwrap().contains("Microsoft"));
    }

    #[test]
    fn catalog_signed_file_is_recognized_without_embedded_signature() {
        let path = system32("ping.exe");
        let wide = HSTRING::from(path.as_os_str());
        assert_eq!(
            verify_embedded(&wide),
            None,
            "ping.exe only has a catalog signature"
        );
        assert!(verify_catalog(&path, &wide)
            .flatten()
            .unwrap()
            .contains("Microsoft"));
    }

    #[test]
    fn tampered_copy_loses_its_signature_but_keeps_the_claimed_company() {
        let path = std::env::temp_dir().join(format!("aegis-tamper-{}.exe", std::process::id()));
        let mut bytes = std::fs::read(system32("ping.exe")).unwrap();
        // Byte 0x40 sits in the DOS stub: covered by the hash, irrelevant for the resources.
        bytes[0x40] ^= 0xFF;
        std::fs::write(&path, bytes).unwrap();
        let signature = inspect(&path);
        std::fs::remove_file(&path).unwrap();
        assert!(!signature.is_signed);
        assert!(signature.publisher.unwrap().contains("Microsoft"));
    }

    #[test]
    fn missing_file_is_unsigned() {
        assert_eq!(
            inspect(Path::new("Z:\\no\\such\\file.exe")),
            Signature::default()
        );
    }
}
