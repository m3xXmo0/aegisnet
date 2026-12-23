//! Administrator detection for the current process.

use std::ffi::c_void;
use std::mem::size_of;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::handle::OwnedHandle;

/// Whether the current process runs with an elevated (Administrator) token.
///
/// Any Win32 failure counts as "not elevated", which selects the unprivileged fallback.
pub fn is_process_elevated() -> bool {
    query_elevation().unwrap_or_else(|error| {
        tracing::warn!(%error, "elevation check failed, assuming standard user");
        false
    })
}

fn query_elevation() -> windows::core::Result<bool> {
    let mut token = HANDLE::default();
    // SAFETY: `GetCurrentProcess` returns a pseudo handle that needs no cleanup, and `token` is a
    // valid out-pointer for the duration of the call.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)? };
    let token = OwnedHandle(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned = 0u32;
    // SAFETY: the buffer is an aligned `TOKEN_ELEVATION` whose exact size is passed, and `token`
    // stays open until its guard drops at the end of this function.
    unsafe {
        GetTokenInformation(
            token.0,
            TokenElevation,
            Some((&raw mut elevation).cast::<c_void>()),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned,
        )?;
    }
    Ok(elevation.TokenIsElevated != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elevation_query_succeeds_for_the_test_process() {
        assert_eq!(query_elevation().unwrap(), is_process_elevated());
    }
}
