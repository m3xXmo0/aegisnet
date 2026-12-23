//! RAII guard for Win32 kernel handles.

use windows::Win32::Foundation::{CloseHandle, HANDLE};

/// Owns a kernel handle and closes it exactly once on drop.
pub(crate) struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        // SAFETY: the guard is only built from handles this crate opened, is never cloned, and
        // therefore closes a live handle exactly once.
        if let Err(error) = unsafe { CloseHandle(self.0) } {
            tracing::debug!(%error, "CloseHandle failed");
        }
    }
}
