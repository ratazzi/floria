//! Raw calls into the Swift shim (`swift/SecureEnclaveShim.swift`). Non-macOS targets get a stub
//! that reports the enclave as unavailable so dependents still build and test everywhere.

use crate::{Error, PUBLIC_KEY_LEN, SHARED_SECRET_LEN};

/// CryptoKit handles are ~300–600 bytes; leave generous headroom.
#[cfg(target_os = "macos")]
const HANDLE_CAPACITY: usize = 4096;
#[cfg(target_os = "macos")]
const ERROR_CAPACITY: usize = 512;

// Must match the status constants in the Swift shim.
#[cfg(target_os = "macos")]
mod status {
    pub const OK: i32 = 0;
    pub const UNAVAILABLE: i32 = 1;
    pub const CANCELLED: i32 = 2;
    pub const BIOMETRY_UNAVAILABLE: i32 = 3;
    pub const INVALID_KEY: i32 = 4;
}

#[cfg(target_os = "macos")]
mod sys {
    use std::os::raw::c_char;

    extern "C" {
        pub fn floria_se_available() -> bool;
        pub fn floria_se_create(
            require_biometry: bool,
            handle_out: *mut u8,
            handle_capacity: isize,
            handle_length: *mut isize,
            public_key_out: *mut u8,
            error_out: *mut u8,
            error_capacity: isize,
        ) -> i32;
        #[allow(clippy::too_many_arguments)]
        pub fn floria_se_ecdh(
            handle: *const u8,
            handle_length: isize,
            peer_public_key: *const u8,
            reason: *const c_char,
            reuse_seconds: f64,
            shared_out: *mut u8,
            error_out: *mut u8,
            error_capacity: isize,
        ) -> i32;
    }
}

#[cfg(target_os = "macos")]
fn into_error(code: i32, buffer: &[u8]) -> Error {
    let end = buffer.iter().position(|&b| b == 0).unwrap_or(buffer.len());
    let message = String::from_utf8_lossy(&buffer[..end]).into_owned();
    match code {
        status::UNAVAILABLE => Error::Unavailable,
        status::CANCELLED => Error::Cancelled(message),
        status::BIOMETRY_UNAVAILABLE => Error::BiometryUnavailable(message),
        status::INVALID_KEY => Error::InvalidKey(message),
        _ => Error::Failed(message),
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn available() -> bool {
    // SAFETY: no arguments; the shim only reads a CryptoKit static property.
    unsafe { sys::floria_se_available() }
}

#[cfg(target_os = "macos")]
pub(crate) fn create(require_biometry: bool) -> Result<(Vec<u8>, [u8; PUBLIC_KEY_LEN]), Error> {
    let mut handle = vec![0u8; HANDLE_CAPACITY];
    let mut handle_length: isize = 0;
    let mut public_key = [0u8; PUBLIC_KEY_LEN];
    let mut error = [0u8; ERROR_CAPACITY];
    // SAFETY: every pointer refers to a live buffer whose capacity is passed alongside it; the
    // shim writes at most `capacity` bytes and reports the handle length through `handle_length`.
    let code = unsafe {
        sys::floria_se_create(
            require_biometry,
            handle.as_mut_ptr(),
            HANDLE_CAPACITY as isize,
            &mut handle_length,
            public_key.as_mut_ptr(),
            error.as_mut_ptr(),
            ERROR_CAPACITY as isize,
        )
    };
    if code != status::OK {
        return Err(into_error(code, &error));
    }
    handle.truncate(handle_length as usize);
    Ok((handle, public_key))
}

#[cfg(target_os = "macos")]
pub(crate) fn ecdh(
    handle: &[u8],
    peer_public_key: &[u8; PUBLIC_KEY_LEN],
    reason: &std::ffi::CStr,
    reuse_seconds: f64,
    shared_out: &mut [u8; SHARED_SECRET_LEN],
) -> Result<(), Error> {
    let mut error = [0u8; ERROR_CAPACITY];
    // SAFETY: `handle`, `peer_public_key` and `reason` are valid for reads of the lengths passed
    // (the peer key is exactly 65 bytes, `reason` is NUL-terminated); `shared_out` holds 32 bytes.
    let code = unsafe {
        sys::floria_se_ecdh(
            handle.as_ptr(),
            handle.len() as isize,
            peer_public_key.as_ptr(),
            reason.as_ptr(),
            reuse_seconds,
            shared_out.as_mut_ptr(),
            error.as_mut_ptr(),
            ERROR_CAPACITY as isize,
        )
    };
    if code != status::OK {
        return Err(into_error(code, &error));
    }
    Ok(())
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn available() -> bool {
    false
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn create(_require_biometry: bool) -> Result<(Vec<u8>, [u8; PUBLIC_KEY_LEN]), Error> {
    Err(Error::Unavailable)
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn ecdh(
    _handle: &[u8],
    _peer_public_key: &[u8; PUBLIC_KEY_LEN],
    _reason: &std::ffi::CStr,
    _reuse_seconds: f64,
    _shared_out: &mut [u8; SHARED_SECRET_LEN],
) -> Result<(), Error> {
    Err(Error::Unavailable)
}
