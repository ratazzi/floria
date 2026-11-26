//! Secure Enclave key agreement for wrapping small secrets (the store key) on macOS.
//!
//! The enclave holds a non-exportable P-256 key; Floria keeps only its opaque *handle*
//! (CryptoKit's `dataRepresentation`), which is useless on any other Mac. Wrapping a secret needs
//! only the public key ([`wrap::seal`]); unwrapping runs one ECDH inside the enclave
//! ([`key_agreement`]), which may require Touch ID depending on the key's [`Protection`].
//!
//! The handle is *not* bound to the creating binary's code signature: any process of the same
//! user that can read it can ask the enclave to use the key. With [`Protection::Biometry`] every
//! such use needs Touch ID, which is the actual local defence. See
//! `docs/design/secure-enclave-key-provider.md`.

mod ffi;
pub mod wrap;

use std::ffi::CString;
use std::time::Duration;

use zeroize::Zeroizing;

/// Uncompressed SEC1 / X9.63 P-256 public key length.
pub const PUBLIC_KEY_LEN: usize = 65;
/// Raw ECDH shared secret (x-coordinate) length.
pub const SHARED_SECRET_LEN: usize = 32;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Secure Enclave is not available on this machine")]
    Unavailable,
    #[error("Secure Enclave authentication was cancelled: {0}")]
    Cancelled(String),
    #[error("biometric authentication is unavailable: {0}")]
    BiometryUnavailable(String),
    /// The handle no longer resolves to an enclave key: wrong machine, corrupted file, or the key
    /// was invalidated (e.g. Touch ID re-enrolment under `biometryCurrentSet`). Never treat this
    /// as "no key yet" — recovery must go through the recovery key.
    #[error("Secure Enclave key is invalid or no longer usable: {0}")]
    InvalidKey(String),
    #[error("Secure Enclave operation failed: {0}")]
    Failed(String),
    #[error("invalid wrapped secret: {0}")]
    Format(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
}

pub type Result<T> = std::result::Result<T, Error>;

/// Access control applied to a new enclave key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// Every use needs Touch ID (`biometryCurrentSet`); re-enrolling fingers invalidates the key.
    Biometry,
    /// No user interaction. Protects against copying the handle off this Mac, not against local
    /// processes of the same user.
    None,
}

/// A freshly created enclave key: the opaque handle to persist, and its public key.
pub struct EnclaveKey {
    pub handle: Zeroizing<Vec<u8>>,
    pub public_key: [u8; PUBLIC_KEY_LEN],
}

/// Touch ID prompt parameters for one enclave operation.
#[derive(Debug, Clone)]
pub struct Prompt<'a> {
    /// Completes the system sentence "<process> is trying to <reason>.", e.g. "unlock the Floria
    /// store". Must not contain NUL.
    pub reason: &'a str,
    /// How long a recent Touch ID unlock may be reused within this process's context.
    pub reuse: Duration,
}

pub fn is_available() -> bool {
    ffi::available()
}

pub fn create(protection: Protection) -> Result<EnclaveKey> {
    let (handle, public_key) = ffi::create(protection == Protection::Biometry)?;
    Ok(EnclaveKey {
        handle: Zeroizing::new(handle),
        public_key,
    })
}

/// ECDH between the enclave key behind `handle` and `peer_public_key`, inside the enclave.
pub fn key_agreement(
    handle: &[u8],
    peer_public_key: &[u8; PUBLIC_KEY_LEN],
    prompt: &Prompt<'_>,
) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>> {
    let reason = CString::new(prompt.reason)
        .map_err(|_| Error::Failed("prompt reason contains NUL".to_string()))?;
    let mut shared = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    ffi::ecdh(
        handle,
        peer_public_key,
        &reason,
        prompt.reuse.as_secs_f64(),
        &mut shared,
    )?;
    Ok(shared)
}

/// Unwrap a [`wrap::seal`]ed secret with the enclave key behind `handle`.
pub fn unwrap(
    wrapped: &[u8],
    handle: &[u8],
    public_key: &[u8; PUBLIC_KEY_LEN],
    prompt: &Prompt<'_>,
) -> Result<Zeroizing<Vec<u8>>> {
    wrap::open(wrapped, public_key, |ephemeral| {
        key_agreement(handle, ephemeral, prompt)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Exercises the real enclave end to end without a prompt (`Protection::None`). Skips on
    /// machines without a Secure Enclave, such as virtualized CI runners.
    #[test]
    fn real_enclave_round_trip_without_biometry() {
        if !is_available() {
            eprintln!("skipping: Secure Enclave unavailable");
            return;
        }
        let key = create(Protection::None).expect("create enclave key");
        let secret = b"store key stand-in: 32 bytes!!!!";
        let wrapped = wrap::seal(&key.public_key, secret).expect("seal");
        let prompt = Prompt {
            reason: "run the floria-se test",
            reuse: Duration::ZERO,
        };
        let opened = unwrap(&wrapped, &key.handle, &key.public_key, &prompt).expect("unwrap");
        assert_eq!(opened.as_slice(), secret);
    }

    #[test]
    fn garbage_handle_is_reported_as_invalid_key() {
        if !is_available() {
            return;
        }
        let key = create(Protection::None).expect("create enclave key");
        let prompt = Prompt {
            reason: "run the floria-se test",
            reuse: Duration::ZERO,
        };
        let error = key_agreement(&[0u8; 64], &key.public_key, &prompt).unwrap_err();
        assert!(matches!(error, Error::InvalidKey(_)), "{error:?}");
    }

    #[test]
    fn nul_in_reason_is_rejected_before_reaching_the_enclave() {
        let prompt = Prompt {
            reason: "bad\0reason",
            reuse: Duration::ZERO,
        };
        let error = key_agreement(&[], &[4u8; PUBLIC_KEY_LEN], &prompt).unwrap_err();
        assert!(matches!(error, Error::Failed(_)), "{error:?}");
    }
}
