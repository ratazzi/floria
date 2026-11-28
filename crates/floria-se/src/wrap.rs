//! Versioned envelope that wraps a small secret to a P-256 public key (ECIES-style).
//!
//! ```text
//! magic "floria-se-wrap" | version u8 | ephemeral public key (65, X9.63) | nonce (12) | AES-256-GCM ciphertext+tag
//! key = HKDF-SHA256(ikm = ECDH(recipient, ephemeral), salt = ephemeral || recipient, info = "floria-se-wrap-v1")
//! ```
//!
//! The header (magic, version, ephemeral key) is bound as AEAD associated data. Sealing is pure
//! software and needs only the recipient's public key; opening delegates the ECDH to a callback so
//! the private half can stay inside the Secure Enclave.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::{Error, Result, PUBLIC_KEY_LEN, SHARED_SECRET_LEN};

pub const MAGIC: &[u8] = b"floria-se-wrap";
pub const VERSION: u8 = 1;
const INFO: &[u8] = b"floria-se-wrap-v1";
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = MAGIC.len() + 1 + PUBLIC_KEY_LEN;

/// Encrypt `plaintext` to `recipient_public_key` (uncompressed P-256). No enclave access.
pub fn seal(recipient_public_key: &[u8; PUBLIC_KEY_LEN], plaintext: &[u8]) -> Result<Vec<u8>> {
    let recipient = parse_public_key(recipient_public_key)?;
    let ephemeral = random_secret_key()?;
    let ephemeral_public = encode_public_key(&ephemeral.public_key());
    let shared = p256::ecdh::diffie_hellman(ephemeral.to_nonzero_scalar(), recipient.as_affine());
    let mut shared_bytes = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
    shared_bytes.copy_from_slice(shared.raw_secret_bytes());
    let cipher = derive_cipher(&shared_bytes, &ephemeral_public, recipient_public_key)?;

    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|e| Error::Crypto(format!("random nonce: {e}")))?;

    let mut out = Vec::with_capacity(HEADER_LEN + NONCE_LEN + plaintext.len() + 16);
    out.extend_from_slice(MAGIC);
    out.push(VERSION);
    out.extend_from_slice(&ephemeral_public);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad: &out[..HEADER_LEN],
            },
        )
        .map_err(|_| Error::Crypto("seal wrapped secret".to_string()))?;
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt a [`seal`]ed envelope. `agree` receives the ephemeral public key and must return the
/// raw ECDH shared secret computed with the private half of `recipient_public_key`.
pub fn open<F>(
    wrapped: &[u8],
    recipient_public_key: &[u8; PUBLIC_KEY_LEN],
    agree: F,
) -> Result<Zeroizing<Vec<u8>>>
where
    F: FnOnce(&[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>>,
{
    if wrapped.len() < HEADER_LEN + NONCE_LEN + 16 || !wrapped.starts_with(MAGIC) {
        return Err(Error::Format("not a floria-se-wrap envelope".to_string()));
    }
    let version = wrapped[MAGIC.len()];
    if version != VERSION {
        return Err(Error::Format(format!("unsupported version {version}")));
    }
    let mut ephemeral_public = [0u8; PUBLIC_KEY_LEN];
    ephemeral_public.copy_from_slice(&wrapped[MAGIC.len() + 1..HEADER_LEN]);
    // Reject a malformed point before asking the enclave (and the user) for anything.
    parse_public_key(&ephemeral_public)?;

    let shared = agree(&ephemeral_public)?;
    let cipher = derive_cipher(&shared, &ephemeral_public, recipient_public_key)?;
    let nonce = &wrapped[HEADER_LEN..HEADER_LEN + NONCE_LEN];
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: &wrapped[HEADER_LEN + NONCE_LEN..],
                aad: &wrapped[..HEADER_LEN],
            },
        )
        .map_err(|_| {
            Error::Crypto(
                "wrapped secret failed authentication (tampered or wrong key)".to_string(),
            )
        })?;
    Ok(Zeroizing::new(plaintext))
}

fn derive_cipher(
    shared: &[u8; SHARED_SECRET_LEN],
    ephemeral_public: &[u8; PUBLIC_KEY_LEN],
    recipient_public: &[u8; PUBLIC_KEY_LEN],
) -> Result<Aes256Gcm> {
    let mut salt = [0u8; PUBLIC_KEY_LEN * 2];
    salt[..PUBLIC_KEY_LEN].copy_from_slice(ephemeral_public);
    salt[PUBLIC_KEY_LEN..].copy_from_slice(recipient_public);
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(INFO, key.as_mut())
        .map_err(|_| Error::Crypto("derive wrapping key".to_string()))?;
    Aes256Gcm::new_from_slice(key.as_ref())
        .map_err(|_| Error::Crypto("wrapping key length".to_string()))
}

fn parse_public_key(bytes: &[u8; PUBLIC_KEY_LEN]) -> Result<PublicKey> {
    if bytes[0] != 0x04 {
        return Err(Error::Format(
            "public key is not an uncompressed P-256 point".to_string(),
        ));
    }
    PublicKey::from_sec1_bytes(bytes)
        .map_err(|_| Error::Format("invalid P-256 public key".to_string()))
}

fn encode_public_key(key: &PublicKey) -> [u8; PUBLIC_KEY_LEN] {
    let mut out = [0u8; PUBLIC_KEY_LEN];
    out.copy_from_slice(key.to_encoded_point(false).as_bytes());
    out
}

fn random_secret_key() -> Result<SecretKey> {
    // A uniformly random 32-byte string is a valid scalar except with negligible probability.
    loop {
        let mut bytes = Zeroizing::new([0u8; 32]);
        getrandom::getrandom(bytes.as_mut())
            .map_err(|e| Error::Crypto(format!("random ephemeral key: {e}")))?;
        if let Ok(key) = SecretKey::from_slice(bytes.as_ref()) {
            return Ok(key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A software stand-in for the enclave key.
    struct SoftKey {
        secret: SecretKey,
        public: [u8; PUBLIC_KEY_LEN],
    }

    impl SoftKey {
        fn new() -> Self {
            let secret = random_secret_key().unwrap();
            let public = encode_public_key(&secret.public_key());
            SoftKey { secret, public }
        }

        fn agree(&self, peer: &[u8; PUBLIC_KEY_LEN]) -> Result<Zeroizing<[u8; SHARED_SECRET_LEN]>> {
            let peer = parse_public_key(peer)?;
            let shared =
                p256::ecdh::diffie_hellman(self.secret.to_nonzero_scalar(), peer.as_affine());
            let mut out = Zeroizing::new([0u8; SHARED_SECRET_LEN]);
            out.copy_from_slice(shared.raw_secret_bytes());
            Ok(out)
        }
    }

    #[test]
    fn round_trips_and_uses_a_fresh_ephemeral_key_each_time() {
        let key = SoftKey::new();
        let first = seal(&key.public, b"secret").unwrap();
        let second = seal(&key.public, b"secret").unwrap();
        assert_ne!(first, second);
        for wrapped in [first, second] {
            let opened = open(&wrapped, &key.public, |e| key.agree(e)).unwrap();
            assert_eq!(opened.as_slice(), b"secret");
        }
    }

    #[test]
    fn wrong_key_fails_authentication() {
        let key = SoftKey::new();
        let other = SoftKey::new();
        let wrapped = seal(&key.public, b"secret").unwrap();
        let error = open(&wrapped, &key.public, |e| other.agree(e)).unwrap_err();
        assert!(matches!(error, Error::Crypto(_)), "{error:?}");
    }

    #[test]
    fn any_flipped_byte_is_rejected() {
        let key = SoftKey::new();
        let wrapped = seal(&key.public, b"secret").unwrap();
        for index in 0..wrapped.len() {
            let mut tampered = wrapped.clone();
            tampered[index] ^= 0x01;
            assert!(
                open(&tampered, &key.public, |e| key.agree(e)).is_err(),
                "flipping byte {index} was accepted"
            );
        }
    }

    #[test]
    fn malformed_envelopes_never_reach_the_enclave() {
        let key = SoftKey::new();
        let wrapped = seal(&key.public, b"secret").unwrap();
        let mut bad_version = wrapped.clone();
        bad_version[MAGIC.len()] = 9;
        let mut bad_point = wrapped.clone();
        bad_point[MAGIC.len() + 2] ^= 0xff;
        for envelope in [
            &wrapped[..10],
            &bad_version[..],
            &bad_point[..],
            b"not an envelope at all",
        ] {
            let error = open(envelope, &key.public, |_| {
                panic!("enclave must not be asked")
            })
            .unwrap_err();
            assert!(matches!(error, Error::Format(_)), "{error:?}");
        }
    }

    #[test]
    fn seal_rejects_a_compressed_or_invalid_recipient() {
        let mut bogus = [0u8; PUBLIC_KEY_LEN];
        bogus[0] = 0x04;
        assert!(matches!(seal(&bogus, b"x"), Err(Error::Format(_))));
        bogus[0] = 0x02;
        assert!(matches!(seal(&bogus, b"x"), Err(Error::Format(_))));
    }
}
