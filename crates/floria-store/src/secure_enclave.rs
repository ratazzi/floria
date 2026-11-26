//! The store's ed25519 key, wrapped by a Secure Enclave key-agreement key.
//!
//! This is a third place to *keep* the same store key that [`crate::SshKeyProvider`] and
//! [`crate::KeychainKeyProvider`] hold, so switching sources never re-encrypts store data and the
//! recovery export keeps working. Instead of a plaintext file or Keychain item, the key lives in
//! one JSON document wrapped to a non-exportable enclave key (`floria-se`):
//!
//! - encryption needs only `store_public_key`, so `recipients()` never touches the enclave;
//! - the first `identity()` unwraps through the enclave (Touch ID under
//!   [`SecureEnclaveProtection::Biometry`]) and caches the key for this process's lifetime.
//!
//! The document must live outside the store root: backup activation swaps the whole store
//! directory, and the enclave key cannot be recreated. See
//! `docs/design/secure-enclave-key-provider.md`.

use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use floria_se::Protection as SecureEnclaveProtection;

use crate::error::{StoreError, StoreResult};
use crate::keys::{parse_identity, store_root_has_data, validate_private_key, KeyProvider};
use crate::vault::write_new_atomic;

const FORMAT: &str = "floria-secure-enclave-store-key";
const VERSION: u32 = 1;
/// Completes the system prompt "<process> is trying to <reason>.".
const UNLOCK_REASON: &str = "unlock the Floria store";

#[derive(Serialize, Deserialize)]
struct WrappedStoreKey {
    format: String,
    version: u32,
    protection: String,
    /// CryptoKit `dataRepresentation`: only this Mac's enclave can use it.
    enclave_handle: String,
    /// Uncompressed P-256 public key of the enclave key (wrap recipient).
    enclave_public_key: String,
    /// `floria-se-wrap` envelope around the decrypted OpenSSH ed25519 private key.
    wrapped_store_key: String,
    /// OpenSSH public line of the store key; lets callers encrypt without unlocking.
    store_public_key: String,
}

pub struct SecureEnclaveKeyProvider {
    path: PathBuf,
    /// Decrypted store key after the first successful unlock. The mutex is held across the Touch
    /// ID prompt on purpose: concurrent callers wait for one unlock instead of prompting twice.
    unlocked: Mutex<Option<Zeroizing<Vec<u8>>>>,
}

impl SecureEnclaveKeyProvider {
    pub fn new(path: PathBuf) -> Self {
        SecureEnclaveKeyProvider {
            path,
            unlocked: Mutex::new(None),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn is_available() -> bool {
        floria_se::is_available()
    }

    /// Wrap `private_key` (a decrypted OpenSSH ed25519 key) to a new enclave key at `path`.
    /// Never replaces an existing document: its enclave key may be the only way to that data.
    pub fn install(
        path: &Path,
        private_key: &[u8],
        protection: SecureEnclaveProtection,
    ) -> StoreResult<()> {
        validate_private_key(private_key, "secure enclave install")?;
        if path.symlink_metadata().is_ok() {
            return Err(StoreError::Key(format!(
                "{} already exists; refusing to replace a Secure Enclave store key",
                path.display()
            )));
        }
        let store_public_key = public_line(private_key)?;
        let enclave = floria_se::create(protection).map_err(enclave_error)?;
        let wrapped =
            floria_se::wrap::seal(&enclave.public_key, private_key).map_err(enclave_error)?;
        let document = WrappedStoreKey {
            format: FORMAT.to_string(),
            version: VERSION,
            protection: match protection {
                SecureEnclaveProtection::Biometry => "biometry",
                SecureEnclaveProtection::None => "none",
            }
            .to_string(),
            enclave_handle: STANDARD.encode(enclave.handle.as_slice()),
            enclave_public_key: STANDARD.encode(enclave.public_key),
            wrapped_store_key: STANDARD.encode(&wrapped),
            store_public_key,
        };
        let bytes = serde_json::to_vec_pretty(&document)
            .map_err(|error| StoreError::Invalid(error.to_string()))?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| StoreError::io(parent, error))?;
        }
        write_new_atomic(path, &bytes)
    }

    /// Create a dedicated store key in the enclave when no document exists and the store is
    /// empty. Existing store data with a missing document fails closed: a new key could never
    /// decrypt it.
    pub fn initialize_if_missing(
        path: &Path,
        store_root: &Path,
        protection: SecureEnclaveProtection,
    ) -> StoreResult<bool> {
        if path.symlink_metadata().is_ok() {
            return Ok(false);
        }
        if store_root_has_data(store_root)? {
            return Err(StoreError::Key(format!(
                "Secure Enclave store key {} is missing but encrypted store data already exists \
                 at {}; refusing to generate a replacement key (restore it with `floria keys \
                 import-recovery`)",
                path.display(),
                store_root.display()
            )));
        }
        let key = ssh_key::PrivateKey::random(
            &mut ssh_key::rand_core::OsRng,
            ssh_key::Algorithm::Ed25519,
        )
        .map_err(|error| StoreError::Key(format!("generate dedicated store key: {error}")))?;
        let private_key = key
            .to_openssh(ssh_key::LineEnding::LF)
            .map_err(|error| StoreError::Key(format!("encode dedicated store key: {error}")))?;
        Self::install(path, private_key.as_bytes(), protection)?;
        Ok(true)
    }

    /// The decrypted store key, for recovery export. Unlocks (Touch ID) if not already unlocked.
    pub fn export_private_key(&self) -> StoreResult<Zeroizing<Vec<u8>>> {
        self.unlock()
    }

    fn read_document(&self) -> StoreResult<WrappedStoreKey> {
        floria_core::config::check_secure_perms(&self.path).map_err(|error| {
            StoreError::Key(format!("insecure Secure Enclave store key: {error}"))
        })?;
        let bytes = match std::fs::read(&self.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Err(StoreError::Key(format!(
                    "Secure Enclave store key {} is missing (run `floria keys import --to \
                     secure-enclave`, or `floria keys import-recovery` to restore)",
                    self.path.display()
                )))
            }
            Err(error) => return Err(StoreError::io(&self.path, error)),
        };
        let document: WrappedStoreKey = serde_json::from_slice(&bytes)
            .map_err(|error| StoreError::Key(format!("parse {}: {error}", self.path.display())))?;
        if document.format != FORMAT || document.version != VERSION {
            return Err(StoreError::Key(format!(
                "{} is not a supported Secure Enclave store key ({} v{})",
                self.path.display(),
                document.format,
                document.version
            )));
        }
        Ok(document)
    }

    fn unlock(&self) -> StoreResult<Zeroizing<Vec<u8>>> {
        let mut unlocked = self
            .unlocked
            .lock()
            .map_err(|_| StoreError::Key("Secure Enclave key cache is poisoned".to_string()))?;
        if let Some(key) = unlocked.as_ref() {
            return Ok(key.clone());
        }
        let document = self.read_document()?;
        let handle = Zeroizing::new(decode(&document.enclave_handle, "enclave_handle")?);
        let enclave_public: [u8; floria_se::PUBLIC_KEY_LEN] =
            decode(&document.enclave_public_key, "enclave_public_key")?
                .try_into()
                .map_err(|_| {
                    StoreError::Key("enclave_public_key has the wrong length".to_string())
                })?;
        let wrapped = decode(&document.wrapped_store_key, "wrapped_store_key")?;
        let prompt = floria_se::Prompt {
            reason: UNLOCK_REASON,
            reuse: Duration::ZERO,
        };
        let private_key = floria_se::unwrap(&wrapped, &handle, &enclave_public, &prompt)
            .map_err(enclave_error)?;
        validate_private_key(&private_key, "secure enclave")?;
        // Bind the unwrapped key to the public line used for encryption, so a document whose
        // halves were swapped can never encrypt to one key while decrypting with another.
        if public_line(&private_key)? != document.store_public_key {
            return Err(StoreError::Key(format!(
                "{}: unwrapped store key does not match store_public_key",
                self.path.display()
            )));
        }
        *unlocked = Some(private_key.clone());
        Ok(private_key)
    }
}

impl KeyProvider for SecureEnclaveKeyProvider {
    fn recipients(&self) -> StoreResult<Vec<Box<dyn age::Recipient + Send>>> {
        let document = self.read_document()?;
        let recipient = age::ssh::Recipient::from_str(&document.store_public_key)
            .map_err(|error| StoreError::Key(format!("parse store_public_key: {error:?}")))?;
        Ok(vec![Box::new(recipient)])
    }

    fn identity(&self) -> StoreResult<Box<dyn age::Identity>> {
        let private_key = self.unlock()?;
        parse_identity(&private_key, "secure enclave")
    }
}

fn public_line(private_key: &[u8]) -> StoreResult<String> {
    let key = ssh_key::PrivateKey::from_openssh(private_key)
        .map_err(|error| StoreError::Key(format!("parse store key: {error}")))?;
    let line = key
        .public_key()
        .to_openssh()
        .map_err(|error| StoreError::Key(format!("derive store public key: {error}")))?;
    Ok(line.trim().to_string())
}

fn decode(value: &str, field: &str) -> StoreResult<Vec<u8>> {
    STANDARD
        .decode(value)
        .map_err(|error| StoreError::Key(format!("decode {field}: {error}")))
}

fn enclave_error(error: floria_se::Error) -> StoreError {
    let hint = match &error {
        floria_se::Error::InvalidKey(_) => {
            " — this Mac can no longer use the key (other machine, corrupted file, or Touch ID \
             re-enrolment); restore with `floria keys import-recovery`"
        }
        floria_se::Error::Cancelled(_) => " — the store stays locked",
        floria_se::Error::BiometryUnavailable(_) => {
            " — Touch ID is required (open the lid or attach a Touch ID keyboard)"
        }
        _ => "",
    };
    StoreError::Key(format!("{error}{hint}"))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn store_key() -> Zeroizing<String> {
        ssh_key::PrivateKey::random(&mut ssh_key::rand_core::OsRng, ssh_key::Algorithm::Ed25519)
            .unwrap()
            .to_openssh(ssh_key::LineEnding::LF)
            .unwrap()
    }

    fn encrypt(provider: &dyn KeyProvider, plaintext: &[u8]) -> Vec<u8> {
        let encryptor = age::Encryptor::with_recipients(provider.recipients().unwrap()).unwrap();
        let mut ciphertext = Vec::new();
        let mut writer = encryptor.wrap_output(&mut ciphertext).unwrap();
        writer.write_all(plaintext).unwrap();
        writer.finish().unwrap();
        ciphertext
    }

    fn decrypt(provider: &dyn KeyProvider, ciphertext: &[u8]) -> StoreResult<Vec<u8>> {
        let identity = provider.identity()?;
        let age::Decryptor::Recipients(decryptor) = age::Decryptor::new(ciphertext).unwrap() else {
            panic!("expected recipients");
        };
        let mut reader = decryptor
            .decrypt(std::iter::once(identity.as_ref()))
            .unwrap();
        let mut plaintext = Vec::new();
        reader.read_to_end(&mut plaintext).unwrap();
        Ok(plaintext)
    }

    /// Real enclave, no prompt. Skips where there is no Secure Enclave (virtualized CI).
    #[test]
    fn wrapped_store_key_round_trips_through_the_enclave() {
        if !SecureEnclaveKeyProvider::is_available() {
            eprintln!("skipping: Secure Enclave unavailable");
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store-key.se");
        let key = store_key();
        SecureEnclaveKeyProvider::install(&path, key.as_bytes(), SecureEnclaveProtection::None)
            .unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);

        let provider = SecureEnclaveKeyProvider::new(path.clone());
        let ciphertext = encrypt(&provider, b"device secret");
        assert_eq!(decrypt(&provider, &ciphertext).unwrap(), b"device secret");
        assert_eq!(
            provider.export_private_key().unwrap().as_slice(),
            key.as_bytes()
        );

        // A fresh provider (new process) unwraps from the document again.
        let reopened = SecureEnclaveKeyProvider::new(path);
        assert_eq!(decrypt(&reopened, &ciphertext).unwrap(), b"device secret");
    }

    #[test]
    fn install_never_replaces_an_existing_document() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store-key.se");
        std::fs::write(&path, b"{}").unwrap();
        let error = SecureEnclaveKeyProvider::install(
            &path,
            store_key().as_bytes(),
            SecureEnclaveProtection::None,
        )
        .unwrap_err();
        assert!(error.to_string().contains("refusing to replace"), "{error}");
        assert_eq!(std::fs::read(&path).unwrap(), b"{}");
    }

    #[test]
    fn missing_document_with_existing_store_data_fails_closed() {
        let dir = tempfile::tempdir().unwrap();
        let store_root = dir.path().join("store");
        std::fs::create_dir(&store_root).unwrap();
        std::fs::write(store_root.join("device.age"), b"ciphertext").unwrap();
        let path = dir.path().join("store-key.se");
        let error = SecureEnclaveKeyProvider::initialize_if_missing(
            &path,
            &store_root,
            SecureEnclaveProtection::None,
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("refusing to generate"),
            "{error}"
        );
        assert!(!path.exists());
    }

    #[test]
    fn swapped_public_key_is_detected_on_unlock() {
        if !SecureEnclaveKeyProvider::is_available() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store-key.se");
        SecureEnclaveKeyProvider::install(
            &path,
            store_key().as_bytes(),
            SecureEnclaveProtection::None,
        )
        .unwrap();
        let mut document: WrappedStoreKey =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        document.store_public_key = public_line(store_key().as_bytes()).unwrap();
        std::fs::write(&path, serde_json::to_vec(&document).unwrap()).unwrap();

        let error = SecureEnclaveKeyProvider::new(path)
            .identity()
            .err()
            .unwrap();
        assert!(error.to_string().contains("does not match"), "{error}");
    }

    #[test]
    fn rejects_writable_or_unknown_documents_before_touching_the_enclave() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store-key.se");
        let document = serde_json::json!({
            "format": FORMAT, "version": 99, "protection": "none",
            "enclave_handle": "", "enclave_public_key": "", "wrapped_store_key": "",
            "store_public_key": "",
        });
        std::fs::write(&path, document.to_string()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let provider = SecureEnclaveKeyProvider::new(path.clone());
        let error = provider.recipients().err().unwrap();
        assert!(error.to_string().contains("not a supported"), "{error}");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let error = provider.recipients().err().unwrap();
        assert!(error.to_string().contains("insecure"), "{error}");
    }
}
