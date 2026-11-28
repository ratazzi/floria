use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use floria_core::config::{ResolvedConfig, StoreKeySource};
use floria_store::{KeyProvider, KeychainKeyProvider, SecureEnclaveKeyProvider, SshKeyProvider};
use zeroize::Zeroizing;

use crate::recovery::read_ssh_private_key;

/// The store key's concrete source after resolving `auto` against the files present.
///
/// Every caller that needs the provider *and* the raw key (recovery export) must use the same
/// value, so a Secure Enclave key is unlocked — and Touch ID prompted — only once per process.
#[derive(Clone)]
pub(crate) enum ActiveStoreKey {
    SshFile(PathBuf),
    Keychain,
    SecureEnclave(Arc<SecureEnclaveKeyProvider>),
}

impl ActiveStoreKey {
    /// `auto` prefers a Secure Enclave document, then the ssh key file, then the Keychain.
    pub(crate) fn resolve(cfg: &ResolvedConfig) -> Self {
        let secure_enclave = || {
            ActiveStoreKey::SecureEnclave(Arc::new(SecureEnclaveKeyProvider::new(
                cfg.store_secure_enclave_key.clone(),
            )))
        };
        match cfg.store_key_source {
            StoreKeySource::Ssh => ActiveStoreKey::SshFile(cfg.store_ssh_key.clone()),
            StoreKeySource::Keychain => ActiveStoreKey::Keychain,
            StoreKeySource::SecureEnclave => secure_enclave(),
            StoreKeySource::Auto => {
                if cfg.store_secure_enclave_key.symlink_metadata().is_ok() {
                    secure_enclave()
                } else if cfg.store_ssh_key.exists() {
                    ActiveStoreKey::SshFile(cfg.store_ssh_key.clone())
                } else {
                    ActiveStoreKey::Keychain
                }
            }
        }
    }

    pub(crate) fn label(&self) -> &'static str {
        match self {
            ActiveStoreKey::SshFile(_) => "ssh",
            ActiveStoreKey::Keychain => "keychain",
            ActiveStoreKey::SecureEnclave(_) => "secure-enclave",
        }
    }

    pub(crate) fn provider(&self) -> Arc<dyn KeyProvider> {
        match self {
            ActiveStoreKey::SshFile(path) => {
                let passphrase = std::env::var("FLORIA_KEY_PASSPHRASE")
                    .ok()
                    .map(Zeroizing::new);
                Arc::new(SshKeyProvider::new(path.clone(), passphrase))
            }
            ActiveStoreKey::Keychain => Arc::new(KeychainKeyProvider),
            ActiveStoreKey::SecureEnclave(provider) => Arc::clone(provider) as Arc<dyn KeyProvider>,
        }
    }

    /// The decrypted OpenSSH store key (recovery export, re-wrapping into another source).
    pub(crate) fn private_key(&self) -> Result<Zeroizing<Vec<u8>>> {
        match self {
            ActiveStoreKey::SshFile(path) => read_ssh_private_key(path),
            ActiveStoreKey::Keychain => KeychainKeyProvider::export_private_key()
                .context("reading the store key from Keychain"),
            ActiveStoreKey::SecureEnclave(provider) => provider
                .export_private_key()
                .context("unlocking the store key through the Secure Enclave"),
        }
    }
}

/// OpenSSH public line of a decrypted store key, for comparing keys regardless of encoding.
pub(crate) fn public_line(private_key: &[u8]) -> Result<String> {
    let key = ssh_key::PrivateKey::from_openssh(private_key).context("parsing store key")?;
    Ok(key
        .public_key()
        .to_openssh()
        .context("deriving store public key")?
        .trim()
        .to_string())
}
