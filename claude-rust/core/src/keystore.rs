//! File: claude-rust/core/src/keystore.rs
//!
//! Purpose: the operating system's protected key store and the two 256-bit data keys kept in it: one encrypts the
//! values in `secrets.json` (crate::secrets), the other the vault slots (crate::vault). This is the Rust
//! counterpart of the Electron variant's `safeStorage`: the OS store protects a key, and the app encrypts its own
//! files with that key (Chromium's safeStorage works the same way on every platform).
//! Inputs: account names chosen by the app (never by the window).
//! Outputs: 32-byte keys, or a coded error when the key store cannot be used.
//! Security:
//!  - Keys come from the OS CSPRNG (crate::rng) and are stored only in the OS key store: macOS Keychain, Windows
//!    Credential Manager (DPAPI-protected), Linux Secret Service (GNOME Keyring, KWallet); never in a file
//!    (CWE-312, CWE-321, NIST SP 800-57 Part 1 section 6 key protection).
//!  - One key per purpose (secrets, vault), so neither can be used to open the other's data (SP 800-57 key usage).
//!  - No fallback: when no key store answers, saving keys or vault data fails with E_KEYCHAIN instead of writing
//!    anything in plain text (CWE-312, CWE-636; plan section 9.3).
//!  - Only a 44-character key is kept per entry, so the Windows Credential Manager size limit (2,560 bytes) never
//!    applies to the person's own values, which are encrypted in the data folder instead.
//!  - Key loads and creation are serialised: two first writes cannot each create a key and lose data sealed with
//!    the key that lost the race (CWE-362).
//!
//! Dependencies: keyring 4.2 (v1 store selection), base64, crate::rng, crate::errors. The Linux store speaks the
//! Secret Service D-Bus protocol, whose session encryption (DH + AES-128-CBC) is fixed by that specification and
//! is not used by this app for its own data.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use crate::errors::{BridgeError, ErrorCode};
use crate::rng::random_bytes;

/// Key length in bytes (AES-256).
pub const KEY_BYTES: usize = 32;
/// Key-store account of the key that encrypts `secrets.json` values.
pub const SECRETS_KEY_ACCOUNT: &str = "secrets-key/v1";
/// Key-store account of the key that encrypts vault slots.
pub const VAULT_KEY_ACCOUNT: &str = "vault-key/v1";

/// Why the key store cannot be used, in words for the person (completes "Secure key storage is not available:").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyStoreError {
    pub reason: String,
}

/// Message used whenever the key store cannot be used, with the next step for the person.
pub fn keychain_unavailable(reason: &str) -> BridgeError {
    BridgeError::new(
        ErrorCode::Keychain,
        format!(
            "Secure key storage is not available: {reason} Unlock or install a keyring (for example GNOME Keyring or KWallet), then try again."
        ),
    )
}

/// What the app needs from an OS key store; implemented by [`OsKeyStore`] in the app and by a map in tests.
/// Calls may block (D-Bus, Keychain prompts); async callers run them on the blocking pool.
pub trait KeyStore: Send + Sync {
    /// Name of the backend for diagnostics ("macOS Keychain", "Secret Service" …).
    fn backend(&self) -> String;
    /// The stored text for `account`, or None when there is none.
    fn get(&self, account: &str) -> Result<Option<String>, KeyStoreError>;
    /// Stores or replaces the text for `account`.
    fn set(&self, account: &str, value: &str) -> Result<(), KeyStoreError>;
}

/// The platform key store through the `keyring` crate, under one service name (the bundle id).
pub struct OsKeyStore {
    service: String,
}

impl OsKeyStore {
    pub fn new(service: &str) -> Self {
        OsKeyStore {
            service: service.to_string(),
        }
    }

    fn entry(&self, account: &str) -> Result<keyring::Entry, KeyStoreError> {
        keyring::Entry::new(&self.service, account).map_err(map_keyring_error)
    }
}

/// Plain-English reason for a keyring error. Details (paths, D-Bus names) are not shown (CWE-209).
fn map_keyring_error(error: keyring::Error) -> KeyStoreError {
    let reason = match error {
        keyring::Error::NoDefaultStore => "no keyring is available on this system.",
        keyring::Error::NoStorageAccess(_) => "the keyring is locked or refused access.",
        keyring::Error::PlatformFailure(_) => "the keyring did not answer.",
        keyring::Error::TooLong(..) => "the keyring refused a value that is too long.",
        keyring::Error::BadEncoding(_) | keyring::Error::BadDataFormat(..) => {
            "the keyring holds an entry this app cannot read."
        }
        _ => "the keyring reported an error.",
    };
    KeyStoreError {
        reason: reason.to_string(),
    }
}

impl KeyStore for OsKeyStore {
    fn backend(&self) -> String {
        if cfg!(target_os = "macos") {
            "macOS Keychain".into()
        } else if cfg!(windows) {
            "Windows Credential Manager".into()
        } else {
            "Secret Service".into()
        }
    }

    fn get(&self, account: &str) -> Result<Option<String>, KeyStoreError> {
        match self.entry(account)?.get_password() {
            Ok(v) => Ok(Some(v)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(error) => Err(map_keyring_error(error)),
        }
    }

    fn set(&self, account: &str, value: &str) -> Result<(), KeyStoreError> {
        self.entry(account)?
            .set_password(value)
            .map_err(map_keyring_error)
    }
}

/// An in-memory key store for tests and for "no keyring" checks.
#[derive(Default)]
pub struct MemoryKeyStore {
    items: Mutex<HashMap<String, String>>,
    /// When set, every call fails with this reason (a locked or missing keyring).
    pub fail: Mutex<Option<String>>,
}

impl KeyStore for MemoryKeyStore {
    fn backend(&self) -> String {
        "memory (tests)".into()
    }

    fn get(&self, account: &str) -> Result<Option<String>, KeyStoreError> {
        if let Some(reason) = self.fail.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Err(KeyStoreError { reason });
        }
        Ok(self
            .items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(account)
            .cloned())
    }

    fn set(&self, account: &str, value: &str) -> Result<(), KeyStoreError> {
        if let Some(reason) = self.fail.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            return Err(KeyStoreError { reason });
        }
        self.items
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(account.into(), value.into());
        Ok(())
    }
}

/// One 256-bit key kept in the key store under `account`, loaded once and cached in memory.
pub struct DataKey {
    store: Arc<dyn KeyStore>,
    account: &'static str,
    /// Holding this lock during load-or-create serialises key creation (CWE-362).
    cached: Mutex<Option<[u8; KEY_BYTES]>>,
}

/// Outcome of a key lookup.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyLookup {
    Found([u8; KEY_BYTES]),
    /// No key exists yet and `create` was false.
    Missing,
}

impl DataKey {
    pub fn new(store: Arc<dyn KeyStore>, account: &'static str) -> Self {
        DataKey {
            store,
            account,
            cached: Mutex::new(None),
        }
    }

    /// Whether the key store answers now, with its backend name or the reason it does not.
    pub fn status(&self) -> Result<String, KeyStoreError> {
        self.store.get(self.account).map(|_| self.store.backend())
    }

    /// Loads the key, or creates and stores a new one when `create` is true (blocking).
    /// @throws BridgeError E_KEYCHAIN when the key store cannot be used, E_VAULT when the stored key is damaged.
    pub fn load(&self, create: bool) -> Result<KeyLookup, BridgeError> {
        let mut cached = self.cached.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(key) = *cached {
            return Ok(KeyLookup::Found(key));
        }
        match self
            .store
            .get(self.account)
            .map_err(|e| keychain_unavailable(&e.reason))?
        {
            Some(text) => {
                let bytes = B64
                    .decode(text.trim())
                    .ok()
                    .filter(|b| b.len() == KEY_BYTES);
                let Some(bytes) = bytes else {
                    return Err(BridgeError::new(
                        ErrorCode::Vault,
                        "The stored encryption key is damaged. Restore a backup or start fresh.",
                    ));
                };
                let mut key = [0u8; KEY_BYTES];
                key.copy_from_slice(&bytes);
                *cached = Some(key);
                Ok(KeyLookup::Found(key))
            }
            None if !create => Ok(KeyLookup::Missing),
            None => {
                // SECURITY: 256-bit key from the OS CSPRNG, stored only in the OS key store (SP 800-57, CWE-321).
                let key = random_bytes::<KEY_BYTES>().map_err(keychain_unavailable_rng)?;
                self.store
                    .set(self.account, &B64.encode(key))
                    .map_err(|e| keychain_unavailable(&e.reason))?;
                *cached = Some(key);
                Ok(KeyLookup::Found(key))
            }
        }
    }
}

fn keychain_unavailable_rng(reason: &str) -> BridgeError {
    keychain_unavailable(&format!("{reason}."))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_once_and_refuses_without_a_store() {
        let store = Arc::new(MemoryKeyStore::default());
        let key = DataKey::new(store.clone(), VAULT_KEY_ACCOUNT);
        assert_eq!(key.load(false).unwrap(), KeyLookup::Missing);
        let KeyLookup::Found(a) = key.load(true).unwrap() else {
            panic!("created")
        };
        // A second handle on the same store finds the same key.
        let again = DataKey::new(store.clone(), VAULT_KEY_ACCOUNT);
        assert_eq!(again.load(false).unwrap(), KeyLookup::Found(a));
        // A locked store fails closed with E_KEYCHAIN.
        *store.fail.lock().unwrap() = Some("the keyring is locked or refused access.".into());
        let locked = DataKey::new(store.clone(), SECRETS_KEY_ACCOUNT);
        let e = locked.load(true).unwrap_err();
        assert_eq!(e.code, ErrorCode::Keychain);
        assert!(e
            .message
            .starts_with("Secure key storage is not available: the keyring is locked"));
        // A damaged key is reported, not replaced.
        *store.fail.lock().unwrap() = None;
        store.set(SECRETS_KEY_ACCOUNT, "not base64!").unwrap();
        assert_eq!(locked.load(true).unwrap_err().code, ErrorCode::Vault);
    }
}
