//! File: claude-rust/core/src/vault.rs
//!
//! Purpose: encrypted local storage for app data the interface keeps between sessions: conversations, the token
//! savings ledger, saved workflows and prompts (bridge `vault.read` / `vault.write`). One file per slot in
//! `<data>/vault/<name>.enc`. Port of claude-electron `src/main/vault.ts` (same envelope and messages).
//! Inputs: a slot name from the window (checked against VAULT_NAMES) and a JSON value (untrusted, size-capped).
//! Outputs: the decrypted value, or a coded error; the interface keeps data in memory only when this fails.
//! Security:
//!  - AES-256-GCM (crate::crypto, NIST SP 800-38D) with a fresh random 96-bit IV for every write; the 128-bit tag
//!    is checked on read, so any change to a file is detected (CWE-353, NIST SC-28).
//!  - The slot name and envelope version are bound as additional authenticated data, so a file copied into
//!    another slot does not open (CWE-345; plan section 4.7).
//!  - The 256-bit key comes from the OS CSPRNG and is stored only in the OS key store (crate::keystore); without
//!    it, writes fail with E_KEYCHAIN instead of writing plain text (CWE-312, CWE-321, NIST SP 800-57).
//!  - Slot names come from a fixed allow-list, never from paths (CWE-22); values are capped at 8 MiB and files
//!    at 16 MiB (CWE-400).
//!  - Decryption failures return E_VAULT without any ciphertext or key detail (CWE-209).
//!  - Writes to one slot run one at a time, in order (one mutex per slot).
//!
//! Dependencies: crate::crypto, crate::keystore, crate::fsutil, base64, crate::methods (VAULT_NAMES).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::crypto::{open, seal};
use crate::errors::{BridgeError, ErrorCode};
use crate::fsutil::{read_text_capped, write_file_atomic};
use crate::js::to_js_json;
use crate::keystore::{DataKey, KeyLookup, KeyStore, VAULT_KEY_ACCOUNT};
use crate::methods::{MAX_VAULT_BYTES, VAULT_NAMES};

/// Additional authenticated data for one slot.
pub fn vault_aad(name: &str) -> Vec<u8> {
    format!("nexus-vault/v1/{name}").into_bytes()
}

/// The slot name when `name` is one of VAULT_NAMES.
pub fn vault_name(name: Option<&Value>) -> Option<&'static str> {
    match name {
        Some(Value::String(n)) => VAULT_NAMES.iter().copied().find(|v| v == n),
        _ => None,
    }
}

/// Slots only the shell reads and writes (never reachable through `vault.read` / `vault.write`, whose names come
/// from VAULT_NAMES): the Connections list of desktop phase 8 and the local connectors (crate::mcp_stdio).
/// Security: the window cannot rewrite a connection's address behind the person's back (CWE-639, CWE-522).
pub const SHELL_SLOTS: [&str; 2] = ["connections", "local-connectors"];

fn unreadable() -> BridgeError {
    BridgeError::new(ErrorCode::Vault, "Saved data could not be opened. Restore a backup or start fresh; the file was left as it is.")
}

/// Encrypts a JSON text for a slot: `{v: 1, alg: "A256GCM", iv, ct}` (ct holds the tag at its end).
pub fn seal_envelope(key: &[u8; 32], name: &str, plain: &str) -> Result<Value, BridgeError> {
    let (iv, ct) =
        seal(key, &vault_aad(name), plain.as_bytes()).map_err(|_| BridgeError::internal())?;
    Ok(json!({ "v": 1, "alg": "A256GCM", "iv": B64.encode(iv), "ct": B64.encode(ct) }))
}

/// Decrypts an envelope for a slot.
/// @throws BridgeError E_VAULT for any tampering, wrong slot, wrong key or unknown format.
pub fn open_envelope(key: &[u8; 32], name: &str, envelope: &Value) -> Result<String, BridgeError> {
    let field = |k: &str| envelope.get(k);
    if field("v") != Some(&json!(1)) || field("alg").and_then(Value::as_str) != Some("A256GCM") {
        return Err(unreadable());
    }
    let (Some(iv), Some(ct)) = (
        field("iv").and_then(Value::as_str),
        field("ct").and_then(Value::as_str),
    ) else {
        return Err(unreadable());
    };
    let iv = B64.decode(iv).map_err(|_| unreadable())?;
    let data = B64.decode(ct).map_err(|_| unreadable())?;
    let plain = open(key, &vault_aad(name), &iv, &data).ok_or_else(unreadable)?;
    String::from_utf8(plain).map_err(|_| unreadable())
}

/// The vault.
pub struct Vault {
    dir: PathBuf,
    key: DataKey,
    slots: HashMap<&'static str, Mutex<()>>,
}

impl Vault {
    pub fn new(dir: PathBuf, store: Arc<dyn KeyStore>) -> Self {
        Vault {
            dir,
            key: DataKey::new(store, VAULT_KEY_ACCOUNT),
            slots: VAULT_NAMES
                .iter()
                .chain(SHELL_SLOTS.iter())
                .map(|n| (*n, Mutex::new(())))
                .collect(),
        }
    }

    fn slot_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.enc"))
    }

    fn lock(&self, name: &'static str) -> std::sync::MutexGuard<'_, ()> {
        self.slots[name].lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Reads a slot (blocking); `Value::Null` when nothing was saved yet.
    /// @throws BridgeError E_BAD_REQUEST (unknown slot), E_VAULT, E_KEYCHAIN.
    pub fn read(&self, name: Option<&Value>) -> Result<Value, BridgeError> {
        let name =
            vault_name(name).ok_or_else(|| BridgeError::bad_request("Unknown storage slot."))?;
        self.read_slot(name)
    }

    /// Reads one of [`SHELL_SLOTS`] (blocking); for the shell's own use only.
    pub fn read_shell(&self, name: &'static str) -> Result<Value, BridgeError> {
        if !SHELL_SLOTS.contains(&name) {
            return Err(BridgeError::bad_request("Unknown storage slot."));
        }
        self.read_slot(name)
    }

    /// Writes one of [`SHELL_SLOTS`] (blocking); for the shell's own use only.
    pub fn write_shell(&self, name: &'static str, value: &Value) -> Result<(), BridgeError> {
        if !SHELL_SLOTS.contains(&name) {
            return Err(BridgeError::bad_request("Unknown storage slot."));
        }
        self.write_slot(name, Some(value))
    }

    fn read_slot(&self, name: &'static str) -> Result<Value, BridgeError> {
        let _slot = self.lock(name);
        let Some(text) = read_text_capped(&self.slot_path(name), MAX_VAULT_BYTES * 2)
            .map_err(|_| BridgeError::internal())?
        else {
            return Ok(Value::Null);
        };
        let key =
            match self.key.load(false)? {
                KeyLookup::Found(k) => k,
                KeyLookup::Missing => return Err(BridgeError::new(
                    ErrorCode::Vault,
                    "Saved data exists but its key is missing. Restore a backup or start fresh.",
                )),
            };
        let envelope: Value = serde_json::from_str(&text).map_err(|_| unreadable())?;
        let plain = open_envelope(&key, name, &envelope)?;
        serde_json::from_str(&plain).map_err(|_| unreadable())
    }

    /// Writes a slot atomically (blocking). Writes to one slot run one at a time, in order.
    /// @throws BridgeError E_BAD_REQUEST, E_TOO_LARGE, E_KEYCHAIN.
    pub fn write(&self, name: Option<&Value>, value: Option<&Value>) -> Result<(), BridgeError> {
        let name =
            vault_name(name).ok_or_else(|| BridgeError::bad_request("Unknown storage slot."))?;
        self.write_slot(name, value)
    }

    fn write_slot(&self, name: &'static str, value: Option<&Value>) -> Result<(), BridgeError> {
        // `JSON.stringify(value ?? null)`.
        let plain = to_js_json(value.unwrap_or(&Value::Null));
        if plain.len() > MAX_VAULT_BYTES {
            return Err(BridgeError::new(
                ErrorCode::TooLarge,
                "This data is larger than 8 MiB and was not saved.",
            ));
        }
        let _slot = self.lock(name);
        let KeyLookup::Found(key) = self.key.load(true)? else {
            return Err(BridgeError::internal());
        };
        let envelope = seal_envelope(&key, name, &plain)?;
        write_file_atomic(&self.slot_path(name), to_js_json(&envelope).as_bytes())
            .map_err(|_| BridgeError::internal())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;
    use crate::keystore::MemoryKeyStore;

    #[test]
    fn slots_round_trip_and_refuse_swaps() {
        let dir = test_dir("vault");
        let ks = Arc::new(MemoryKeyStore::default());
        let vault = Vault::new(dir.clone(), ks.clone());
        let s = |n: &str| Value::String(n.into());
        assert_eq!(vault.read(Some(&s("ledger"))).unwrap(), Value::Null);
        vault
            .write(
                Some(&s("ledger")),
                Some(&json!({"saved": 12, "rows": [1, 2]})),
            )
            .unwrap();
        assert_eq!(
            vault.read(Some(&s("ledger"))).unwrap(),
            json!({"saved": 12, "rows": [1, 2]})
        );
        assert!(!std::fs::read_to_string(dir.join("ledger.enc"))
            .unwrap()
            .contains("saved"));
        // Unknown slots are refused, including path-like names.
        assert_eq!(
            vault.read(Some(&s("../x"))).unwrap_err().message,
            "Unknown storage slot."
        );
        // A file copied into another slot does not open.
        std::fs::copy(dir.join("ledger.enc"), dir.join("prompts.enc")).unwrap();
        assert_eq!(
            vault.read(Some(&s("prompts"))).unwrap_err().code,
            ErrorCode::Vault
        );
        // A fresh vault (restart) opens the data with the key from the key store.
        assert_eq!(
            Vault::new(dir.clone(), ks.clone())
                .read(Some(&s("ledger")))
                .unwrap()["saved"],
            json!(12)
        );
        // Without the key the data is reported missing, never replaced.
        let empty = Arc::new(MemoryKeyStore::default());
        assert!(Vault::new(dir.clone(), empty)
            .read(Some(&s("ledger")))
            .unwrap_err()
            .message
            .contains("key is missing"));
        // Too large.
        let big = Value::String("x".repeat(MAX_VAULT_BYTES));
        assert_eq!(
            vault
                .write(Some(&s("prompts")), Some(&big))
                .unwrap_err()
                .code,
            ErrorCode::TooLarge
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
