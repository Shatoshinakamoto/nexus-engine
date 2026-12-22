//! File: claude-rust/core/src/secrets.rs
//!
//! Purpose: write-only storage for API keys and tokens the person adds in Settings › Keys (for example a Hugging
//! Face token an MCP server uses as `${secret:HF_TOKEN}`). Values are encrypted with AES-256-GCM under a key held
//! in the operating system's key store (crate::keystore) and kept as ciphertext in `secrets.json`. Port of
//! claude-electron `src/main/keychain.ts` (same rules and messages; the Electron variant uses safeStorage).
//! Inputs: a name and a value from the window (untrusted); lookups by the app itself at service start.
//! Outputs: names with the time they were set, never values; values only to the service launcher.
//! Security:
//!  - Write-only from the window: `list` returns names and dates; no bridge method reads a value (CWE-200,
//!    CWE-522, plan section 9).
//!  - Refuses to store anything when the OS key store cannot be used; there is no plain-text fallback (CWE-312,
//!    CWE-522; plan section 9.3).
//!  - Each value is bound to its name as AES-GCM additional data, so values cannot be swapped between names in
//!    the file (CWE-345).
//!  - Names follow `^[A-Za-z0-9_.-]{1,64}$`, values are capped at 16 KiB and at most 256 keys are kept (CWE-20,
//!    CWE-400). Names are map keys, never object properties (no prototype keys, CWE-1321).
//!  - The file is written atomically with mode 0600 (CWE-276) and capped at 8 MiB when read (CWE-400).
//!
//! Dependencies: crate::keystore, crate::crypto, crate::fsutil, base64, regex.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::audit_log::NowFn;
use crate::crypto::{open, seal};
use crate::errors::{BridgeError, ErrorCode};
use crate::fsutil::{read_text_capped, write_file_atomic};
use crate::js::{number_value, to_js_json_pretty, utf16_len};
use crate::keystore::{keychain_unavailable, DataKey, KeyLookup, KeyStore, SECRETS_KEY_ACCOUNT};
use crate::limits::{MAX_SECRETS, MAX_SECRET_BYTES, SECRET_NAME};

const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;

/// The secret-name pattern of the bridge contract.
pub static SECRET_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(SECRET_NAME).expect("static pattern"));

/// Additional authenticated data for one stored value.
fn secret_aad(name: &str) -> Vec<u8> {
    format!("nexus-secret/v1/{name}").into_bytes()
}

#[derive(Clone, Debug)]
struct StoredSecret {
    set_at: f64,
    iv: String,
    ct: String,
}

/// A name and when it was set (`SecretMeta` in the bridge contract).
#[derive(Clone, Debug, PartialEq)]
pub struct SecretMeta {
    pub name: String,
    pub set_at: f64,
}

impl SecretMeta {
    pub fn to_value(&self) -> Value {
        json!({ "name": self.name, "setAt": number_value(self.set_at) })
    }
}

/// Sort key that approximates `localeCompare` (ICU root collation) for the name alphabet `[A-Za-z0-9_.-]`:
/// punctuation `_ - .` first, then digits, then letters without regard to case; lower case first on ties.
fn collation_key(name: &str) -> (Vec<u16>, Vec<u8>, String) {
    let primary = name
        .chars()
        .map(|c| match c {
            '_' => 0,
            '-' => 1,
            '.' => 2,
            '0'..='9' => 10 + (c as u16 - '0' as u16),
            'a'..='z' => 100 + (c as u16 - 'a' as u16),
            'A'..='Z' => 100 + (c as u16 - 'A' as u16),
            _ => 1000 + c as u16,
        })
        .collect();
    let tertiary = name
        .chars()
        .map(|c| u8::from(c.is_ascii_uppercase()))
        .collect();
    (primary, tertiary, name.to_string())
}

/// Checks one key before it is stored: an allowed name and a value that is there and not too long.
/// @throws BridgeError E_BAD_REQUEST or E_TOO_LARGE. The message never holds the value (CWE-532).
pub fn check_secret(name: &str, value: &str) -> Result<(), BridgeError> {
    if !SECRET_NAME_RE.is_match(name) {
        return Err(BridgeError::bad_request(
            "Key names use letters, digits, dot, dash or underscore (up to 64).",
        ));
    }
    if utf16_len(value) == 0 {
        return Err(BridgeError::bad_request("Enter the key's value."));
    }
    if value.len() > MAX_SECRET_BYTES {
        return Err(BridgeError::new(
            ErrorCode::TooLarge,
            "Key values can be at most 16 KiB.",
        ));
    }
    Ok(())
}

/// The key store for values the person adds.
pub struct SecretStore {
    path: PathBuf,
    key: DataKey,
    now: NowFn,
    /// The parsed file, loaded on first use; the mutex also serialises every operation.
    items: Mutex<Option<BTreeMap<String, StoredSecret>>>,
}

impl SecretStore {
    pub fn new(path: PathBuf, store: Arc<dyn KeyStore>, now: NowFn) -> Self {
        SecretStore {
            path,
            key: DataKey::new(store, SECRETS_KEY_ACCOUNT),
            now,
            items: Mutex::new(None),
        }
    }

    /// Whether values can be stored now: the backend name, or the reason they cannot.
    pub fn status(&self) -> Result<String, String> {
        self.key.status().map_err(|e| e.reason)
    }

    fn with_items<T>(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, StoredSecret>) -> Result<T, BridgeError>,
    ) -> Result<T, BridgeError> {
        let mut guard = self.items.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            *guard = Some(self.load()?);
        }
        f(guard.as_mut().expect("loaded above"))
    }

    fn load(&self) -> Result<BTreeMap<String, StoredSecret>, BridgeError> {
        let mut items = BTreeMap::new();
        let Some(text) =
            read_text_capped(&self.path, MAX_FILE_BYTES).map_err(|_| BridgeError::internal())?
        else {
            return Ok(items);
        };
        let parsed: Value = serde_json::from_str(&text).map_err(|_| BridgeError::internal())?;
        let version_ok = parsed.get("v").and_then(Value::as_f64) == Some(1.0);
        let (true, Some(Value::Object(raw))) = (version_ok, parsed.get("items")) else {
            // "secrets.json has an unknown format": an unexpected state, reported generically (CWE-209).
            return Err(BridgeError::internal());
        };
        for (name, r) in raw {
            let set_at = r.get("setAt").and_then(Value::as_f64);
            let iv = r.get("iv").and_then(Value::as_str);
            let ct = r.get("ct").and_then(Value::as_str);
            if let (true, Some(set_at), Some(iv), Some(ct)) =
                (SECRET_NAME_RE.is_match(name), set_at, iv, ct)
            {
                items.insert(
                    name.clone(),
                    StoredSecret {
                        set_at,
                        iv: iv.into(),
                        ct: ct.into(),
                    },
                );
            }
        }
        Ok(items)
    }

    fn save(&self, items: &BTreeMap<String, StoredSecret>) -> Result<(), BridgeError> {
        let mut out = Map::new();
        // BTreeMap order is byte order, which for this ASCII alphabet equals JavaScript's `<` order.
        for (name, s) in items {
            out.insert(
                name.clone(),
                json!({ "setAt": number_value(s.set_at), "iv": s.iv, "ct": s.ct }),
            );
        }
        let text = format!("{}\n", to_js_json_pretty(&json!({ "v": 1, "items": out })));
        write_file_atomic(&self.path, text.as_bytes()).map_err(|_| BridgeError::internal())
    }

    /// Names and dates only (write-only store), in the order Settings › Keys shows them.
    pub fn list(&self) -> Result<Vec<SecretMeta>, BridgeError> {
        self.with_items(|items| {
            let mut out: Vec<SecretMeta> = items
                .iter()
                .map(|(name, s)| SecretMeta {
                    name: name.clone(),
                    set_at: s.set_at,
                })
                .collect();
            out.sort_by_cached_key(|m| collation_key(&m.name));
            Ok(out)
        })
    }

    /// Stores or replaces a value (blocking: the key store may prompt or use D-Bus).
    /// @throws BridgeError E_BAD_REQUEST, E_TOO_LARGE or E_KEYCHAIN.
    pub fn set(&self, name: Option<&Value>, value: Option<&Value>) -> Result<(), BridgeError> {
        let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string).unwrap_or_default();
        let (name, value) = (text(name), text(value));
        check_secret(&name, &value)?;
        let (name, value) = (name.as_str(), value.as_str());
        // SECURITY: never fall back to plain or obfuscated storage (CWE-312, plan section 9.3).
        let KeyLookup::Found(key) = self.key.load(true)? else {
            return Err(keychain_unavailable(
                "the keyring did not keep the encryption key.",
            ));
        };
        self.with_items(|items| {
            if !items.contains_key(name) && items.len() >= MAX_SECRETS {
                return Err(BridgeError::new(
                    ErrorCode::TooLarge,
                    format!("At most {MAX_SECRETS} keys can be stored."),
                ));
            }
            let (iv, ct) = seal(&key, &secret_aad(name), value.as_bytes())
                .map_err(|_| keychain_unavailable("the keyring refused to encrypt."))?;
            items.insert(
                name.to_string(),
                StoredSecret {
                    set_at: (self.now)(),
                    iv: B64.encode(iv),
                    ct: B64.encode(ct),
                },
            );
            self.save(items)
        })
    }

    /// Removes a key; true when it existed. The bridge asks for confirmation before calling this.
    pub fn remove(&self, name: &str) -> Result<bool, BridgeError> {
        if !SECRET_NAME_RE.is_match(name) {
            return Err(BridgeError::bad_request("Unknown key name."));
        }
        self.with_items(|items| {
            let existed = items.remove(name).is_some();
            if existed {
                self.save(items)?;
            }
            Ok(existed)
        })
    }

    /// True when a key with this name is stored (used before asking to remove it).
    pub fn has(&self, name: &str) -> Result<bool, BridgeError> {
        self.with_items(|items| Ok(items.contains_key(name)))
    }

    /// Decrypts one value for the app's own use (service launch). Never exposed to the window.
    /// @returns None when no such key exists.
    /// @throws BridgeError E_KEYCHAIN when the key store cannot decrypt it.
    pub fn get(&self, name: &str) -> Result<Option<String>, BridgeError> {
        let Some(stored) = self.with_items(|items| Ok(items.get(name).cloned()))? else {
            return Ok(None);
        };
        let undecryptable =
            || keychain_unavailable("the stored key could not be decrypted with this keyring.");
        let KeyLookup::Found(key) = self.key.load(false)? else {
            return Err(undecryptable());
        };
        let iv = B64.decode(&stored.iv).map_err(|_| undecryptable())?;
        let ct = B64.decode(&stored.ct).map_err(|_| undecryptable())?;
        let plain = open(&key, &secret_aad(name), &iv, &ct).ok_or_else(undecryptable)?;
        String::from_utf8(plain)
            .map(Some)
            .map_err(|_| undecryptable())
    }

    /// Values for several names at once (launch plans resolve every `${secret:NAME}` before a start).
    /// @throws BridgeError from the first value that cannot be read.
    pub fn resolve_many(
        &self,
        names: &[String],
    ) -> Result<BTreeMap<String, Option<String>>, BridgeError> {
        names
            .iter()
            .map(|n| Ok((n.clone(), self.get(n)?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;
    use crate::keystore::MemoryKeyStore;

    #[test]
    fn write_only_store_round_trip() {
        let dir = test_dir("secrets");
        let path = dir.join("secrets.json");
        let ks = Arc::new(MemoryKeyStore::default());
        let store = SecretStore::new(path.clone(), ks.clone(), Arc::new(|| 1_000.0));
        let v = |s: &str| Value::String(s.into());
        store
            .set(Some(&v("HF_TOKEN")), Some(&v("hf_secret_value")))
            .unwrap();
        store.set(Some(&v("a.b")), Some(&v("x"))).unwrap();
        assert_eq!(
            store
                .list()
                .unwrap()
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            vec!["a.b", "HF_TOKEN"]
        );
        // The file holds ciphertext only.
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains("hf_secret_value") && text.contains("\"HF_TOKEN\""));
        // A fresh store (app restart) decrypts with the key from the key store.
        let again = SecretStore::new(path.clone(), ks.clone(), Arc::new(|| 2_000.0));
        assert_eq!(
            again.get("HF_TOKEN").unwrap().as_deref(),
            Some("hf_secret_value")
        );
        assert_eq!(again.get("MISSING").unwrap(), None);
        // Validation and limits.
        assert_eq!(
            store
                .set(Some(&v("bad name")), Some(&v("x")))
                .unwrap_err()
                .message,
            "Key names use letters, digits, dot, dash or underscore (up to 64)."
        );
        assert_eq!(
            store.set(Some(&v("A")), Some(&v(""))).unwrap_err().message,
            "Enter the key's value."
        );
        assert_eq!(
            store
                .set(Some(&v("A")), Some(&v(&"x".repeat(16 * 1024 + 1))))
                .unwrap_err()
                .code,
            ErrorCode::TooLarge
        );
        // Values cannot be moved to another name inside the file.
        let swapped = text.replacen("\"HF_TOKEN\"", "\"OTHER\"", 1);
        std::fs::write(&path, swapped).unwrap();
        let moved = SecretStore::new(path.clone(), ks.clone(), Arc::new(|| 3_000.0));
        assert_eq!(moved.get("OTHER").unwrap_err().code, ErrorCode::Keychain);
        // No key store: nothing is stored.
        *ks.fail.lock().unwrap() = Some("no keyring is available on this system.".into());
        let locked = SecretStore::new(dir.join("other.json"), ks, Arc::new(|| 4_000.0));
        assert_eq!(
            locked.set(Some(&v("A")), Some(&v("x"))).unwrap_err().code,
            ErrorCode::Keychain
        );
        assert!(!dir.join("other.json").exists());
        assert!(store.remove("a.b").unwrap() && !store.remove("a.b").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
