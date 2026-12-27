// =============================================================================
// File: crates/nexus-runtime/src/tenancy.rs
// Purpose: Multi-tenant namespace and key isolation boundary, the shared fourth mode "tenant"
//          profile quality (2026-12-08). Every cache key, fast-weight blob and database cursor a
//          subsystem stores on behalf of a caller is scoped by `(tenant_id, workspace_id)`:
//            - keys are namespaced with HMAC-SHA256 under a per-scope key, so one tenant can
//              neither collide with nor guess another tenant's keys;
//            - values are sealed with AES-256-GCM under the per-scope key, with the scope bound
//              as associated data, so a value moved to another tenant's slot fails to open;
//            - `TenantVault` refuses cross-scope reads by construction.
//          The per-scope keys derive from one machine root key (32 random bytes from the OS CSPRNG,
//          readable by its owner only). Sealing that root key in a TPM / OS key store is the "hardware key" part and
//          is a PC-pass item (FM-PC-XI-11); until then the root key is a protected file.
//
// Inputs:  tenant and workspace ids (untrusted, from request headers or callers), keys, values.
// Outputs: namespaced key strings, sealed blobs, vault reads.
// Security controls:
//   - CWE-20 / NIST SI-10: ids allow-listed `[a-z0-9_-]{1,64}` (lower case, no separators that
//     could alias); keys length-capped.
//   - CWE-639 (authorization bypass through user-controlled key) / NIST AC-4: cross-scope reads
//     return None; sealed values are bound to their scope (AEAD associated data).
//   - NIST SC-12/SC-13 (FIPS 140-3 algorithms): HMAC-SHA256 key derivation with length-prefixed
//     labels (no ambiguity), AES-256-GCM via `ring` with a fresh 96-bit random nonce per seal.
//   - CWE-330: root key and nonces from the OS CSPRNG (`getrandom` / `ring::rand`).
//   - CWE-276/CWE-732: a new root key file is owner-only before any key byte is written (0600 on Unix, a
//     protected DACL for the current user on Windows, `key_file::create_private`); refused if it is not exactly
//     32 bytes. An existing key file that another account can read or change is refused, not tightened quietly:
//     whoever had access may already hold a copy (`key_file::check_private`).
//   - CWE-400: at most MAX_VALUE bytes per value and MAX_ENTRIES entries per vault.
//   - Keys never logged; Debug of `RootKey` is redacted (CWE-532).
// Dependencies: hmac 0.12 + sha2 (already used), ring (already used, AES-GCM), getrandom 0.2.
// =============================================================================

use std::collections::HashMap;
use std::path::Path;

use hmac::{Hmac, Mac};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::error::{Result, RuntimeError};

/// Largest sealed value (16 MiB, CWE-400).
pub const MAX_VALUE: usize = 16 * 1024 * 1024;
/// Most entries in one vault (CWE-400).
pub const MAX_ENTRIES: usize = 1 << 20;
/// Longest key accepted for namespacing.
pub const MAX_KEY: usize = 4096;

fn bad(m: &str) -> RuntimeError {
    RuntimeError::Security(m.to_string())
}

/// Machine root key (32 bytes). Debug output is redacted.
#[derive(Clone)]
pub struct RootKey([u8; 32]);

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey(<redacted>)")
    }
}

impl RootKey {
    /// Uses caller-provided bytes (tests, or a key unsealed from a TPM/OS store).
    pub fn from_bytes(b: [u8; 32]) -> Self {
        Self(b)
    }

    /// Fresh random key from the OS CSPRNG (CWE-330).
    pub fn generate() -> Result<Self> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|_| bad("OS random source unavailable"))?;
        Ok(Self(b))
    }

    /// Loads the key at `path`, or creates it (readable by its owner only, on Unix and on Windows) when missing.
    ///
    /// Errors: a file that another account can read or change, an unreadable file, wrong length, or creation failure.
    pub fn load_or_create(path: &Path) -> Result<Self> {
        match std::fs::read(path) {
            Ok(b) => {
                // SECURITY: every tenant's keys come from this one; a file that others can read or replace is refused
                // before its content is used (CWE-732, CWE-345).
                crate::key_file::check_private(path).map_err(|_| {
                    bad("tenancy root key file is not private to its owner; treat the key as copied")
                })?;
                let arr: [u8; 32] = b
                    .try_into()
                    .map_err(|_| bad("tenancy root key must be 32 bytes"))?;
                Ok(Self(arr))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let k = Self::generate()?;
                use std::io::Write;
                // SECURITY: owner-only key file, also on Windows, where a new file would otherwise inherit the
                // permissions of its folder (CWE-732).
                let mut f = crate::key_file::create_private(path)
                    .map_err(|_| bad("cannot create tenancy root key"))?;
                f.write_all(&k.0)
                    .map_err(|_| bad("cannot write tenancy root key"))?;
                Ok(k)
            }
            Err(_) => Err(bad("cannot read tenancy root key")),
        }
    }

    /// [`Self::load_or_create`] for the key `tenancy.key` in a folder that belongs to NEXUS alone: the folder is made,
    /// and it is made private to its owner, also when an older version left it open.
    ///
    /// SECURITY: a key that is already there is checked first. On Windows the new rights of the folder also reach the
    /// files in it, so an open key would look private afterwards and would be used, although it may have been copied
    /// (CWE-732, NIST SC-12).
    ///
    /// Errors: those of [`Self::load_or_create`], and a folder that cannot be made or made private.
    pub fn load_or_create_in(dir: &Path) -> Result<Self> {
        let key = dir.join("tenancy.key");
        if std::fs::symlink_metadata(&key).is_ok() {
            crate::key_file::check_private(&key).map_err(|_| {
                bad("tenancy root key file is not private to its owner; treat the key as copied")
            })?;
        }
        crate::key_file::private_dir(dir).map_err(|e| {
            bad(if e == "folder-permissions" {
                "cannot make the workspaces folder private"
            } else {
                "cannot create the workspaces folder"
            })
        })?;
        Self::load_or_create(&key)
    }
}

/// A validated `(tenant_id, workspace_id)` pair.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TenantScope {
    tenant: String,
    workspace: String,
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl TenantScope {
    /// Validates both ids (`[a-z0-9_-]{1,64}`).
    pub fn new(tenant: &str, workspace: &str) -> Result<Self> {
        if !valid_id(tenant) || !valid_id(workspace) {
            return Err(bad("tenant and workspace ids must match [a-z0-9_-]{1,64}"));
        }
        Ok(Self {
            tenant: tenant.into(),
            workspace: workspace.into(),
        })
    }
    pub fn tenant(&self) -> &str {
        &self.tenant
    }
    pub fn workspace(&self) -> &str {
        &self.workspace
    }
    /// Unambiguous byte encoding (length-prefixed) used as KDF label and AEAD associated data.
    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(4 + self.tenant.len() + self.workspace.len());
        v.push(self.tenant.len() as u8);
        v.extend_from_slice(self.tenant.as_bytes());
        v.push(self.workspace.len() as u8);
        v.extend_from_slice(self.workspace.as_bytes());
        v
    }
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(&(p.len() as u32).to_be_bytes());
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// Per-scope keys derived from the root key.
#[derive(Clone)]
pub struct ScopeKeys {
    scope: TenantScope,
    name_key: [u8; 32],
    seal_key: [u8; 32],
}

impl std::fmt::Debug for ScopeKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ScopeKeys({:?}, <redacted>)", self.scope)
    }
}

impl ScopeKeys {
    /// HMAC-SHA256 derivation with distinct labels for naming and sealing (NIST SC-12).
    pub fn derive(root: &RootKey, scope: &TenantScope) -> Self {
        let enc = scope.encode();
        Self {
            scope: scope.clone(),
            name_key: hmac(&root.0, &[b"nexus-tenant-v1/name", &enc]),
            seal_key: hmac(&root.0, &[b"nexus-tenant-v1/seal", &enc]),
        }
    }

    pub fn scope(&self) -> &TenantScope {
        &self.scope
    }

    /// Namespaced key: `t:` + 64 hex chars of HMAC(name_key, key). Same input, same scope, same output.
    pub fn namespaced(&self, key: &str) -> Result<String> {
        if key.len() > MAX_KEY {
            return Err(bad("key too long"));
        }
        Ok(format!(
            "t:{}",
            hex::encode(hmac(&self.name_key, &[key.as_bytes()]))
        ))
    }

    /// AES-256-GCM seal; output = nonce (12) || ciphertext+tag. The scope is associated data.
    pub fn seal(&self, plain: &[u8]) -> Result<Vec<u8>> {
        if plain.len() > MAX_VALUE {
            return Err(bad("value too large"));
        }
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.seal_key).map_err(|_| bad("bad key"))?,
        );
        let mut nonce = [0u8; NONCE_LEN];
        // SECURITY: fresh random nonce per seal (CWE-323 nonce reuse avoided; 2^-32 collision bound
        // stays negligible for the vault sizes capped above).
        getrandom::getrandom(&mut nonce).map_err(|_| bad("OS random source unavailable"))?;
        let mut buf = plain.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(self.scope.encode()),
            &mut buf,
        )
        .map_err(|_| bad("seal failed"))?;
        let mut out = nonce.to_vec();
        out.extend_from_slice(&buf);
        Ok(out)
    }

    /// Opens a blob sealed for THIS scope; any other scope, key or a changed byte fails.
    pub fn open(&self, sealed: &[u8]) -> Result<Vec<u8>> {
        if sealed.len() < NONCE_LEN + 16 || sealed.len() > MAX_VALUE + NONCE_LEN + 16 {
            return Err(bad("sealed value has a bad size"));
        }
        let key = LessSafeKey::new(
            UnboundKey::new(&AES_256_GCM, &self.seal_key).map_err(|_| bad("bad key"))?,
        );
        let nonce =
            Nonce::try_assume_unique_for_key(&sealed[..NONCE_LEN]).map_err(|_| bad("bad nonce"))?;
        let mut buf = sealed[NONCE_LEN..].to_vec();
        let plain = key
            .open_in_place(nonce, Aad::from(self.scope.encode()), &mut buf)
            .map_err(|_| bad("sealed value does not belong to this tenant scope or was changed"))?;
        Ok(plain.to_vec())
    }
}

/// A store whose entries are namespaced and sealed per scope. Cross-scope reads return None.
#[derive(Debug, Default)]
pub struct TenantVault {
    entries: HashMap<String, Vec<u8>>,
}

impl TenantVault {
    pub fn new() -> Self {
        Self::default()
    }
    /// Stores `value` under `key` for `keys.scope()`.
    pub fn put(&mut self, keys: &ScopeKeys, key: &str, value: &[u8]) -> Result<()> {
        let k = keys.namespaced(key)?;
        if !self.entries.contains_key(&k) && self.entries.len() >= MAX_ENTRIES {
            return Err(bad("vault is full"));
        }
        self.entries.insert(k, keys.seal(value)?);
        Ok(())
    }
    /// Reads `key` for `keys.scope()`; None when this scope never stored it.
    pub fn get(&self, keys: &ScopeKeys, key: &str) -> Result<Option<Vec<u8>>> {
        let k = keys.namespaced(key)?;
        match self.entries.get(&k) {
            None => Ok(None),
            Some(b) => keys.open(b).map(Some),
        }
    }
    /// Raw sealed blob under a namespaced key (to test that moved blobs fail to open).
    pub fn raw(&self, namespaced: &str) -> Option<&[u8]> {
        self.entries.get(namespaced).map(Vec::as_slice)
    }
    /// Number of entries (all scopes).
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_allow_listed() {
        assert!(TenantScope::new("acme", "ws-1").is_ok());
        for bad in ["", "Acme", "a/b", "a:b", &"x".repeat(65)] {
            assert!(TenantScope::new(bad, "w").is_err(), "{bad}");
        }
    }

    #[test]
    fn root_key_debug_is_redacted() {
        let k = RootKey::from_bytes([7u8; 32]);
        assert_eq!(format!("{k:?}"), "RootKey(<redacted>)");
    }

    /// A new root key can be read by its owner only (mode bits on Unix, the access list on Windows) and loads again.
    #[test]
    fn a_new_root_key_file_is_private_to_its_owner() {
        let d = std::env::temp_dir().join(format!("nexus-tenancy-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("tenancy.key");
        let made = RootKey::load_or_create(&p).unwrap();
        assert_eq!(crate::key_file::check_private(&p), Ok(()));
        assert_eq!(RootKey::load_or_create(&p).unwrap().0, made.0);
        // A file that other accounts can read is refused and left as it is.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o640)).unwrap();
            let e = RootKey::load_or_create(&p).unwrap_err().to_string();
            assert!(e.contains("not private"), "{e}");
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(RootKey::load_or_create(&p).unwrap().0, made.0);
        }
        // A folder that does not exist is a plain refusal, not a key kept somewhere else.
        assert!(RootKey::load_or_create(&d.join("missing").join("k")).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The folder of the workspaces: an open folder is closed, but an open key in it is refused and stays recognisable.
    #[test]
    fn an_open_key_is_refused_before_its_folder_is_made_private() {
        let d = std::env::temp_dir().join(format!("nexus-tenancy-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // Opens the folder, or the key in it, to other accounts. On Windows the entry of the folder reaches the key too,
        // as on a drive that several accounts use (S-1-1-0 is Everyone in every language).
        #[cfg(unix)]
        let open = |p: &Path, mode: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        #[cfg(windows)]
        let icacls = |p: &Path, args: &[&str]| {
            let out = std::process::Command::new("icacls")
                .arg(p)
                .args(args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
        };
        let key = d.join("tenancy.key");
        #[cfg(unix)]
        open(&d, 0o755);
        #[cfg(windows)]
        icacls(&d, &["/grant", "*S-1-1-0:(OI)(CI)(R)"]);
        let made = RootKey::load_or_create_in(&d).unwrap();
        assert_eq!(crate::key_file::check_private(&d), Ok(()), "folder closed");
        assert_eq!(RootKey::load_or_create_in(&d).unwrap().0, made.0);

        #[cfg(unix)]
        {
            open(&d, 0o755);
            open(&key, 0o644);
        }
        #[cfg(windows)]
        {
            icacls(&d, &["/grant", "*S-1-1-0:(OI)(CI)(R)"]);
            // The key takes over the entries of the folder, as a key of an older version did.
            icacls(&key, &["/reset"]);
        }
        for _ in 0..2 {
            let e = RootKey::load_or_create_in(&d).unwrap_err().to_string();
            assert!(e.contains("not private"), "{e}");
            assert!(
                crate::key_file::check_private(&key).is_err(),
                "the refusal does not hide that the key was open"
            );
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
