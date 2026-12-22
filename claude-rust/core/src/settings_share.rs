//! File: claude-rust/core/src/settings_share.rs
//!
//! Purpose: where short share codes point. A 16-hex-digit share code (crate::settings_pack::ShareToken) is too
//! short to hold settings, so the encrypted settings (an NXE envelope) are kept in a **share store** under the
//! code's lookup id, with an expiry, an optional use limit and a revoke token. Two kinds of store:
//!  - **Folder store**: a folder on this computer, a LAN share, a USB stick or a synced folder
//!    (default `<data>/shares`). Files `<id>.nxe` (envelope) and `<id>.json` (expiry, uses, revoke hash).
//!  - **Relay**: an https service that speaks the small protocol below, e.g. a P2P-AI gateway
//!    (`/v1/settings-shares/{id}`, P2P-AI-Gateways), so a code works between computers on that network.
//!
//! Relay protocol (version 1):
//!  - `PUT  {base}/v1/settings-shares/{id}`  body = envelope bytes (application/octet-stream, at most 4 MiB);
//!    headers `X-Share-Expires` (unix seconds), `X-Share-Max-Uses` (0 = until expiry),
//!    `X-Share-Revoke-Hash` (hex SHA-256 of the revoke token). 201 created, 409 id taken.
//!  - `GET  {base}/v1/settings-shares/{id}`  200 envelope bytes (counts one use), 404 unknown/expired/used up.
//!  - `DELETE {base}/v1/settings-shares/{id}` header `X-Share-Revoke-Token`: 204 removed, 403 wrong token.
//!
//! Inputs: envelopes made here; lookup ids (from a share code); relay answers (UNTRUSTED).
//! Outputs: stored files / HTTP requests; fetched envelope bytes (still to be opened with the code's key).
//!
//! Security:
//!  - The store only ever holds ciphertext and a 128-bit lookup id derived one-way from the code; it never sees
//!    the code, the key or the passphrase (end-to-end encryption; NIST SC-8, SC-28; CWE-311).
//!  - Revoking needs a separate random 128-bit revoke token; only its SHA-256 is stored (CWE-640, CWE-256).
//!  - Expiry is capped at 30 days and enforced on every read; expired or used-up shares are deleted (data
//!    minimisation, NIST SI-12). In a folder store anyone who can write the folder can also copy or delete
//!    files: the limits there are advisory, the encryption is not.
//!  - File names come only from validated lookup ids (32 hex digits) (CWE-22). Files are written atomically
//!    with owner-only permissions where the OS supports it (crate::fsutil; CWE-732).
//!  - Relays: https only (plain http only to a loopback address, for testing); no redirects followed (CWE-918
//!    SSRF via redirect); 20 s timeout; replies capped at 4 MiB (CWE-400). The relay's answer is untrusted and is
//!    only accepted if it opens with the code's key (AES-GCM tag).
//!
//! Dependencies: reqwest (already used by the app; rustls), sha2, crate::fsutil, crate::settings_pack.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::fsutil::{ensure_private_dir, read_bytes_capped, remove_file_force, write_file_atomic};
use crate::settings_pack::{is_lookup_id, ShareToken};

/// Longest a share may live.
pub const MAX_EXPIRY_SECS: u64 = 30 * 24 * 3600;
/// Default life of a share.
pub const DEFAULT_EXPIRY_SECS: u64 = 7 * 24 * 3600;
/// Largest envelope a store keeps or a relay may return.
pub const MAX_ENVELOPE_BYTES: usize = 4 * 1024 * 1024;

/// What the creator keeps to manage a share.
#[derive(Clone, PartialEq, Eq)]
pub struct Receipt {
    /// The code to give to the other person (16 or 32 hex digits).
    pub code: String,
    /// 32 hex digits; needed to revoke the share. Keep it private.
    pub revoke_token: String,
    pub lookup_id: String,
    pub expires_at: u64,
    pub max_uses: u32,
}

impl std::fmt::Debug for Receipt {
    // SECURITY: no code or revoke token in debug output (CWE-532).
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Receipt({}, expires {})",
            self.lookup_id, self.expires_at
        )
    }
}

/// A new revoke token and its stored hash.
pub fn new_revoke_token() -> Result<(String, String), &'static str> {
    let t: String = crate::rng::random_bytes::<16>()?
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let h = revoke_hash(&t);
    Ok((t, h))
}

/// Hex SHA-256 of a revoke token (what stores keep).
pub fn revoke_hash(token: &str) -> String {
    Sha256::digest(token.trim().to_ascii_lowercase().as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Constant-time comparison of two hex digests (CWE-208).
fn same_digest(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// Checks the expiry asked for: 1 minute to 30 days.
pub fn check_expiry(secs: u64) -> Result<u64, String> {
    if !(60..=MAX_EXPIRY_SECS).contains(&secs) {
        return Err("A share lasts between 1 minute and 30 days.".into());
    }
    Ok(secs)
}

/// A folder share store.
pub struct FolderStore {
    dir: PathBuf,
}

impl FolderStore {
    pub fn new(dir: PathBuf) -> FolderStore {
        FolderStore { dir }
    }

    fn paths(&self, id: &str) -> Result<(PathBuf, PathBuf), String> {
        // SECURITY: only validated ids become file names (CWE-22).
        if !is_lookup_id(id) {
            return Err("Not a share id.".into());
        }
        Ok((
            self.dir.join(format!("{id}.nxe")),
            self.dir.join(format!("{id}.json")),
        ))
    }

    /// Stores an envelope.
    /// @throws when the id is taken (a 2^-128 accident or a reused code) or the folder is not writable.
    pub fn put(
        &self,
        id: &str,
        envelope: &[u8],
        expires_at: u64,
        max_uses: u32,
        revoke_hash: &str,
        now: u64,
    ) -> Result<(), String> {
        if envelope.len() > MAX_ENVELOPE_BYTES {
            return Err("The settings are too large to share (4 MiB).".into());
        }
        let (blob, meta) = self.paths(id)?;
        ensure_private_dir(&self.dir)
            .map_err(|_| "The share folder cannot be created.".to_string())?;
        if blob.exists() {
            return Err("That share code is already in use.".into());
        }
        let m = json!({ "v": 1, "createdAt": now, "expiresAt": expires_at, "maxUses": max_uses, "uses": 0,
                        "revokeHash": revoke_hash });
        write_file_atomic(&blob, envelope)
            .map_err(|_| "The share could not be saved.".to_string())?;
        write_file_atomic(&meta, m.to_string().as_bytes())
            .map_err(|_| "The share could not be saved.".to_string())?;
        Ok(())
    }

    fn remove(&self, id: &str) {
        if let Ok((blob, meta)) = self.paths(id) {
            let _ = remove_file_force(&blob);
            let _ = remove_file_force(&meta);
        }
    }

    /// True when a live share with this id is here (not expired, not used up). Counts no use.
    pub fn has(&self, id: &str, now: u64) -> bool {
        let Ok((blob, meta)) = self.paths(id) else {
            return false;
        };
        let Some(m) = read_bytes_capped(&meta, 4096).ok().flatten() else {
            return false;
        };
        let m: Value = serde_json::from_slice(&m).unwrap_or(Value::Null);
        let expires = m["expiresAt"].as_u64().unwrap_or(0);
        let max = m["maxUses"].as_u64().unwrap_or(1);
        let uses = m["uses"].as_u64().unwrap_or(u64::MAX);
        now < expires && !(max > 0 && uses >= max) && blob.is_file()
    }

    /// Fetches an envelope and counts one use. Expired or used-up shares are deleted and reported as missing.
    pub fn get(&self, id: &str, now: u64) -> Result<Option<Vec<u8>>, String> {
        let (blob, meta) = self.paths(id)?;
        let Some(m) = read_bytes_capped(&meta, 4096).ok().flatten() else {
            return Ok(None);
        };
        let mut m: Value = serde_json::from_slice(&m).unwrap_or(Value::Null);
        let expires = m["expiresAt"].as_u64().unwrap_or(0);
        let max = m["maxUses"].as_u64().unwrap_or(1);
        let uses = m["uses"].as_u64().unwrap_or(u64::MAX);
        if now >= expires || (max > 0 && uses >= max) {
            self.remove(id);
            return Ok(None);
        }
        let Some(bytes) = read_bytes_capped(&blob, MAX_ENVELOPE_BYTES).ok().flatten() else {
            return Ok(None);
        };
        m["uses"] = json!(uses + 1);
        if max > 0 && uses + 1 >= max {
            // Last allowed use: hand it out and delete it.
            self.remove(id);
        } else {
            let _ = write_file_atomic(&meta, m.to_string().as_bytes());
        }
        Ok(Some(bytes))
    }

    /// Deletes a share when the revoke token matches.
    /// @returns false when there is no such share; Err for a wrong token.
    pub fn revoke(&self, id: &str, revoke_token: &str) -> Result<bool, String> {
        let (_, meta) = self.paths(id)?;
        let Some(m) = read_bytes_capped(&meta, 4096).ok().flatten() else {
            return Ok(false);
        };
        let m: Value = serde_json::from_slice(&m).unwrap_or(Value::Null);
        let stored = m["revokeHash"].as_str().unwrap_or("");
        if !same_digest(stored, &revoke_hash(revoke_token)) {
            return Err("Wrong revoke token.".into());
        }
        self.remove(id);
        Ok(true)
    }

    /// Deletes every expired share in the folder; returns how many.
    pub fn sweep(&self, now: u64) -> usize {
        let Ok(rd) = std::fs::read_dir(&self.dir) else {
            return 0;
        };
        let mut n = 0;
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if let Some(id) = name.strip_suffix(".json").filter(|i| is_lookup_id(i)) {
                let m = read_bytes_capped(&e.path(), 4096)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                let m: Value = serde_json::from_slice(&m).unwrap_or(Value::Null);
                if now >= m["expiresAt"].as_u64().unwrap_or(0) {
                    self.remove(id);
                    n += 1;
                }
            }
        }
        n
    }
}

/// Checks a relay base address: https, or http to a loopback address (testing), no credentials, no query.
pub fn check_relay_url(raw: &str) -> Result<String, String> {
    let u =
        url::Url::parse(raw.trim()).map_err(|_| "The relay address is not a URL.".to_string())?;
    let loopback = match u.host() {
        Some(url::Host::Ipv4(a)) => a.is_loopback(),
        Some(url::Host::Ipv6(a)) => a.is_loopback(),
        Some(url::Host::Domain(d)) => d.eq_ignore_ascii_case("localhost"),
        None => false,
    };
    // SECURITY: TLS for every non-loopback relay (CWE-319); no user info or query in the address (CWE-522).
    if !(u.scheme() == "https" || (u.scheme() == "http" && loopback)) {
        return Err("A relay must use https (plain http only on this computer).".into());
    }
    if !u.username().is_empty()
        || u.password().is_some()
        || u.query().is_some()
        || u.fragment().is_some()
    {
        return Err("A relay address has no user name, password, query or fragment.".into());
    }
    Ok(u.as_str().trim_end_matches('/').to_string())
}

/// The client for relays. SECURITY: a relay on this computer gets the protected local client (no proxy, CWE-200).
fn client() -> Result<crate::local_http::RoutedClient, String> {
    crate::local_http::RoutedClient::new(|b| {
        // SECURITY: no redirects, so a relay cannot bounce the request to another host (CWE-918).
        b.redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
    })
        .map_err(|_| "The network client could not start.".to_string())
}

/// One relay: its checked base address and, for relays that run in `keys` mode, an API key.
///
/// Security: the key is only ever sent to this relay's own (https or loopback) address, as a bearer header,
/// and `Debug` never prints it (CWE-522, CWE-532).
#[derive(Clone, PartialEq, Eq)]
pub struct Relay {
    /// Base address, already passed through [`check_relay_url`].
    pub base: String,
    /// Optional bearer key (from the OS key store or an environment variable, never from argv).
    pub key: Option<String>,
}

impl std::fmt::Debug for Relay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // SECURITY: never print the key (CWE-532).
        f.debug_struct("Relay")
            .field("base", &self.base)
            .field("key", &self.key.as_ref().map(|_| "<hidden>"))
            .finish()
    }
}

impl Relay {
    /// Checks the address and builds a relay. Empty keys count as no key.
    pub fn new(base: &str, key: Option<String>) -> Result<Self, String> {
        Ok(Self {
            base: check_relay_url(base)?,
            key: key.filter(|k| !k.trim().is_empty()),
        })
    }

    fn auth(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        match &self.key {
            // SECURITY: the key goes only to the checked relay address; redirects are off (CWE-522, CWE-918).
            Some(k) => rb.bearer_auth(k.trim()),
            None => rb,
        }
    }
}

fn share_url(base: &str, id: &str) -> Result<String, String> {
    if !is_lookup_id(id) {
        return Err("Not a share id.".into());
    }
    Ok(format!(
        "{}/v1/settings-shares/{id}",
        check_relay_url(base)?
    ))
}

/// Uploads an envelope to a relay.
pub async fn relay_put(
    relay: &Relay,
    id: &str,
    envelope: &[u8],
    expires_at: u64,
    max_uses: u32,
    revoke_hash: &str,
) -> Result<(), String> {
    let url = share_url(&relay.base, id)?;
    let r = relay
        .auth(client()?.request(reqwest::Method::PUT, url))
        .header("Content-Type", "application/octet-stream")
        .header("X-Share-Expires", expires_at.to_string())
        .header("X-Share-Max-Uses", max_uses.to_string())
        .header("X-Share-Revoke-Hash", revoke_hash)
        .body(envelope.to_vec())
        .send()
        .await
        .map_err(|_| "The relay could not be reached.".to_string())?;
    match r.status().as_u16() {
        200 | 201 => Ok(()),
        401 => Err("The relay needs a key (keys mode).".into()),
        409 => Err("That share code is already in use on the relay.".into()),
        413 => Err("The relay refused the size.".into()),
        s => Err(format!("The relay answered {s}.")),
    }
}

/// Fetches an envelope from a relay (None when the relay does not have it).
pub async fn relay_get(relay: &Relay, id: &str) -> Result<Option<Vec<u8>>, String> {
    let url = share_url(&relay.base, id)?;
    let mut r = relay
        .auth(client()?.get(url))
        .send()
        .await
        .map_err(|_| "The relay could not be reached.".to_string())?;
    match r.status().as_u16() {
        200 => {}
        404 | 410 => return Ok(None),
        s => return Err(format!("The relay answered {s}.")),
    }
    // SECURITY: read at most MAX_ENVELOPE_BYTES (CWE-400).
    let mut out = Vec::new();
    while let Some(chunk) = r
        .chunk()
        .await
        .map_err(|_| "The relay reply broke off.".to_string())?
    {
        if out.len() + chunk.len() > MAX_ENVELOPE_BYTES {
            return Err("The relay reply is too large.".into());
        }
        out.extend_from_slice(&chunk);
    }
    Ok(Some(out))
}

/// Revokes a share on a relay. @returns false when the relay does not have it.
pub async fn relay_revoke(relay: &Relay, id: &str, revoke_token: &str) -> Result<bool, String> {
    let url = share_url(&relay.base, id)?;
    let r = relay
        .auth(client()?.request(reqwest::Method::DELETE, url))
        .header("X-Share-Revoke-Token", revoke_token.trim())
        .send()
        .await
        .map_err(|_| "The relay could not be reached.".to_string())?;
    match r.status().as_u16() {
        200 | 204 => Ok(true),
        404 => Ok(false),
        403 => Err("Wrong revoke token.".into()),
        s => Err(format!("The relay answered {s}.")),
    }
}

/// Default folder store under a data root.
pub fn default_folder(data_root: &Path) -> PathBuf {
    data_root.join("shares")
}

/// Creates a share receipt for a token (code shown to people + revoke token).
pub fn receipt(
    token: &ShareToken,
    revoke_token: String,
    expires_at: u64,
    max_uses: u32,
) -> Receipt {
    Receipt {
        code: token.display(),
        revoke_token,
        lookup_id: token.lookup_id(),
        expires_at,
        max_uses,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsutil::test_dir;

    #[test]
    fn folder_store_life_cycle() {
        let dir = test_dir("shares");
        let s = FolderStore::new(dir.clone());
        let t = ShareToken::random(64).unwrap();
        let id = t.lookup_id();
        let (rt, rh) = new_revoke_token().unwrap();
        s.put(&id, b"NXE-envelope", 1000, 2, &rh, 10).unwrap();
        assert!(s.put(&id, b"again", 1000, 2, &rh, 10).is_err());
        assert_eq!(s.get(&id, 20).unwrap().unwrap(), b"NXE-envelope");
        assert_eq!(s.get(&id, 21).unwrap().unwrap(), b"NXE-envelope");
        assert!(s.get(&id, 22).unwrap().is_none(), "used up after 2");
        // Expiry.
        s.put(&id, b"x", 100, 0, &rh, 10).unwrap();
        assert!(s.get(&id, 100).unwrap().is_none());
        // Revoke.
        s.put(&id, b"x", 1000, 0, &rh, 10).unwrap();
        assert!(s.revoke(&id, "00000000000000000000000000000000").is_err());
        assert!(s.revoke(&id, &rt.to_uppercase()).unwrap());
        assert!(s.get(&id, 20).unwrap().is_none());
        // Ids are validated before any path is built.
        assert!(s.get("../../etc/passwd", 1).is_err());
        // Sweep.
        s.put(&id, b"x", 50, 0, &rh, 10).unwrap();
        assert_eq!(s.sweep(60), 1);
    }

    #[test]
    fn relay_urls() {
        assert!(check_relay_url("https://gw.example.net/").is_ok());
        assert!(check_relay_url("http://127.0.0.1:8080").is_ok());
        assert!(check_relay_url("http://gw.example.net").is_err());
        assert!(check_relay_url("https://u:p@gw.example.net").is_err());
        assert!(check_relay_url("https://gw.example.net/?x=1").is_err());
        assert!(check_expiry(30).is_err());
        assert!(check_expiry(MAX_EXPIRY_SECS + 1).is_err());
    }

    #[test]
    fn relay_key_is_hidden_and_checked() {
        let r = Relay::new("https://gw.example.net/", Some("GW-KEY-123".into())).unwrap();
        assert_eq!(r.base, "https://gw.example.net");
        assert!(!format!("{r:?}").contains("GW-KEY-123"));
        assert_eq!(
            Relay::new("https://gw.example.net", Some("  ".into()))
                .unwrap()
                .key,
            None
        );
        // SECURITY: a key is never attached to a plain-http remote address.
        assert!(Relay::new("http://gw.example.net", Some("k".into())).is_err());
    }
}
