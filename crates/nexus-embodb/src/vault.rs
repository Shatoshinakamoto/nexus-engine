//! File: crates/nexus-embodb/src/vault.rs
//!
//! Purpose: EMB-17 fact vault with blind form filling (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md section 9).
//! The person stores facts (address, sizes, account numbers, card expiry) once. A model never sees a value: it
//! writes handles such as `{vault:address.home.street}` into a form plan, and the executor that types into the app
//! resolves them at the last moment through [`Vault::fill`], under each field's disclosure policy. Model context,
//! logs, task ledgers and swarm packs carry only handles; [`Vault::leak_scan`] proves it for any text.
//!
//! Inputs: field names and policies (person, CLI), values (person, stdin), targets (`app:<id>` / `site:<host>`,
//! from the executor that knows where it is typing), templates (from a model; untrusted).
//! Outputs: field lists without values (safe for models), filled text (executor only), a use log without values.
//!
//! Security controls:
//! - Values are encrypted with AES-256-GCM (FIPS 197 / SP 800-38D, `ring`), a fresh 96-bit random nonce per write
//!   and the field name as associated data, so a ciphertext cannot be moved to another field (CWE-311, CWE-312).
//! - The 256-bit key lives in its own owner-only file (0600 on Unix, owner-only ACL on Windows, foreign-owned keys
//!   refused), separate from the database, so a copied database alone reveals nothing (NIST SC-12, SC-28).
//! - Deny by default: a field resolves only for targets on its allow-list; `ask_first` fields need the person's
//!   approval for that use; a per-field daily cap limits a runaway agent (NIST AC-3, AC-6; CWE-862, CWE-770).
//! - All-or-nothing filling: one refused handle refuses the whole template, so no half-filled form leaks a subset.
//! - The use log records field name, target, time and outcome; never a value (CWE-532).
//! - Errors are fixed codes (CWE-209). Model-supplied names and targets are allow-list validated (CWE-20).
//! - TODO(security): values are plain `String`s in memory while in use; a zeroizing buffer and an OS keyring
//!   (DPAPI, Keychain, Secret Service) for the key file are follow-ups.
//!
//! Dependencies: ring (AEAD, CSPRNG; workspace pin), rusqlite, serde_json; all already in this crate.

use std::path::Path;

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN};
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;

use crate::store::{now_ms, open_db, open_memory, sq, EmbError};

const KIND: &str = "nexus-embodb-vault-v1";
/// Key file name inside the key folder.
pub const VAULT_KEY_FILE: &str = "embodb-vault.key";
/// Largest value, in bytes.
pub const MAX_VALUE: usize = 4096;
/// Most handles one template may hold.
pub const MAX_HANDLES: usize = 64;
/// Most allow-list entries per field.
pub const MAX_ALLOW: usize = 32;
const DAY_MS: i64 = 86_400_000;

/// A stored field: nonce, ciphertext with tag, policy.
type Sealed = (Vec<u8>, Vec<u8>, Policy);
/// The raw `fields` row: nonce, ciphertext, allow JSON, ask_first, max_per_day.
type FieldRow = (Vec<u8>, Vec<u8>, String, i64, i64);

const SCHEMA: &str = "
CREATE TABLE fields(
  name TEXT PRIMARY KEY,
  nonce BLOB NOT NULL,
  ct BLOB NOT NULL,
  allow TEXT NOT NULL,
  ask_first INTEGER NOT NULL,
  max_per_day INTEGER NOT NULL,
  updated_ms INTEGER NOT NULL
);
CREATE TABLE uses(
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  target TEXT NOT NULL,
  at_ms INTEGER NOT NULL,
  outcome TEXT NOT NULL
);
CREATE INDEX uses_name_time ON uses(name, at_ms);
";

/// Who may receive a field's value, and how often.
#[derive(Debug, Clone, PartialEq, Serialize, serde::Deserialize)]
pub struct Policy {
    /// Allowed targets: `app:<id>`, `site:<host>` or `site:*.<domain>` (any subdomain, not the bare domain).
    pub allow: Vec<String>,
    /// Every use needs the person's approval (`approved = true` from the executor's confirmation prompt).
    pub ask_first: bool,
    /// Most successful uses per rolling 24 hours (1..=1000).
    pub max_per_day: u32,
}

/// A field as a model may see it: name and policy, never the value.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldInfo {
    pub name: String,
    pub policy: Policy,
    /// Successful uses in the last 24 hours.
    pub uses_today: u32,
}

/// What a template needs before it can be filled for one target (safe to show a model).
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct TemplateCheck {
    /// Handles that resolve now.
    pub ready: Vec<String>,
    /// Handles that need the person's approval first.
    pub needs_approval: Vec<String>,
    /// Handles refused, with the reason code (`unknown_field`, `not_allowed`, `rate_limited`).
    pub refused: Vec<(String, String)>,
}

/// The fact vault: one SQLite file plus one key file.
pub struct Vault {
    con: Connection,
    key: LessSafeKey,
}

/// True for a field name: dot-separated segments of `[a-z0-9_-]`, 1..=96 bytes in all.
pub fn valid_name(n: &str) -> bool {
    !n.is_empty()
        && n.len() <= 96
        && n.split('.').all(|seg| {
            !seg.is_empty()
                && seg
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        })
}

/// True for a target or allow-list entry: `app:<id>` (`[A-Za-z0-9._:-]`, 1..=64) or `site:<host>` (lower-case DNS
/// name; an allow entry may start with `*.`).
pub fn valid_target(t: &str, allow_wildcard: bool) -> bool {
    if let Some(id) = t.strip_prefix("app:") {
        return !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'));
    }
    if let Some(host) = t.strip_prefix("site:") {
        let host = match host.strip_prefix("*.") {
            Some(h) if allow_wildcard => h,
            Some(_) => return false,
            None => host,
        };
        return !host.is_empty()
            && host.len() <= 253
            && host.split('.').all(|l| {
                !l.is_empty()
                    && l.len() <= 63
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            });
    }
    false
}

/// True when `target` matches one allow-list entry. `site:*.example.com` matches `site:a.example.com` and deeper,
/// never `site:example.com` or `site:evilexample.com`.
fn allowed(allow: &[String], target: &str) -> bool {
    allow.iter().any(|a| {
        if let Some(dom) = a.strip_prefix("site:*.") {
            target.strip_prefix("site:").is_some_and(|h| {
                h.len() > dom.len() + 1
                    && h.ends_with(dom)
                    && h[..h.len() - dom.len()].ends_with('.')
            })
        } else {
            a == target
        }
    })
}

/// Handles in a template, in order: `{vault:<name>}`. A malformed handle is an error, never passed through.
///
/// A bare `vault:` without the opening brace (the EMB-17 study saw a model write `"vault:birth.date"`) is
/// also refused (`malformed_handle`): otherwise the executor would type the handle text itself into the form.
pub fn handles(template: &str) -> Result<Vec<String>, EmbError> {
    // SECURITY/correctness: fail closed on handle look-alikes instead of filling a form with them.
    if template.matches("vault:").count() != template.matches("{vault:").count() {
        return Err(EmbError("malformed_handle"));
    }
    let mut out = Vec::new();
    let mut rest = template;
    while let Some(i) = rest.find("{vault:") {
        let after = &rest[i + 7..];
        let end = after.find('}').ok_or(EmbError("bad_template"))?;
        let name = &after[..end];
        if !valid_name(name) {
            return Err(EmbError("bad_template"));
        }
        out.push(name.to_string());
        if out.len() > MAX_HANDLES {
            return Err(EmbError("too_many_handles"));
        }
        rest = &after[end + 1..];
    }
    Ok(out)
}

/// Loads the vault key from `dir`, creating the folder and a fresh 256-bit key on first use (owner-only).
///
/// Errors: `io`, `bad_key` (wrong length, or on Windows owned by another account), `entropy`.
pub fn load_or_create_key(dir: &Path) -> Result<[u8; 32], EmbError> {
    let path = dir.join(VAULT_KEY_FILE);
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        // SECURITY: a regular 32-byte file only; never follow a link (CWE-59).
        if !m.file_type().is_file() || m.len() != 32 {
            return Err(EmbError("bad_key"));
        }
        #[cfg(windows)]
        {
            if !crate::winacl::owned_by_current_user(&path).map_err(|_| EmbError("io"))? {
                return Err(EmbError("bad_key"));
            }
            crate::winacl::restrict_to_owner(&path).map_err(|_| EmbError("io"))?;
        }
        let b = std::fs::read(&path).map_err(|_| EmbError("io"))?;
        return b.try_into().map_err(|_| EmbError("bad_key"));
    }
    let made_dir = !dir.exists();
    std::fs::create_dir_all(dir).map_err(|_| EmbError("io"))?;
    #[cfg(windows)]
    if made_dir {
        crate::winacl::restrict_dir_to_owner(dir).map_err(|_| EmbError("io"))?;
    }
    #[cfg(not(windows))]
    let _ = made_dir;
    let mut key = [0u8; 32];
    // SECURITY: OS CSPRNG (CWE-338).
    SystemRandom::new()
        .fill(&mut key)
        .map_err(|_| EmbError("entropy"))?;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // SECURITY: owner-only key (CWE-732).
        o.mode(0o600);
    }
    use std::io::Write;
    let mut f = o.open(&path).map_err(|_| EmbError("io"))?;
    #[cfg(windows)]
    if crate::winacl::restrict_to_owner(&path).is_err() {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(EmbError("io"));
    }
    f.write_all(&key).map_err(|_| EmbError("io"))?;
    f.sync_all().map_err(|_| EmbError("io"))?;
    Ok(key)
}

impl Vault {
    /// Opens (or creates) the vault database at `path` with the 256-bit `key`.
    pub fn open(path: impl AsRef<Path>, key: &[u8; 32]) -> Result<Self, EmbError> {
        Self::with(open_db(path.as_ref(), KIND, SCHEMA)?, key)
    }

    /// An in-memory vault (tests).
    pub fn memory(key: &[u8; 32]) -> Result<Self, EmbError> {
        Self::with(open_memory(KIND, SCHEMA)?, key)
    }

    fn with(con: Connection, key: &[u8; 32]) -> Result<Self, EmbError> {
        let k = UnboundKey::new(&AES_256_GCM, key).map_err(|_| EmbError("bad_key"))?;
        Ok(Self {
            con,
            key: LessSafeKey::new(k),
        })
    }

    /// Stores or replaces a field. `value` comes from the person (stdin), never from a model.
    ///
    /// Errors: `bad_name`, `bad_value` (empty, > 4 KiB, NUL), `bad_policy`, `entropy`, `store`.
    pub fn put(&self, name: &str, value: &str, policy: &Policy) -> Result<(), EmbError> {
        if !valid_name(name) {
            return Err(EmbError("bad_name"));
        }
        if value.is_empty() || value.len() > MAX_VALUE || value.contains('\0') {
            return Err(EmbError("bad_value"));
        }
        if policy.allow.is_empty()
            || policy.allow.len() > MAX_ALLOW
            || !policy.allow.iter().all(|a| valid_target(a, true))
            || !(1..=1000).contains(&policy.max_per_day)
        {
            return Err(EmbError("bad_policy"));
        }
        let mut nonce = [0u8; NONCE_LEN];
        // SECURITY: a fresh random nonce per encryption; never reused with this key (SP 800-38D 8.2.2).
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| EmbError("entropy"))?;
        let mut buf = value.as_bytes().to_vec();
        self.key
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                // SECURITY: the field name is authenticated, so a ciphertext copied to another row fails to open.
                Aad::from(name.as_bytes()),
                &mut buf,
            )
            .map_err(|_| EmbError("crypto"))?;
        let allow = serde_json::to_string(&policy.allow).map_err(|_| EmbError("store"))?;
        self.con
            .execute(
                "INSERT INTO fields(name, nonce, ct, allow, ask_first, max_per_day, updated_ms)
                 VALUES(?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(name) DO UPDATE SET nonce=?2, ct=?3, allow=?4, ask_first=?5, max_per_day=?6, updated_ms=?7",
                params![name, nonce.to_vec(), buf, allow, policy.ask_first as i64, policy.max_per_day as i64, now_ms()],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Removes a field (its use log stays, without values). Returns whether it existed.
    pub fn forget(&self, name: &str) -> Result<bool, EmbError> {
        Ok(self
            .con
            .execute("DELETE FROM fields WHERE name=?1", [name])
            .map_err(sq)?
            > 0)
    }

    fn policy_row(&self, name: &str) -> Result<Option<Sealed>, EmbError> {
        let row: Option<FieldRow> = self
            .con
            .query_row(
                "SELECT nonce, ct, allow, ask_first, max_per_day FROM fields WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(sq)?;
        let Some((nonce, ct, allow, ask, max)) = row else {
            return Ok(None);
        };
        let allow: Vec<String> = serde_json::from_str(&allow).map_err(|_| EmbError("store"))?;
        Ok(Some((
            nonce,
            ct,
            Policy {
                allow,
                ask_first: ask != 0,
                max_per_day: max.clamp(0, 1000) as u32,
            },
        )))
    }

    fn uses_since(&self, name: &str, since: i64) -> Result<u32, EmbError> {
        let n: i64 = self
            .con
            .query_row(
                "SELECT COUNT(*) FROM uses WHERE name=?1 AND at_ms>=?2 AND outcome='ok'",
                params![name, since],
                |r| r.get(0),
            )
            .map_err(sq)?;
        Ok(n as u32)
    }

    /// Fields without values: what a model may see.
    pub fn list(&self) -> Result<Vec<FieldInfo>, EmbError> {
        let names: Vec<String> = {
            let mut st = self
                .con
                .prepare("SELECT name FROM fields ORDER BY name")
                .map_err(sq)?;
            let v = st
                .query_map([], |r| r.get(0))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            v
        };
        let since = now_ms() - DAY_MS;
        names
            .into_iter()
            .map(|n| {
                let (_, _, policy) = self.policy_row(&n)?.ok_or(EmbError("store"))?;
                let uses_today = self.uses_since(&n, since)?;
                Ok(FieldInfo {
                    name: n,
                    policy,
                    uses_today,
                })
            })
            .collect()
    }

    /// Decides one handle for `target` without decrypting: `Ok(true)` ready, `Ok(false)` needs approval.
    fn decide(
        &self,
        name: &str,
        target: &str,
        now: i64,
    ) -> Result<(bool, Vec<u8>, Vec<u8>), EmbError> {
        let (nonce, ct, p) = self.policy_row(name)?.ok_or(EmbError("unknown_field"))?;
        // SECURITY: deny by default; only listed targets (NIST AC-3).
        if !allowed(&p.allow, target) {
            return Err(EmbError("not_allowed"));
        }
        if self.uses_since(name, now - DAY_MS)? >= p.max_per_day {
            return Err(EmbError("rate_limited"));
        }
        Ok((!p.ask_first, nonce, ct))
    }

    /// Which handles of `template` can be filled for `target` now (no values, safe for models).
    ///
    /// Errors: `bad_template`, `too_many_handles`, `bad_target`, `store`.
    pub fn check(&self, template: &str, target: &str) -> Result<TemplateCheck, EmbError> {
        if !valid_target(target, false) {
            return Err(EmbError("bad_target"));
        }
        let mut c = TemplateCheck::default();
        let now = now_ms();
        for h in handles(template)? {
            match self.decide(&h, target, now) {
                Ok((true, _, _)) => c.ready.push(h),
                Ok((false, _, _)) => c.needs_approval.push(h),
                Err(e) if e.0 == "store" => return Err(e),
                Err(e) => c.refused.push((h, e.0.to_string())),
            }
        }
        Ok(c)
    }

    /// Executor only: replaces every `{vault:name}` in `template` with its value for `target`. All or nothing: any
    /// refused handle refuses the whole template and nothing is returned. Every decision is logged without values.
    ///
    /// * `approved` - the person confirmed this fill (needed for `ask_first` fields).
    ///
    /// Errors: `bad_template`, `too_many_handles`, `bad_target`, `unknown_field`, `not_allowed`, `rate_limited`,
    /// `needs_approval`, `crypto` (tampered row or wrong key), `store`.
    pub fn fill(&self, template: &str, target: &str, approved: bool) -> Result<String, EmbError> {
        if !valid_target(target, false) {
            return Err(EmbError("bad_target"));
        }
        let names = handles(template)?;
        let now = now_ms();
        let mut values = Vec::with_capacity(names.len());
        for n in &names {
            let r = self.decide(n, target, now).and_then(|(ready, nonce, ct)| {
                if !ready && !approved {
                    return Err(EmbError("needs_approval"));
                }
                self.open_value(n, nonce, ct)
            });
            match r {
                Ok(v) => values.push(v),
                Err(e) => {
                    self.log(n, target, now, e.0)?;
                    return Err(e);
                }
            }
        }
        let mut out = String::with_capacity(template.len());
        let mut rest = template;
        for (n, v) in names.iter().zip(&values) {
            let tag = format!("{{vault:{n}}}");
            let i = rest.find(&tag).ok_or(EmbError("bad_template"))?;
            out.push_str(&rest[..i]);
            out.push_str(v);
            rest = &rest[i + tag.len()..];
        }
        out.push_str(rest);
        for n in &names {
            self.log(n, target, now, "ok")?;
        }
        Ok(out)
    }

    fn open_value(&self, name: &str, nonce: Vec<u8>, mut ct: Vec<u8>) -> Result<String, EmbError> {
        let nonce: [u8; NONCE_LEN] = nonce.try_into().map_err(|_| EmbError("crypto"))?;
        // SECURITY: GCM tag check; a tampered row, a moved row or a wrong key fails closed (CWE-353).
        let plain = self
            .key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(name.as_bytes()),
                &mut ct,
            )
            .map_err(|_| EmbError("crypto"))?;
        String::from_utf8(plain.to_vec()).map_err(|_| EmbError("crypto"))
    }

    fn log(&self, name: &str, target: &str, at: i64, outcome: &str) -> Result<(), EmbError> {
        // SECURITY: name, target, time and outcome only; never a value (CWE-532).
        self.con
            .execute(
                "INSERT INTO uses(name, target, at_ms, outcome) VALUES(?1,?2,?3,?4)",
                params![name, target, at, outcome],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Names of fields whose value (4 bytes or longer) appears in `text`, case-insensitively. Use it on model
    /// transcripts, logs and packs before they leave the machine: a non-empty result is a leak.
    pub fn leak_scan(&self, text: &str) -> Result<Vec<String>, EmbError> {
        let hay = text.to_lowercase();
        let rows: Vec<(String, Vec<u8>, Vec<u8>)> = {
            let mut st = self
                .con
                .prepare("SELECT name, nonce, ct FROM fields ORDER BY name")
                .map_err(sq)?;
            let v = st
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
                .map_err(sq)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(sq)?;
            v
        };
        let mut hits = Vec::new();
        for (name, nonce, ct) in rows {
            let v = self.open_value(&name, nonce, ct)?;
            if v.len() >= 4 && hay.contains(&v.to_lowercase()) {
                hits.push(name);
            }
        }
        Ok(hits)
    }

    /// The use log (no values), newest first, at most `limit` rows: (name, target, at_ms, outcome).
    pub fn uses(&self, limit: usize) -> Result<Vec<(String, String, i64, String)>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT name, target, at_ms, outcome FROM uses ORDER BY id DESC LIMIT ?1")
            .map_err(sq)?;
        let v = st
            .query_map([limit.min(10_000) as i64], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }
}
