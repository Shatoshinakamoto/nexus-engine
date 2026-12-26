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
//! - Values are encrypted with AES-256-GCM (FIPS 197 / SP 800-38D, `ring`) with a fresh 96-bit random nonce per
//!   write (CWE-311, CWE-312). The field name AND the field's rules (targets, ask-first, daily cap) are the
//!   associated data, so a ciphertext cannot be moved to another field, and rules changed in the file make the field
//!   unusable instead of wider (CWE-345, CWE-353, NIST SI-7). The rules are checked before anything relies on them.
//! - A field stored before the rules were sealed is refused (`rules_not_sealed`) until the person states its rules
//!   again ([`Vault::set_policy`]); nothing upgrades it by itself, because its rules may have been changed.
//! - The 256-bit key lives in its own owner-only file (0600 on Unix, owner-only ACL on Windows), separate from the
//!   database, so a copied database alone reveals nothing (NIST SC-12, SC-28). A key file that another account can read,
//!   change or owns is refused (`key_not_private`, CWE-732).
//! - Deny by default: a field resolves only for targets on its allow-list; `ask_first` fields need the person's
//!   approval for that use; a per-field daily cap limits a runaway agent (NIST AC-3, AC-6; CWE-862, CWE-770).
//! - All-or-nothing filling: one refused handle refuses the whole template, so no half-filled form leaks a subset.
//! - The use log records field name, target, time and outcome; never a value (CWE-532). It is not sealed: who can
//!   write the database can delete uses (the daily cap starts again). The seal proves that a row was written with the
//!   key, not that it is the newest one: an older row of a field, or an older copy of the file, can be put back with the
//!   value and the rules it had then. Keep the file owner-only; the program creates it that way.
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

/// First bytes of the associated data. A name never holds a NUL byte, so this can never equal the associated data of
/// a field from before the rules were sealed (the bare name).
const AAD_LABEL: &[u8] = b"nexus-embodb-vault-v2\0";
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

impl Policy {
    /// Whether these rules may be stored: 1..=32 valid targets and a daily cap of 1..=1000.
    fn valid(&self) -> bool {
        !self.allow.is_empty()
            && self.allow.len() <= MAX_ALLOW
            && self.allow.iter().all(|a| valid_target(a, true))
            && (1..=1000).contains(&self.max_per_day)
    }

    /// The associated data that ties a value to its field and to these rules.
    ///
    /// SECURITY: every part has its length in front, so two different rule sets can never give the same bytes
    /// (CWE-345). A changed, added or removed target, a cleared ask-first mark and a raised cap all change them.
    fn sealed_with(&self, name: &str) -> Vec<u8> {
        let mut a = AAD_LABEL.to_vec();
        let mut part = |b: &[u8]| {
            a.extend_from_slice(&(b.len() as u64).to_le_bytes());
            a.extend_from_slice(b);
        };
        part(name.as_bytes());
        part(&[u8::from(self.ask_first)]);
        part(&self.max_per_day.to_le_bytes());
        for t in &self.allow {
            part(t.as_bytes());
        }
        a
    }
}

/// A field as a model may see it: name and rules, never the value.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FieldInfo {
    pub name: String,
    /// The rules, or nothing when they cannot be trusted (see `problem`).
    pub policy: Option<Policy>,
    /// Successful uses in the last 24 hours.
    pub uses_today: u32,
    /// Why this field cannot be used: `rules_not_sealed` (stored by an older version) or `crypto` (the row was
    /// changed, or the key is another one).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub problem: Option<&'static str>,
}

/// Shown in place of a name that is no field name: such a row was not written by this program.
///
/// SECURITY: a model reads this list, so text that somebody wrote into the file must not reach it (CWE-74).
const NO_NAME: &str = "(unreadable name)";

/// What [`Vault::set_policy`] did, for the person to read: the rules before and after, never the value.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleChange {
    /// The rules before; nothing when they cannot be read.
    pub old: Option<Policy>,
    /// Whether the old rules were sealed with the key. If not, they are only what the file says and may have been
    /// changed.
    pub old_proven: bool,
    pub new: Policy,
    /// Protections of the old rules that the new ones give up: `ask_first`, `max_per_day`. `unreadable_rules` when the
    /// old rules cannot be read, so nobody can tell what the new ones give up.
    pub loosened: Vec<&'static str>,
    /// Whether the new rules were stored. False only when something is given up and the caller did not allow it.
    pub applied: bool,
}

/// What [`Vault::leak_scan`] found: names only, never values.
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct LeakScan {
    /// Fields whose value stands in the text.
    pub leaked: Vec<String>,
    /// Fields that could not be opened, so nobody knows whether their value stands in the text.
    pub unchecked: Vec<String>,
    /// Fields that were not looked for because their value is shorter than 4 bytes.
    pub too_short: Vec<String>,
}

/// What a template needs before it can be filled for one target (safe to show a model).
#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct TemplateCheck {
    /// Handles that resolve now.
    pub ready: Vec<String>,
    /// Handles that need the person's approval first.
    pub needs_approval: Vec<String>,
    /// Handles refused, with the reason code (`unknown_field`, `not_allowed`, `rate_limited`, `rules_not_sealed`,
    /// `crypto`).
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
/// Errors: `io`, `bad_key` (wrong length or no regular file), `key_not_private` (another account can read or change the
/// key file, or owns it), `entropy`.
pub fn load_or_create_key(dir: &Path) -> Result<[u8; 32], EmbError> {
    let path = dir.join(VAULT_KEY_FILE);
    if let Ok(m) = std::fs::symlink_metadata(&path) {
        // SECURITY: a regular 32-byte file only; never follow a link (CWE-59).
        if !m.file_type().is_file() || m.len() != 32 {
            return Err(EmbError("bad_key"));
        }
        // SECURITY: only a key that no other account can read or change is used, on Unix and on Windows. An open one may
        // have been copied or exchanged, so it is refused by name and not quietly closed (CWE-732, CWE-345, NIST SC-12).
        nexus_pq_sign::key_file::check_private(&path).map_err(|_| EmbError("key_not_private"))?;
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

/// The rules that the file states for a field, for the person to read; nothing when they are no rules at all.
///
/// SECURITY: only shown, never used. An entry that is no target could be a text that somebody wrote into the file, so it
/// is replaced (CWE-345, CWE-150).
fn shown_rules(row: &FieldRow) -> Option<Policy> {
    let mut p = stated_rules(row)?;
    p.allow.truncate(MAX_ALLOW);
    for t in p.allow.iter_mut().filter(|t| !valid_target(t, true)) {
        *t = "(no valid target)".into();
    }
    Some(p)
}

/// The protections of `old` that `new` gives up; see [`RuleChange::loosened`].
///
/// SECURITY: old rules that nobody can read count as given up, so the person has to say so (CWE-636).
fn loosened(old: Option<&Policy>, new: &Policy) -> Vec<&'static str> {
    let Some(o) = old else {
        return vec!["unreadable_rules"];
    };
    let mut l = Vec::new();
    if o.ask_first && !new.ask_first {
        l.push("ask_first");
    }
    if new.max_per_day > o.max_per_day {
        l.push("max_per_day");
    }
    l
}

/// The rules as the file states them, not proven yet; nothing when they cannot be read.
fn stated_rules((_, _, allow, ask, max): &FieldRow) -> Option<Policy> {
    serde_json::from_str::<Vec<String>>(allow)
        .ok()
        .zip(u32::try_from(*max).ok())
        .filter(|_| matches!(ask, 0 | 1))
        .map(|(allow, max_per_day)| Policy {
            allow,
            ask_first: *ask == 1,
            max_per_day,
        })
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
        if !policy.valid() {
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
                // SECURITY: name and rules are authenticated, so a ciphertext copied to another row and rules changed
                // in the file both fail to open (CWE-345, CWE-353).
                Aad::from(policy.sealed_with(name)),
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

    /// Gives a stored field new rules without typing its value again. This is also how a field from before the rules
    /// were sealed becomes usable: the person states its rules, the rules in the file are not taken over.
    ///
    /// For the person only (command line); no tool of the MCP server calls it.
    ///
    /// * `loosen` - the person agrees that the field no longer asks first, or may be used more often per day than
    ///   before. Without it such a change is not stored ([`RuleChange::applied`] is false), because both follow from
    ///   merely leaving an option out. The list of targets is always stated in full and needs no such word.
    ///
    /// Errors: `bad_policy`, `unknown_field`, `crypto` (the row was changed or the key is another one: store the
    /// field again with [`Vault::put`]), `entropy`, `store`.
    pub fn set_policy(
        &self,
        name: &str,
        policy: &Policy,
        loosen: bool,
    ) -> Result<RuleChange, EmbError> {
        if !policy.valid() {
            return Err(EmbError("bad_policy"));
        }
        let row = self.row(name)?.ok_or(EmbError("unknown_field"))?;
        let (value, old, old_proven) = match self.open_row(name, &row) {
            Ok((value, p)) => (value, Some(p), true),
            Err(EmbError("rules_not_sealed")) => {
                let value = self.open_value(name.as_bytes(), &row)?;
                (value, shown_rules(&row), false)
            }
            Err(e) => return Err(e),
        };
        let loosened = loosened(old.as_ref(), policy);
        // SECURITY: a protection never goes away because an option was forgotten (CWE-636, NIST AC-3).
        let applied = loosen || loosened.is_empty();
        if applied {
            self.put(name, &value, policy)?;
        }
        Ok(RuleChange {
            old,
            old_proven,
            new: policy.clone(),
            loosened,
            applied,
        })
    }

    /// [`Vault::put`] for the command line: a new value for a field that exists keeps the protections of
    /// [`Vault::set_policy`]. Nothing is stored when the field would stop asking first or could be used more often per
    /// day than before, unless `loosen` is true ([`RuleChange::applied`] is false then).
    ///
    /// Returns nothing when the field is new. Never carries a value.
    ///
    /// Errors: those of [`Vault::put`] and `store`.
    pub fn replace(
        &self,
        name: &str,
        value: &str,
        policy: &Policy,
        loosen: bool,
    ) -> Result<Option<RuleChange>, EmbError> {
        if !valid_name(name) {
            return Err(EmbError("bad_name"));
        }
        let (old, old_proven) = match self.row(name) {
            Ok(None) => {
                self.put(name, value, policy)?;
                return Ok(None);
            }
            Ok(Some(row)) => match self.open_row(name, &row) {
                Ok((_, p)) => (Some(p), true),
                Err(_) => (shown_rules(&row), false),
            },
            // The columns do not hold what this program writes; storing the field again is the way to repair it.
            Err(EmbError("crypto")) => (None, false),
            Err(e) => return Err(e),
        };
        let loosened = loosened(old.as_ref(), policy);
        // SECURITY: as in `set_policy` (CWE-636, NIST AC-3).
        let applied = loosen || loosened.is_empty();
        if applied {
            self.put(name, value, policy)?;
        }
        Ok(Some(RuleChange {
            old,
            old_proven,
            new: policy.clone(),
            loosened,
            applied,
        }))
    }

    /// The raw row of a field. Nothing in it may be trusted before [`Vault::open_row`].
    ///
    /// Errors: `crypto` for a row whose columns do not hold what this program writes, so that one such row counts as a
    /// changed field and does not hide the others; `store` for the database itself.
    fn row(&self, name: &str) -> Result<Option<FieldRow>, EmbError> {
        self.con
            .query_row(
                "SELECT nonce, ct, allow, ask_first, max_per_day FROM fields WHERE name=?1",
                [name],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()
            .map_err(|e| match e {
                rusqlite::Error::InvalidColumnType(..)
                | rusqlite::Error::FromSqlConversionFailure(..)
                | rusqlite::Error::IntegralValueOutOfRange(..)
                | rusqlite::Error::Utf8Error(..) => EmbError("crypto"),
                e => sq(e),
            })
    }

    /// The names of all rows in order; nothing for a row whose name is no field name.
    fn names(&self) -> Result<Vec<Option<String>>, EmbError> {
        let mut st = self
            .con
            .prepare("SELECT name FROM fields ORDER BY name")
            .map_err(sq)?;
        let v = st
            .query_map([], |r| {
                Ok(r.get_ref(0)?
                    .as_str()
                    .ok()
                    .filter(|n| valid_name(n))
                    .map(str::to_string))
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Opens a row: the value and the rules it was sealed with.
    ///
    /// SECURITY: the only way to a field's rules. Who can write the database but does not have the key cannot widen
    /// them: the tag no longer fits (CWE-345, CWE-353, NIST SI-7).
    ///
    /// Errors: `rules_not_sealed` (stored before the rules were part of the seal), `crypto` (value, name or rules
    /// changed, or another key).
    fn open_row(&self, name: &str, row: &FieldRow) -> Result<(String, Policy), EmbError> {
        // Rules that cannot be read are changed rules, not a broken database: the other fields stay usable.
        if let Some(p) = stated_rules(row) {
            if let Ok(value) = self.open_value(&p.sealed_with(name), row) {
                return Ok((value, p));
            }
        }
        // The bare name as associated data: a field from an older version. Its value is whole, its rules may not be.
        if self.open_value(name.as_bytes(), row).is_ok() {
            return Err(EmbError("rules_not_sealed"));
        }
        Err(EmbError("crypto"))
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

    /// Fields without values: what a model may see. A row that cannot be read is listed with its problem and does not
    /// hide the others.
    pub fn list(&self) -> Result<Vec<FieldInfo>, EmbError> {
        let since = now_ms() - DAY_MS;
        self.names()?
            .into_iter()
            .map(|n| {
                let Some(n) = n else {
                    return Ok(FieldInfo {
                        name: NO_NAME.into(),
                        policy: None,
                        uses_today: 0,
                        problem: Some("crypto"),
                    });
                };
                let uses_today = self.uses_since(&n, since)?;
                let opened = self
                    .row(&n)
                    .and_then(|r| self.open_row(&n, &r.ok_or(EmbError("store"))?));
                // SECURITY: rules that were not proven are never shown as if they held (CWE-345).
                let (policy, problem) = match opened {
                    Ok((_, p)) => (Some(p), None),
                    Err(EmbError("store")) => return Err(EmbError("store")),
                    Err(e) => (None, Some(e.0)),
                };
                Ok(FieldInfo {
                    name: n,
                    policy,
                    uses_today,
                    problem,
                })
            })
            .collect()
    }

    /// Decides one handle for `target`: `(true, value)` ready, `(false, value)` needs approval first.
    ///
    /// The value is opened here because opening it is what proves the rules; the caller drops it unless the fill
    /// is allowed.
    fn decide(&self, name: &str, target: &str, now: i64) -> Result<(bool, String), EmbError> {
        let row = self.row(name)?.ok_or(EmbError("unknown_field"))?;
        let (value, p) = self.open_row(name, &row)?;
        // SECURITY: deny by default; only listed targets (NIST AC-3).
        if !allowed(&p.allow, target) {
            return Err(EmbError("not_allowed"));
        }
        if self.uses_since(name, now - DAY_MS)? >= p.max_per_day {
            return Err(EmbError("rate_limited"));
        }
        Ok((!p.ask_first, value))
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
                Ok((true, _)) => c.ready.push(h),
                Ok((false, _)) => c.needs_approval.push(h),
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
    /// `needs_approval`, `rules_not_sealed` (stored by an older version), `crypto` (changed row or rules, or wrong
    /// key), `store`.
    pub fn fill(&self, template: &str, target: &str, approved: bool) -> Result<String, EmbError> {
        if !valid_target(target, false) {
            return Err(EmbError("bad_target"));
        }
        let names = handles(template)?;
        let now = now_ms();
        let mut values = Vec::with_capacity(names.len());
        for n in &names {
            let r = self.decide(n, target, now).and_then(|(ready, value)| {
                if !ready && !approved {
                    return Err(EmbError("needs_approval"));
                }
                Ok(value)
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

    /// Opens the value of `row` with the associated data `aad`. Error: `crypto`.
    fn open_value(&self, aad: &[u8], row: &FieldRow) -> Result<String, EmbError> {
        let nonce: [u8; NONCE_LEN] = row
            .0
            .as_slice()
            .try_into()
            .map_err(|_| EmbError("crypto"))?;
        let mut ct = row.1.clone();
        // SECURITY: GCM tag check; a tampered row, a moved row or a wrong key fails closed (CWE-353).
        let plain = self
            .key
            .open_in_place(Nonce::assume_unique_for_key(nonce), Aad::from(aad), &mut ct)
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

    /// Looks for the values (4 bytes or longer) of all fields in `text`, case-insensitively. Use it on model
    /// transcripts, logs and packs before they leave the machine: a name in `leaked` is a leak. Shorter values stand in
    /// too many harmless texts; their fields are named in `too_short`.
    ///
    /// SECURITY: a field that cannot be opened is named in `unchecked` and does not stop the search for the others. The
    /// caller must not call such a text clean.
    pub fn leak_scan(&self, text: &str) -> Result<LeakScan, EmbError> {
        let hay = text.to_lowercase();
        let mut found = LeakScan::default();
        for name in self.names()? {
            let Some(name) = name else {
                found.unchecked.push(NO_NAME.into());
                continue;
            };
            let value = self.row(&name).and_then(|r| {
                let row = r.ok_or(EmbError("store"))?;
                match self.open_row(&name, &row) {
                    // A field of an older version is scanned for too: here only the value matters, not its rules.
                    Err(EmbError("rules_not_sealed")) => self.open_value(name.as_bytes(), &row),
                    r => r.map(|(value, _)| value),
                }
            });
            match value {
                Ok(v) if v.len() < 4 => found.too_short.push(name),
                Ok(v) if hay.contains(&v.to_lowercase()) => found.leaked.push(name),
                Ok(_) => {}
                Err(EmbError("store")) => return Err(EmbError("store")),
                Err(_) => found.unchecked.push(name),
            }
        }
        Ok(found)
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
