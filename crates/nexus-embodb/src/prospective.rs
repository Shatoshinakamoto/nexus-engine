//! File: crates/nexus-embodb/src/prospective.rs
//!
//! Purpose: EMB-19 prospective memory (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! "When X happens, create task Y" stored as Ed25519-signed, rate-limited event-condition triggers over events NEXUS
//! observes (`atlas_state`, `sound`, `file`, `task_done`, `time`). Firing verifies the trigger's Ed25519 signature,
//! trust allow-list, expiry and cooldown rate limit, then adds a pending task into [`Ledger`] — triggers NEVER execute
//! actions silently outside the task ledger.
//!
//! Inputs: [`SignedTrigger`] signed by a trusted key (`load_or_create_key`), runtime events `(event_kind, key, now)`.
//! Outputs: stored trigger list, created [`Ledger`] task ids on match, rate-limited trigger ids when suppressed.
//!
//! Security controls:
//! - Authenticity & non-tampering (NIST SI-7, CWE-345): Ed25519 signature verified BOTH on registration against
//!   trusted keys AND again upon every event firing before creating a ledger task.
//! - Rate limit & expiry (CWE-770): enforces `min_interval_ms >= 1_000`, optional `max_fires`, and `expires_ms`,
//!   preventing trigger storms or expired triggers from flooding the ledger.
//! - Least privilege (OWASP LLM06): firing only enqueues a task in `Ledger`; it never invokes shell or effectors.
//! - Allow-listed event kinds & parameterised SQL (CWE-20, CWE-89).
//!
//! Dependencies: rusqlite, ring, serde, serde_json, hex, crate::{store, pack, ledger}.

use std::path::Path;

use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};

use crate::ledger::Ledger;
use crate::pack::public_key_hex;
use crate::store::{now_ms, open_db, open_memory, printable, sq, EmbError};

/// `meta.kind` of a prospective memory trigger database.
pub const KIND: &str = "nexus-embodb-prospective-v1";
/// Allowed event sources a trigger may watch (CWE-20).
pub const EVENT_KINDS: &[&str] = &["atlas_state", "sound", "file", "task_done", "time"];
/// Minimum cooldown enforced between consecutive firings (1 second).
pub const MIN_INTERVAL_MS: i64 = 1_000;
const MAX_TRIGGERS: i64 = 1_000;

const SCHEMA: &str = "
CREATE TABLE triggers(
  name TEXT PRIMARY KEY,
  event_kind TEXT NOT NULL,
  match_pattern TEXT NOT NULL,
  task_title TEXT NOT NULL,
  task_check TEXT,
  task_max_tries INTEGER NOT NULL,
  min_interval_ms INTEGER NOT NULL,
  max_fires INTEGER,
  expires_ms INTEGER,
  enabled INTEGER NOT NULL DEFAULT 1,
  last_fired_ms INTEGER NOT NULL DEFAULT 0,
  fire_count INTEGER NOT NULL DEFAULT 0,
  public_key TEXT NOT NULL,
  signature TEXT NOT NULL,
  body_json TEXT NOT NULL,
  created_ms INTEGER NOT NULL
);
CREATE INDEX triggers_kind ON triggers(event_kind, enabled);
";

/// Signed payload describing when a trigger fires and what ledger task it creates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriggerSpec {
    pub name: String,
    pub event_kind: String,
    /// Prefix, exact pattern, or `*` wildcard segment for the event key.
    pub match_pattern: String,
    pub task_title: String,
    pub task_check: Option<String>,
    pub task_max_tries: i64,
    pub min_interval_ms: i64,
    pub max_fires: Option<i64>,
    pub expires_ms: Option<i64>,
}

/// Ed25519-signed envelope around [`TriggerSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTrigger {
    pub body_json: String,
    pub public_key: String,
    pub signature: String,
}

/// Stored trigger view safe for listing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TriggerRecord {
    pub spec: TriggerSpec,
    pub enabled: bool,
    pub last_fired_ms: i64,
    pub fire_count: i64,
    pub public_key: String,
}

/// Outcome of feeding one observed event into [`ProspectiveMemory::evaluate_event`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct TriggerEvalOutcome {
    pub fired: Vec<(String, i64)>,
    pub rate_limited: Vec<String>,
    pub skipped_expired: Vec<String>,
}

fn check_name(s: &str) -> Result<(), EmbError> {
    let ok = !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_trigger"))
    }
}

fn validate_spec(spec: &TriggerSpec) -> Result<(), EmbError> {
    check_name(&spec.name)?;
    if !EVENT_KINDS.contains(&spec.event_kind.as_str()) {
        return Err(EmbError("bad_event_kind"));
    }
    if !printable(&spec.match_pattern, 256) || !printable(&spec.task_title, 256) {
        return Err(EmbError("bad_trigger"));
    }
    if spec
        .task_check
        .as_deref()
        .is_some_and(|c| !printable(c, 512))
    {
        return Err(EmbError("bad_trigger"));
    }
    if !(1..=20).contains(&spec.task_max_tries) || spec.min_interval_ms < MIN_INTERVAL_MS {
        return Err(EmbError("bad_trigger"));
    }
    if spec.max_fires.is_some_and(|m| m <= 0) {
        return Err(EmbError("bad_trigger"));
    }
    Ok(())
}

/// Signs a [`TriggerSpec`] with an Ed25519 key pair.
pub fn sign_trigger(key: &Ed25519KeyPair, spec: &TriggerSpec) -> Result<SignedTrigger, EmbError> {
    validate_spec(spec)?;
    let body_json = serde_json::to_string(spec).map_err(|_| EmbError("store"))?;
    let sig = hex::encode(key.sign(body_json.as_bytes()).as_ref());
    Ok(SignedTrigger {
        body_json,
        public_key: public_key_hex(key),
        signature: sig,
    })
}

fn verify_signed(
    t: &SignedTrigger,
    trusted_keys: &[String],
    own_key: Option<&str>,
) -> Result<TriggerSpec, EmbError> {
    let pub_low = t.public_key.to_ascii_lowercase();
    let trusted = own_key.is_some_and(|o| o.eq_ignore_ascii_case(&pub_low))
        || trusted_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&pub_low));
    if !trusted {
        return Err(EmbError("untrusted_publisher"));
    }
    let pk = hex::decode(&t.public_key).map_err(|_| EmbError("bad_signature"))?;
    let sig = hex::decode(&t.signature).map_err(|_| EmbError("bad_signature"))?;
    UnparsedPublicKey::new(&ED25519, &pk)
        .verify(t.body_json.as_bytes(), &sig)
        .map_err(|_| EmbError("bad_signature"))?;
    let spec: TriggerSpec =
        serde_json::from_str(&t.body_json).map_err(|_| EmbError("bad_trigger"))?;
    validate_spec(&spec)?;
    Ok(spec)
}

fn pattern_matches(pattern: &str, event_key: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix('*') {
        return event_key.starts_with(prefix);
    }
    if let Some(suffix) = pattern.strip_prefix('*') {
        return event_key.ends_with(suffix);
    }
    pattern == event_key
}

/// Persistent store of signed, rate-limited prospective triggers.
pub struct ProspectiveMemory {
    con: Connection,
}

impl ProspectiveMemory {
    /// Opens or creates a triggers database (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// Creates an in-memory triggers store.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Registers a signed trigger after verifying its signature and trust allow-list.
    pub fn register(
        &self,
        signed: &SignedTrigger,
        trusted_keys: &[String],
        own_key: Option<&str>,
    ) -> Result<(), EmbError> {
        let spec = verify_signed(signed, trusted_keys, own_key)?;
        let n: i64 = self
            .con
            .query_row("SELECT COUNT(*) FROM triggers", [], |r| r.get(0))
            .map_err(sq)?;
        let exists: bool = self
            .con
            .query_row(
                "SELECT COUNT(*) FROM triggers WHERE name=?1",
                [&spec.name],
                |r| r.get::<_, i64>(0),
            )
            .map_err(sq)?
            > 0;
        if !exists && n >= MAX_TRIGGERS {
            return Err(EmbError("too_many_triggers"));
        }
        self.con
            .execute(
                "INSERT OR REPLACE INTO triggers(
                   name, event_kind, match_pattern, task_title, task_check, task_max_tries,
                   min_interval_ms, max_fires, expires_ms, enabled, last_fired_ms, fire_count,
                   public_key, signature, body_json, created_ms
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,1,0,0,?10,?11,?12,?13)",
                params![
                    spec.name,
                    spec.event_kind,
                    spec.match_pattern,
                    spec.task_title,
                    spec.task_check,
                    spec.task_max_tries,
                    spec.min_interval_ms,
                    spec.max_fires,
                    spec.expires_ms,
                    signed.public_key.to_ascii_lowercase(),
                    signed.signature,
                    signed.body_json,
                    now_ms(),
                ],
            )
            .map_err(sq)?;
        Ok(())
    }

    /// Lists all registered triggers, sorted by name.
    pub fn list(&self) -> Result<Vec<TriggerRecord>, EmbError> {
        let mut st = self
            .con
            .prepare(
                "SELECT body_json, enabled, last_fired_ms, fire_count, public_key
                 FROM triggers ORDER BY name",
            )
            .map_err(sq)?;
        let rows = st
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)? != 0,
                    r.get::<_, i64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, String>(4)?,
                ))
            })
            .map_err(sq)?;
        let mut out = Vec::new();
        for row in rows {
            let (body, enabled, last, fires, pk) = row.map_err(sq)?;
            let spec: TriggerSpec = serde_json::from_str(&body).map_err(|_| EmbError("store"))?;
            out.push(TriggerRecord {
                spec,
                enabled,
                last_fired_ms: last,
                fire_count: fires,
                public_key: pk,
            });
        }
        Ok(out)
    }

    /// Revokes (deletes) a trigger by name.
    pub fn revoke(&self, name: &str) -> Result<bool, EmbError> {
        check_name(name)?;
        Ok(self
            .con
            .execute("DELETE FROM triggers WHERE name=?1", [name])
            .map_err(sq)?
            > 0)
    }

    /// Feeds one observed event `(event_kind, event_key)` at `now`, re-verifies every matching
    /// trigger's Ed25519 signature, enforces expiry & rate limits, and enqueues matching tasks in `ledger`.
    pub fn evaluate_event(
        &self,
        event_kind: &str,
        event_key: &str,
        now: i64,
        trusted_keys: &[String],
        own_key: Option<&str>,
        ledger: &Ledger,
    ) -> Result<TriggerEvalOutcome, EmbError> {
        if !EVENT_KINDS.contains(&event_kind) || !printable(event_key, 256) {
            return Err(EmbError("bad_event"));
        }
        let mut st = self
            .con
            .prepare(
                "SELECT name, body_json, public_key, signature, last_fired_ms, fire_count
                 FROM triggers WHERE enabled=1 AND event_kind=?1 ORDER BY name",
            )
            .map_err(sq)?;
        let candidates: Vec<(String, String, String, String, i64, i64)> = st
            .query_map([event_kind], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            })
            .map_err(sq)?
            .collect::<Result<_, _>>()
            .map_err(sq)?;
        let mut out = TriggerEvalOutcome::default();
        for (name, body_json, pk, sig, last_ms, fire_count) in candidates {
            let signed = SignedTrigger {
                body_json,
                public_key: pk,
                signature: sig,
            };
            let Ok(spec) = verify_signed(&signed, trusted_keys, own_key) else {
                // Signature tampered in SQLite or publisher key untrusted: refuse silently.
                continue;
            };
            if !pattern_matches(&spec.match_pattern, event_key) {
                continue;
            }
            if spec.expires_ms.is_some_and(|exp| now >= exp) {
                out.skipped_expired.push(name);
                continue;
            }
            if spec.max_fires.is_some_and(|max| fire_count >= max) {
                out.rate_limited.push(name);
                continue;
            }
            if last_ms > 0 && now.saturating_sub(last_ms) < spec.min_interval_ms {
                out.rate_limited.push(name);
                continue;
            }
            let task_id = ledger.add(
                None,
                &spec.task_title,
                spec.task_check.as_deref(),
                spec.task_max_tries,
            )?;
            self.con
                .execute(
                    "UPDATE triggers SET last_fired_ms=?2, fire_count=fire_count+1 WHERE name=?1",
                    params![name, now],
                )
                .map_err(sq)?;
            out.fired.push((name, task_id));
        }
        Ok(out)
    }
}
