//! File: crates/nexus-embodb/src/receipts.rs
//!
//! Purpose: EMB-23 signed action receipts + daily digest (docs/roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md §8–9).
//! Every real-world action appends an Ed25519-signed receipt linked into a per-log SHA-256 hash chain (`prev` ->
//! `chain_hash`), and summarizes each day's actions with an Ed25519-signed RFC 6962 Merkle root covering every
//! receipt recorded on that date.
//!
//! Inputs: Ed25519 signing key (`crate::pack::load_or_create_key`), day (`YYYY-MM-DD`), effector, action, target,
//! outcome, optional task id and output SHA-256.
//! Outputs: verified [`Receipt`] rows and signed [`DailyDigest`] covering every receipt for a day.
//!
//! Security controls:
//! - Integrity & non-repudiation (NIST AU-9, AU-10, SI-7, CWE-345): every receipt is signed over its canonical
//!   body and hash-chained to the prior receipt (`verify_chain`); every daily digest builds an RFC 6962 Merkle root
//!   across every receipt of that day (`merkle_root`) so neither middle deletion nor silent edits pass verification.
//! - Secret minimization (CWE-532): refuses strings containing `{vault:` handles missing closure or long control
//!   payloads; stores digest hashes (`artifact_sha256`), never raw form/file secrets.
//! - Parameterised SQL (CWE-89) inside 0600 symlink-refusing SQLite files (`open_db`).
//!
//! Dependencies: rusqlite, ring, sha2, hex, serde, serde_json, crate::{store, pack}.

use std::path::Path;

use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};

use crate::pack::{merkle_root, public_key_hex};
use crate::store::{now_ms, open_db, open_memory, printable, sha256_hex, sq, EmbError};

/// `meta.kind` of a receipts database.
pub const KIND: &str = "nexus-embodb-receipts-v1";
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

const SCHEMA: &str = "
CREATE TABLE receipts(
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  day TEXT NOT NULL,
  task_id INTEGER,
  effector TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  outcome TEXT NOT NULL,
  artifact_sha256 TEXT,
  at_ms INTEGER NOT NULL,
  prev_hash TEXT NOT NULL,
  receipt_hash TEXT NOT NULL,
  public_key TEXT NOT NULL,
  signature TEXT NOT NULL
);
CREATE INDEX receipts_day ON receipts(day, seq);
CREATE TABLE daily_digests(
  day TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  merkle_root TEXT NOT NULL,
  public_key TEXT NOT NULL,
  signature TEXT NOT NULL,
  created_ms INTEGER NOT NULL
);
";

#[derive(Serialize)]
struct ReceiptBody<'a> {
    day: &'a str,
    task_id: Option<i64>,
    effector: &'a str,
    action: &'a str,
    target: &'a str,
    outcome: &'a str,
    artifact_sha256: Option<&'a str>,
    at_ms: i64,
    prev_hash: &'a str,
}

#[derive(Serialize, Deserialize)]
struct DigestBody {
    day: String,
    count: usize,
    merkle_root: String,
}

/// One signed, hash-chained action receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub seq: i64,
    pub day: String,
    pub task_id: Option<i64>,
    pub effector: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub artifact_sha256: Option<String>,
    pub at_ms: i64,
    pub prev_hash: String,
    pub receipt_hash: String,
    pub public_key: String,
    pub signature: String,
}

/// Signed RFC 6962 Merkle summary covering all receipts of one UTC/local calendar day.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DailyDigest {
    pub day: String,
    pub count: usize,
    pub merkle_root: String,
    pub public_key: String,
    pub signature: String,
    pub created_ms: i64,
}

fn check_day(day: &str) -> Result<(), EmbError> {
    let b = day.as_bytes();
    let ok = b.len() == 10
        && b[4] == b'-'
        && b[7] == b'-'
        && b[..4].iter().all(|c| c.is_ascii_digit())
        && b[5..7].iter().all(|c| c.is_ascii_digit())
        && b[8..10].iter().all(|c| c.is_ascii_digit());
    if ok {
        Ok(())
    } else {
        Err(EmbError("bad_day"))
    }
}

fn check_tok(s: &str, max: usize, code: &'static str) -> Result<(), EmbError> {
    let ok = !s.is_empty()
        && s.len() <= max
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "._:-/".contains(c));
    if ok {
        Ok(())
    } else {
        Err(EmbError(code))
    }
}

fn hash_body(body: &ReceiptBody<'_>) -> Result<(String, Vec<u8>), EmbError> {
    let json = serde_json::to_vec(body).map_err(|_| EmbError("store"))?;
    Ok((sha256_hex(&json), json))
}

fn verify_sig(pub_hex: &str, msg: &[u8], sig_hex: &str) -> bool {
    let Ok(pk) = hex::decode(pub_hex) else {
        return false;
    };
    let Ok(sig) = hex::decode(sig_hex) else {
        return false;
    };
    UnparsedPublicKey::new(&ED25519, &pk)
        .verify(msg, &sig)
        .is_ok()
}

/// Persistent signed action receipt store and daily digest generator.
pub struct ReceiptLog {
    con: Connection,
}

impl ReceiptLog {
    /// Opens or creates a receipts database (0600, symlinks refused).
    pub fn open(path: impl AsRef<Path>) -> Result<Self, EmbError> {
        Ok(Self {
            con: open_db(path.as_ref(), KIND, SCHEMA)?,
        })
    }

    /// Creates an in-memory receipts database.
    pub fn memory() -> Result<Self, EmbError> {
        Ok(Self {
            con: open_memory(KIND, SCHEMA)?,
        })
    }

    /// Appends a signed, hash-chained receipt for an executed action.
    #[allow(clippy::too_many_arguments)]
    pub fn record(
        &self,
        key: &Ed25519KeyPair,
        day: &str,
        task_id: Option<i64>,
        effector: &str,
        action: &str,
        target: &str,
        outcome: &str,
        artifact_sha256: Option<&str>,
    ) -> Result<Receipt, EmbError> {
        check_day(day)?;
        check_tok(effector, 32, "bad_effector")?;
        check_tok(action, 64, "bad_action")?;
        check_tok(outcome, 32, "bad_outcome")?;
        if !printable(target, 512) {
            return Err(EmbError("bad_target"));
        }
        if let Some(h) = artifact_sha256 {
            if h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(EmbError("bad_sha256"));
            }
        }
        let at_ms = now_ms();
        let prev_hash: String = self
            .con
            .query_row(
                "SELECT receipt_hash FROM receipts ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(sq)?
            .unwrap_or_else(|| GENESIS.to_string());
        let body = ReceiptBody {
            day,
            task_id,
            effector,
            action,
            target,
            outcome,
            artifact_sha256,
            at_ms,
            prev_hash: &prev_hash,
        };
        let (receipt_hash, canonical) = hash_body(&body)?;
        let sig = hex::encode(key.sign(&canonical).as_ref());
        let pub_hex = public_key_hex(key);
        self.con
            .execute(
                "INSERT INTO receipts(
                   day, task_id, effector, action, target, outcome, artifact_sha256,
                   at_ms, prev_hash, receipt_hash, public_key, signature
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)",
                params![
                    day,
                    task_id,
                    effector,
                    action,
                    target,
                    outcome,
                    artifact_sha256,
                    at_ms,
                    prev_hash,
                    receipt_hash,
                    pub_hex,
                    sig
                ],
            )
            .map_err(sq)?;
        let seq = self.con.last_insert_rowid();
        Ok(Receipt {
            seq,
            day: day.into(),
            task_id,
            effector: effector.into(),
            action: action.into(),
            target: target.into(),
            outcome: outcome.into(),
            artifact_sha256: artifact_sha256.map(Into::into),
            at_ms,
            prev_hash,
            receipt_hash,
            public_key: pub_hex,
            signature: sig,
        })
    }

    /// Lists all receipts recorded on `day`, or for one `task_id` when `day` is None.
    pub fn list_day(&self, day: &str) -> Result<Vec<Receipt>, EmbError> {
        check_day(day)?;
        self.fetch("WHERE day=?1 ORDER BY seq", params![day])
    }

    /// Lists all receipts attached to `task_id`, oldest first.
    pub fn list_for_task(&self, task_id: i64) -> Result<Vec<Receipt>, EmbError> {
        self.fetch("WHERE task_id=?1 ORDER BY seq", params![task_id])
    }

    fn fetch<P: rusqlite::Params>(
        &self,
        clause: &'static str,
        p: P,
    ) -> Result<Vec<Receipt>, EmbError> {
        let mut st = self
            .con
            // SECURITY: `clause` is a &'static str from this file; values are bound (CWE-89).
            .prepare(&format!(
                "SELECT seq, day, task_id, effector, action, target, outcome, artifact_sha256,
                        at_ms, prev_hash, receipt_hash, public_key, signature
                 FROM receipts {clause}"
            ))
            .map_err(sq)?;
        let v = st
            .query_map(p, |r| {
                Ok(Receipt {
                    seq: r.get(0)?,
                    day: r.get(1)?,
                    task_id: r.get(2)?,
                    effector: r.get(3)?,
                    action: r.get(4)?,
                    target: r.get(5)?,
                    outcome: r.get(6)?,
                    artifact_sha256: r.get(7)?,
                    at_ms: r.get(8)?,
                    prev_hash: r.get(9)?,
                    receipt_hash: r.get(10)?,
                    public_key: r.get(11)?,
                    signature: r.get(12)?,
                })
            })
            .map_err(sq)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(sq)?;
        Ok(v)
    }

    /// Verifies BOTH the SHA-256 hash chain AND every row's Ed25519 signature across the entire log.
    /// Returns the number of verified receipts, or `chain_broken` / `bad_signature`.
    pub fn verify_all(&self) -> Result<usize, EmbError> {
        let all = self.fetch("ORDER BY seq", [])?;
        let mut prev = GENESIS.to_string();
        for r in &all {
            if r.prev_hash != prev {
                return Err(EmbError("chain_broken"));
            }
            let body = ReceiptBody {
                day: &r.day,
                task_id: r.task_id,
                effector: &r.effector,
                action: &r.action,
                target: &r.target,
                outcome: &r.outcome,
                artifact_sha256: r.artifact_sha256.as_deref(),
                at_ms: r.at_ms,
                prev_hash: &r.prev_hash,
            };
            let (hash, canonical) = hash_body(&body)?;
            if hash != r.receipt_hash {
                return Err(EmbError("chain_broken"));
            }
            if !verify_sig(&r.public_key, &canonical, &r.signature) {
                return Err(EmbError("bad_signature"));
            }
            prev = r.receipt_hash.clone();
        }
        Ok(all.len())
    }

    /// Computes and signs the RFC 6962 daily digest covering EVERY receipt recorded on `day`.
    pub fn build_daily_digest(
        &self,
        key: &Ed25519KeyPair,
        day: &str,
    ) -> Result<DailyDigest, EmbError> {
        check_day(day)?;
        let day_receipts = self.list_day(day)?;
        let mut leaves: Vec<(String, [u8; 32])> = Vec::with_capacity(day_receipts.len());
        for r in &day_receipts {
            let bytes = hex::decode(&r.receipt_hash).map_err(|_| EmbError("store"))?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| EmbError("store"))?;
            leaves.push((r.seq.to_string(), arr));
        }
        let root = hex::encode(merkle_root(&leaves));
        let body = DigestBody {
            day: day.into(),
            count: day_receipts.len(),
            merkle_root: root.clone(),
        };
        let canonical = serde_json::to_vec(&body).map_err(|_| EmbError("store"))?;
        let sig = hex::encode(key.sign(&canonical).as_ref());
        let pub_hex = public_key_hex(key);
        let created_ms = now_ms();
        self.con
            .execute(
                "INSERT OR REPLACE INTO daily_digests(day, count, merkle_root, public_key, signature, created_ms)
                 VALUES(?1,?2,?3,?4,?5,?6)",
                params![day, day_receipts.len() as i64, root, pub_hex, sig, created_ms],
            )
            .map_err(sq)?;
        Ok(DailyDigest {
            day: day.into(),
            count: day_receipts.len(),
            merkle_root: root,
            public_key: pub_hex,
            signature: sig,
            created_ms,
        })
    }

    /// Re-verifies a daily digest signature AND confirms its Merkle root covers every receipt on `day`.
    pub fn verify_daily_digest(&self, digest: &DailyDigest) -> Result<bool, EmbError> {
        check_day(&digest.day)?;
        let body = DigestBody {
            day: digest.day.clone(),
            count: digest.count,
            merkle_root: digest.merkle_root.clone(),
        };
        let canonical = serde_json::to_vec(&body).map_err(|_| EmbError("store"))?;
        if !verify_sig(&digest.public_key, &canonical, &digest.signature) {
            return Ok(false);
        }
        let day_receipts = self.list_day(&digest.day)?;
        if day_receipts.len() != digest.count {
            return Ok(false);
        }
        let mut leaves = Vec::with_capacity(day_receipts.len());
        for r in &day_receipts {
            let Ok(bytes) = hex::decode(&r.receipt_hash) else {
                return Ok(false);
            };
            let Ok(arr) = <[u8; 32]>::try_from(bytes) else {
                return Ok(false);
            };
            leaves.push((r.seq.to_string(), arr));
        }
        Ok(hex::encode(merkle_root(&leaves)) == digest.merkle_root)
    }
}
