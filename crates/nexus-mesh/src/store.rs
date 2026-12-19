//! File: crates/nexus-mesh/src/store.rs
//!
//! Purpose: the SQLite **mesh store** of one node. It keeps:
//! - dataset rows and knowledge claims, each sealed with its namespace key (`CAP-203`), content
//!   addressed, carrying `origin_peer`, the origin's signature and the batch they arrived in;
//! - 256 Merkle buckets per namespace for delta sync (`CAP-205` for claims, `CAP-204` rows);
//!   merging is a grow-only set union, so it is commutative, associative and idempotent;
//! - conflict links when two claims give the same subject + predicate different objects
//!   (`CAP-222`), found through keyed blind indexes so subjects are not stored in plaintext;
//! - skills and their micro-cells with a mounted flag and the local quarantine verdict;
//! - tombstones (`CAP-210`), purge records (`CAP-237`), peer reputation (`CAP-221`), honey
//!   tokens (`CAP-233`), task claims (`CAP-239`) and the hash-chained `mesh_audit_log` (`CAP-232`).
//!
//! Every import runs in one SQLite transaction: any failure rolls the whole delta back
//! (crash-safe, `CAP-1203`).
//!
//! Trust boundary: [`WireItem`]s, capsules, tombstones and claims from peers are untrusted.
//!
//! Security controls: parameterised SQL only (CWE-89); AES-256-GCM at rest (SC-28); origin
//! signatures checked on every item (SC-8, CWE-345); sender must be in the namespace allow-list
//! and above the trust floor (AC-3, AC-4); revoked origins refused (IA-5); rows re-checked by the
//! scrubber on ingress (secrets from a peer are quarantined, SI-3); bounded delta sizes and BFS
//! depth (CWE-400); audit table protected by triggers against UPDATE / DELETE and chained with
//! SHA-256 (AU-9, AU-10); errors are fixed codes (CWE-209).
//!
//! Dependencies: rusqlite, ring, serde_json.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

use crate::config::MeshConfig;
use crate::identity::{self, MeshIdentity, Purpose};
use crate::namespace::Keyring;
use crate::scrubber::{self, GeneralizedRecord, ItemKind, Policy};
use crate::skill::Capsule;
use crate::{parse_hex, MeshError, Result};

/// A knowledge-graph claim (`SEG 4` engram fact).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    /// Subject entity.
    pub subject: String,
    /// Predicate.
    pub predicate: String,
    /// Object value.
    pub object: String,
    /// Start of validity.
    #[serde(default)]
    pub valid_from_ms: u64,
    /// Tags.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Item kind on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemType {
    /// Dataset row ([`GeneralizedRecord`]).
    Row,
    /// Knowledge claim ([`Claim`]).
    Claim,
}

/// One synced item: still sealed with the namespace key, signed by its origin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireItem {
    /// Row or claim.
    pub kind: ItemType,
    /// Content id (hex SHA-256 of namespace + canonical plaintext).
    pub id: String,
    /// Namespace.
    pub namespace: String,
    /// Origin node public key (hex).
    pub origin: String,
    /// Origin signature over (kind, id, namespace) (hex).
    pub origin_sig: String,
    /// Tags (plaintext, used for subscriptions).
    pub tags: Vec<String>,
    /// Sealed plaintext (hex of nonce || ciphertext || tag).
    pub sealed: String,
    /// Source document id for purge lineage (optional, opaque hash).
    #[serde(default)]
    pub source_doc: Option<String>,
}

/// Counts returned by an import.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ImportReport {
    /// Items accepted as active.
    pub accepted: u32,
    /// Items already present (idempotent merge).
    pub duplicates: u32,
    /// Items skipped by the subscription filter (`CAP-224`).
    pub not_subscribed: u32,
    /// Items held in quarantine (failed verifier or scrubber residue).
    pub quarantined: u32,
    /// New conflict links.
    pub conflicts: u32,
    /// Items refused because their origin is revoked or purged.
    pub refused_revoked: u32,
}

/// Local verifier verdict for a skill (`CAP-209`): measured here, never taken from the capsule.
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Bench {
    /// Held-out benchmark delta.
    pub heldout_delta: f64,
    /// Perplexity regression.
    pub perplexity_regression: f64,
}

/// Skill import verdict.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SkillVerdict {
    /// Capsule id.
    pub capsule_id: String,
    /// Mounted (true) or kept in quarantine (false).
    pub mounted: bool,
    /// Local measurement.
    pub bench: Bench,
    /// Reason when not mounted.
    pub reason: Option<&'static str>,
}

/// A signed revocation of every contribution from one peer (`CAP-210`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tombstone {
    /// Revoked peer (hex).
    pub peer: String,
    /// Issuer (hex): this node (local only) or the cluster CA (mesh-wide).
    pub issuer: String,
    /// Time.
    pub issued_ms: u64,
    /// Short reason code.
    pub reason: String,
    /// Issuer signature (hex).
    pub sig: String,
}

impl Tombstone {
    fn body(&self) -> Vec<u8> {
        crate::sha256(&[
            self.peer.as_bytes(),
            self.issuer.as_bytes(),
            &self.issued_ms.to_le_bytes(),
            self.reason.as_bytes(),
        ])
        .to_vec()
    }

    /// Issues a tombstone.
    pub fn issue(issuer: &MeshIdentity, peer: &[u8; 32], reason: &str, now_ms: u64) -> Self {
        let mut t = Self {
            peer: hex::encode(peer),
            issuer: issuer.public_hex(),
            issued_ms: now_ms,
            reason: reason
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || *c == '_')
                .take(32)
                .collect(),
            sig: String::new(),
        };
        t.sig = hex::encode(issuer.sign(Purpose::Tombstone, &t.body()));
        t
    }
}

/// A signed purge of everything derived from one source document (`CAP-237`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PurgeCommand {
    /// Source document id.
    pub source_doc: String,
    /// Issuer (hex): this node or the cluster CA.
    pub issuer: String,
    /// Time.
    pub issued_ms: u64,
    /// Signature (hex).
    pub sig: String,
}

impl PurgeCommand {
    fn body(&self) -> Vec<u8> {
        crate::sha256(&[
            self.source_doc.as_bytes(),
            self.issuer.as_bytes(),
            &self.issued_ms.to_le_bytes(),
        ])
        .to_vec()
    }

    /// Issues a purge command.
    pub fn issue(issuer: &MeshIdentity, source_doc: &str, now_ms: u64) -> Self {
        let mut p = Self {
            source_doc: source_doc.into(),
            issuer: issuer.public_hex(),
            issued_ms: now_ms,
            sig: String::new(),
        };
        p.sig = hex::encode(issuer.sign(Purpose::Purge, &p.body()));
        p
    }
}

/// A task-claim beacon (`CAP-239`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskClaim {
    /// Hash of the target (e.g. crate + commit + sweep kind), hex.
    pub target: String,
    /// Claiming node (hex).
    pub node: String,
    /// Progress so far.
    pub progress: u32,
    /// Total units.
    pub total: u32,
    /// Last update.
    pub updated_ms: u64,
    /// Expiry (claims lapse when a node goes away).
    pub expires_ms: u64,
    /// Signature (hex).
    pub sig: String,
}

impl TaskClaim {
    fn body(&self) -> Vec<u8> {
        crate::sha256(&[
            self.target.as_bytes(),
            self.node.as_bytes(),
            &self.progress.to_le_bytes(),
            &self.total.to_le_bytes(),
            &self.updated_ms.to_le_bytes(),
            &self.expires_ms.to_le_bytes(),
        ])
        .to_vec()
    }

    /// Signs a claim.
    pub fn issue(
        id: &MeshIdentity,
        target: &str,
        progress: u32,
        total: u32,
        now_ms: u64,
        ttl_ms: u64,
    ) -> Self {
        let mut c = Self {
            target: target.into(),
            node: id.public_hex(),
            progress: progress.min(total),
            total,
            updated_ms: now_ms,
            expires_ms: now_ms.saturating_add(ttl_ms.min(24 * 3600 * 1000)),
            sig: String::new(),
        };
        c.sig = hex::encode(id.sign(Purpose::TaskClaim, &c.body()));
        c
    }
}

/// One audit record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    /// Sequence.
    pub seq: i64,
    /// Time.
    pub ts_ms: i64,
    /// Event kind.
    pub event: String,
    /// Peer (hex or empty).
    pub peer: String,
    /// Namespace (or empty).
    pub namespace: String,
    /// JSON detail (counts and digests only).
    pub detail: String,
    /// Chain hash.
    pub hash: String,
}

/// Peer reputation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reputation {
    /// Peer (hex).
    pub peer: String,
    /// Verifier passes.
    pub passes: i64,
    /// Failures.
    pub fails: i64,
    /// Trust in [0, 1].
    pub trust: f64,
    /// Quarantined (imports refused).
    pub quarantined: bool,
}

const SCHEMA: &str = r#"
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS items(
  id TEXT NOT NULL, namespace TEXT NOT NULL, kind TEXT NOT NULL CHECK(kind IN ('row','claim')),
  origin TEXT NOT NULL, origin_sig TEXT NOT NULL, batch TEXT NOT NULL, tags TEXT NOT NULL,
  sealed BLOB NOT NULL, source_doc TEXT,
  state TEXT NOT NULL CHECK(state IN ('active','quarantine','tombstoned')),
  sp_index TEXT, obj_index TEXT, seq INTEGER NOT NULL, added_ms INTEGER NOT NULL,
  PRIMARY KEY(namespace, id));
CREATE INDEX IF NOT EXISTS items_origin ON items(origin);
CREATE INDEX IF NOT EXISTS items_sp ON items(namespace, sp_index);
CREATE INDEX IF NOT EXISTS items_source ON items(source_doc);
CREATE TABLE IF NOT EXISTS links(a TEXT NOT NULL, b TEXT NOT NULL, kind TEXT NOT NULL, namespace TEXT NOT NULL,
  PRIMARY KEY(namespace, a, b, kind));
CREATE TABLE IF NOT EXISTS derivations(parent TEXT NOT NULL, child TEXT NOT NULL, PRIMARY KEY(parent, child));
CREATE TABLE IF NOT EXISTS skills(capsule_id TEXT PRIMARY KEY, name TEXT NOT NULL, version TEXT NOT NULL,
  namespace TEXT NOT NULL, publisher TEXT NOT NULL, state TEXT NOT NULL, verdict TEXT NOT NULL, added_ms INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS cells(cell_id TEXT NOT NULL, capsule_id TEXT NOT NULL, origin TEXT NOT NULL,
  mounted INTEGER NOT NULL, PRIMARY KEY(cell_id, capsule_id));
CREATE TABLE IF NOT EXISTS tombstones(peer TEXT PRIMARY KEY, issuer TEXT NOT NULL, issued_ms INTEGER NOT NULL,
  reason TEXT NOT NULL, sig TEXT NOT NULL, mesh_wide INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS purges(source_doc TEXT PRIMARY KEY, issuer TEXT NOT NULL, issued_ms INTEGER NOT NULL, sig TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS purged_ids(id TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS peers(peer TEXT PRIMARY KEY, passes INTEGER NOT NULL DEFAULT 0,
  fails INTEGER NOT NULL DEFAULT 0, quarantined INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS honey(token_id TEXT PRIMARY KEY, namespace TEXT NOT NULL, needle TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS task_claims(target TEXT PRIMARY KEY, node TEXT NOT NULL, progress INTEGER NOT NULL,
  total INTEGER NOT NULL, updated_ms INTEGER NOT NULL, expires_ms INTEGER NOT NULL, sig TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS roots(root TEXT NOT NULL, namespace TEXT NOT NULL, max_seq INTEGER NOT NULL,
  PRIMARY KEY(namespace, root));
CREATE TABLE IF NOT EXISTS counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mesh_audit_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts_ms INTEGER NOT NULL,
  event TEXT NOT NULL, peer TEXT NOT NULL, namespace TEXT NOT NULL, detail TEXT NOT NULL,
  prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TRIGGER IF NOT EXISTS audit_no_update BEFORE UPDATE ON mesh_audit_log
  BEGIN SELECT RAISE(ABORT, 'mesh_audit_log is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_no_delete BEFORE DELETE ON mesh_audit_log
  BEGIN SELECT RAISE(ABORT, 'mesh_audit_log is append-only'); END;
"#;

/// Largest purge / lineage walk (nodes visited).
const MAX_LINEAGE: usize = 100_000;

fn db(e: rusqlite::Error) -> MeshError {
    let _ = e; // SECURITY: never surface SQL text or values (CWE-209).
    MeshError("store")
}

/// The mesh store of one node.
pub struct Store {
    conn: Connection,
    keys: Keyring,
    cfg: MeshConfig,
    me: MeshIdentity,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store")
            .field("node", &self.me.public_hex())
            .finish()
    }
}

/// Content id of an item: hex SHA-256 over kind, namespace and canonical plaintext. Public so a
/// consulting peer can check a citation digest against the claim it was given (CAP-217).
pub fn item_id(kind: ItemType, namespace: &str, plaintext: &[u8]) -> String {
    let k: &[u8] = match kind {
        ItemType::Row => b"row",
        ItemType::Claim => b"claim",
    };
    hex::encode(crate::sha256(&[
        b"nexus-mesh-item-v1",
        k,
        namespace.as_bytes(),
        plaintext,
    ]))
}

fn item_sig_body(kind: ItemType, id: &str, namespace: &str) -> Vec<u8> {
    let k: &[u8] = match kind {
        ItemType::Row => b"row",
        ItemType::Claim => b"claim",
    };
    crate::sha256(&[k, id.as_bytes(), namespace.as_bytes()]).to_vec()
}

fn kind_str(k: ItemType) -> &'static str {
    match k {
        ItemType::Row => "row",
        ItemType::Claim => "claim",
    }
}

impl Store {
    /// Opens (or creates) the store at `path` (`:memory:` for tests).
    pub fn open(path: &Path, keys: Keyring, cfg: MeshConfig, me: MeshIdentity) -> Result<Self> {
        let conn = Connection::open(path).map_err(db)?;
        if path.as_os_str() != ":memory:" {
            crate::restrict_file(path);
        }
        // SECURITY: WAL + full sync for crash safety; the schema is a constant (no user input).
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")
            .map_err(db)?;
        conn.execute_batch(SCHEMA).map_err(db)?;
        Ok(Self {
            conn,
            keys,
            cfg,
            me,
        })
    }

    /// This node's identity.
    pub fn identity(&self) -> &MeshIdentity {
        &self.me
    }

    /// The config in force.
    pub fn config(&self) -> &MeshConfig {
        &self.cfg
    }

    /// The keyring.
    pub fn keys(&self) -> &Keyring {
        &self.keys
    }

    fn next_seq(tx: &Transaction<'_>) -> Result<i64> {
        tx.execute(
            "INSERT INTO counters(name, value) VALUES('seq', 1) ON CONFLICT(name) DO UPDATE SET value = value + 1",
            [],
        )
        .map_err(db)?;
        tx.query_row("SELECT value FROM counters WHERE name = 'seq'", [], |r| {
            r.get(0)
        })
        .map_err(db)
    }

    fn audit_tx(
        tx: &Transaction<'_>,
        event: &str,
        peer: &str,
        namespace: &str,
        detail: &serde_json::Value,
    ) -> Result<()> {
        let prev: String = tx
            .query_row(
                "SELECT hash FROM mesh_audit_log ORDER BY seq DESC LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?
            .unwrap_or_else(|| "0".repeat(64));
        let ts = crate::now_ms() as i64;
        let detail = detail.to_string();
        let seq: i64 = tx
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM mesh_audit_log",
                [],
                |r| r.get(0),
            )
            .map_err(db)?;
        let hash = audit_hash(&prev, seq, ts, event, peer, namespace, &detail);
        tx.execute(
            "INSERT INTO mesh_audit_log(seq, ts_ms, event, peer, namespace, detail, prev_hash, hash) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![seq, ts, event, peer, namespace, detail, prev, hash],
        )
        .map_err(db)?;
        Ok(())
    }

    /// Appends an audit event in its own transaction.
    pub fn audit(
        &mut self,
        event: &str,
        peer: &str,
        namespace: &str,
        detail: serde_json::Value,
    ) -> Result<()> {
        let tx = self.conn.transaction().map_err(db)?;
        Self::audit_tx(&tx, event, peer, namespace, &detail)?;
        tx.commit().map_err(db)
    }

    /// Reads the last `limit` audit records (newest last).
    pub fn audit_tail(&self, limit: usize) -> Result<Vec<AuditRecord>> {
        let mut st = self
            .conn
            .prepare("SELECT seq, ts_ms, event, peer, namespace, detail, hash FROM mesh_audit_log ORDER BY seq DESC LIMIT ?1")
            .map_err(db)?;
        let mut v: Vec<AuditRecord> = st
            .query_map(params![limit.min(10_000) as i64], |r| {
                Ok(AuditRecord {
                    seq: r.get(0)?,
                    ts_ms: r.get(1)?,
                    event: r.get(2)?,
                    peer: r.get(3)?,
                    namespace: r.get(4)?,
                    detail: r.get(5)?,
                    hash: r.get(6)?,
                })
            })
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        v.reverse();
        Ok(v)
    }

    /// Recomputes the whole audit chain. Returns the number of records; errors with
    /// `audit_chain_broken` at the first mismatch (tamper evidence, NIST AU-10).
    pub fn verify_audit_chain(&self) -> Result<u64> {
        let mut st = self
            .conn
            .prepare("SELECT seq, ts_ms, event, peer, namespace, detail, prev_hash, hash FROM mesh_audit_log ORDER BY seq")
            .map_err(db)?;
        let mut rows = st.query([]).map_err(db)?;
        let mut prev = "0".repeat(64);
        let mut n = 0u64;
        let mut expect_seq = 1i64;
        while let Some(r) = rows.next().map_err(db)? {
            let seq: i64 = r.get(0).map_err(db)?;
            let ts: i64 = r.get(1).map_err(db)?;
            let (e, p, ns, d, ph, h): (String, String, String, String, String, String) = (
                r.get(2).map_err(db)?,
                r.get(3).map_err(db)?,
                r.get(4).map_err(db)?,
                r.get(5).map_err(db)?,
                r.get(6).map_err(db)?,
                r.get(7).map_err(db)?,
            );
            if seq != expect_seq || ph != prev || audit_hash(&ph, seq, ts, &e, &p, &ns, &d) != h {
                return Err(MeshError("audit_chain_broken"));
            }
            prev = h;
            expect_seq += 1;
            n += 1;
        }
        Ok(n)
    }

    // ------------------------------------------------------------------ local writes

    fn check_namespace(&self, ns: &str) -> Result<()> {
        if self.cfg.namespaces.contains_key(ns) {
            Ok(())
        } else {
            Err(MeshError("unknown_namespace"))
        }
    }

    /// Appends a local dataset row. The row is scrubbed and checked for raw conversation before
    /// it is stored, because everything in the mesh store may be synced (`CAP-207`, `CAP-208`).
    /// Returns the row id.
    pub fn append_row(
        &mut self,
        ns: &str,
        rec: &GeneralizedRecord,
        source_doc: Option<&str>,
    ) -> Result<String> {
        self.check_namespace(ns)?;
        let policy = Policy::from_config(&self.cfg.airlock);
        let (clean, rep) = scrubber::prepare_export(rec, &policy)?;
        let pt = serde_json::to_vec(&clean).map_err(|_| MeshError("encode"))?;
        let id = self.insert_local(ItemType::Row, ns, &pt, &clean.tags, source_doc, None)?;
        self.audit(
            "append_row",
            "",
            ns,
            serde_json::json!({"id": id, "redactions": rep.total()}),
        )?;
        Ok(id)
    }

    /// Adds a local claim (scrubbed like rows). Returns the claim id and how many conflict links
    /// it created (`CAP-222`).
    pub fn add_claim(
        &mut self,
        ns: &str,
        c: &Claim,
        source_doc: Option<&str>,
    ) -> Result<(String, u32)> {
        self.check_namespace(ns)?;
        let policy = Policy::from_config(&self.cfg.airlock);
        let mut clean = c.clone();
        for f in [&mut clean.subject, &mut clean.predicate, &mut clean.object] {
            scrubber::refuse_raw_conversation(f)?;
            *f = scrubber::scrub(f, ItemKind::Text, &policy)?.0;
        }
        for t in &clean.tags {
            crate::config::validate_tag(t)?;
        }
        let pt = serde_json::to_vec(&clean).map_err(|_| MeshError("encode"))?;
        let mut conflicts = 0;
        let id = self.insert_local(
            ItemType::Claim,
            ns,
            &pt,
            &clean.tags,
            source_doc,
            Some((&clean, &mut conflicts)),
        )?;
        Ok((id, conflicts))
    }

    fn blind(&self, ns: &str, c: &Claim) -> Result<(String, String)> {
        let k = self.keys.index_key(ns)?;
        let sp = ring::hmac::sign(
            &k,
            &crate::sha256(&[c.subject.as_bytes(), c.predicate.as_bytes()]),
        );
        let ob = ring::hmac::sign(&k, &crate::sha256(&[b"object", c.object.as_bytes()]));
        Ok((hex::encode(sp.as_ref()), hex::encode(ob.as_ref())))
    }

    fn insert_local(
        &mut self,
        kind: ItemType,
        ns: &str,
        pt: &[u8],
        tags: &[String],
        source_doc: Option<&str>,
        claim: Option<(&Claim, &mut u32)>,
    ) -> Result<String> {
        let id = item_id(kind, ns, pt);
        let sealed = self.keys.seal(ns, &id, pt)?;
        let sig = hex::encode(self.me.sign(Purpose::Item, &item_sig_body(kind, &id, ns)));
        let (sp, ob) = match &claim {
            Some((c, _)) => {
                let (a, b) = self.blind(ns, c)?;
                (Some(a), Some(b))
            }
            None => (None, None),
        };
        let me = self.me.public_hex();
        let tx = self.conn.transaction().map_err(db)?;
        let seq = Self::next_seq(&tx)?;
        let n = tx
            .execute(
                "INSERT OR IGNORE INTO items(id, namespace, kind, origin, origin_sig, batch, tags, sealed, source_doc, state, sp_index, obj_index, seq, added_ms)
                 VALUES(?1,?2,?3,?4,?5,'local',?6,?7,?8,'active',?9,?10,?11,?12)",
                params![id, ns, kind_str(kind), me, sig, tags.join(","), sealed, source_doc, sp, ob, seq, crate::now_ms() as i64],
            )
            .map_err(db)?;
        if n == 1 {
            if let (Some((_, conflicts)), Some(sp), Some(ob)) = (claim, sp, ob) {
                *conflicts += Self::link_conflicts(&tx, ns, &id, &sp, &ob)?;
            }
        }
        tx.commit().map_err(db)?;
        Ok(id)
    }

    /// Creates `contradicts` links between `id` and active claims with the same blind subject +
    /// predicate index but a different object (`CAP-222`). Both claims stay, with provenance.
    fn link_conflicts(tx: &Transaction<'_>, ns: &str, id: &str, sp: &str, ob: &str) -> Result<u32> {
        let mut st = tx
            .prepare("SELECT id FROM items WHERE namespace = ?1 AND sp_index = ?2 AND obj_index <> ?3 AND state = 'active' AND id <> ?4")
            .map_err(db)?;
        let others: Vec<String> = st
            .query_map(params![ns, sp, ob, id], |r| r.get(0))
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        let mut n = 0;
        for o in others {
            let (a, b) = if *id < *o.as_str() {
                (id.to_string(), o)
            } else {
                (o, id.to_string())
            };
            n += tx
                .execute("INSERT OR IGNORE INTO links(a, b, kind, namespace) VALUES(?1, ?2, 'contradicts', ?3)", params![a, b, ns])
                .map_err(db)? as u32;
        }
        Ok(n)
    }

    /// Records that `child` was derived from `parent` (a source doc, row, claim or cell id) for
    /// purge propagation (`CAP-237`).
    pub fn record_derivation(&mut self, parent: &str, child: &str) -> Result<()> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO derivations(parent, child) VALUES(?1, ?2)",
                params![parent, child],
            )
            .map_err(db)?;
        Ok(())
    }

    // ------------------------------------------------------------------ reads

    /// Decrypts and returns the active claims of a namespace (bounded to 100 000).
    pub fn claims(&self, ns: &str) -> Result<Vec<(String, Claim)>> {
        self.decrypt_items(ns, ItemType::Claim)
    }

    /// Decrypts and returns the active rows of a namespace.
    pub fn rows(&self, ns: &str) -> Result<Vec<(String, GeneralizedRecord)>> {
        self.decrypt_items(ns, ItemType::Row)
    }

    fn decrypt_items<T: for<'de> Deserialize<'de>>(
        &self,
        ns: &str,
        kind: ItemType,
    ) -> Result<Vec<(String, T)>> {
        let mut st = self
            .conn
            .prepare("SELECT id, sealed FROM items WHERE namespace = ?1 AND kind = ?2 AND state = 'active' ORDER BY id LIMIT 100000")
            .map_err(db)?;
        let rows: Vec<(String, Vec<u8>)> = st
            .query_map(params![ns, kind_str(kind)], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        rows.into_iter()
            .map(|(id, s)| {
                let pt = self.keys.open(ns, &id, &s)?;
                Ok((
                    id,
                    serde_json::from_slice(&pt).map_err(|_| MeshError("decode"))?,
                ))
            })
            .collect()
    }

    /// Conflict links of a namespace as (a, b) id pairs.
    pub fn conflicts(&self, ns: &str) -> Result<Vec<(String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT a, b FROM links WHERE namespace = ?1 AND kind = 'contradicts' ORDER BY a, b")
            .map_err(db)?;
        let v = st
            .query_map(params![ns], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        Ok(v)
    }

    /// Item state by id (`active`, `quarantine`, `tombstoned`) or None.
    pub fn item_state(&self, ns: &str, id: &str) -> Result<Option<String>> {
        self.conn
            .query_row(
                "SELECT state FROM items WHERE namespace = ?1 AND id = ?2",
                params![ns, id],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)
    }

    // ------------------------------------------------------------------ Merkle buckets

    /// The 256 bucket hashes of a namespace's active items (bucket = first id byte).
    pub fn bucket_hashes(&self, ns: &str) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT id FROM items WHERE namespace = ?1 AND state = 'active' ORDER BY id")
            .map_err(db)?;
        let ids: Vec<String> = st
            .query_map(params![ns], |r| r.get(0))
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        let mut buckets: Vec<Vec<&str>> = vec![Vec::new(); 256];
        for id in &ids {
            let b = u8::from_str_radix(&id[..2], 16).map_err(|_| MeshError("store"))?;
            buckets[b as usize].push(id);
        }
        Ok(buckets
            .iter()
            .map(|ids| {
                let parts: Vec<&[u8]> = ids.iter().map(|s| s.as_bytes()).collect();
                hex::encode(crate::sha256(&parts))
            })
            .collect())
    }

    /// The Merkle root over the bucket hashes.
    pub fn root(&self, ns: &str) -> Result<String> {
        let b = self.bucket_hashes(ns)?;
        let parts: Vec<&[u8]> = b.iter().map(|s| s.as_bytes()).collect();
        Ok(hex::encode(crate::sha256(&parts)))
    }

    /// Records the current root with the current sequence (so `--since <root>` exports work).
    pub fn snapshot_root(&mut self, ns: &str) -> Result<String> {
        let root = self.root(ns)?;
        let seq: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(MAX(seq), 0) FROM items WHERE namespace = ?1",
                params![ns],
                |r| r.get(0),
            )
            .map_err(db)?;
        self.conn
            .execute(
                "INSERT OR REPLACE INTO roots(root, namespace, max_seq) VALUES(?1, ?2, ?3)",
                params![root, ns, seq],
            )
            .map_err(db)?;
        Ok(root)
    }

    /// Exports active items for a peer.
    ///
    /// `peer_buckets`: the peer's 256 bucket hashes (only differing buckets are sent), or None.
    /// `since_root`: a root recorded by [`Store::snapshot_root`] (only newer items), or None.
    /// `for_peer`: the receiving peer (hex) or None for a sneakernet bundle; when given it must be
    /// allowed in the namespace (deny by default, AC-3).
    /// Errors: `unknown_namespace`, `peer_not_allowed`, `unknown_root`, `bad_buckets`,
    /// `delta_too_large`.
    pub fn export_items(
        &self,
        ns: &str,
        peer_buckets: Option<&[String]>,
        since_root: Option<&str>,
        for_peer: Option<&str>,
    ) -> Result<Vec<WireItem>> {
        self.check_namespace(ns)?;
        if let Some(p) = for_peer {
            if !self.cfg.peer_allowed(ns, p) {
                return Err(MeshError("peer_not_allowed"));
            }
        }
        let min_seq: i64 = match since_root {
            None => 0,
            Some(r) => self
                .conn
                .query_row(
                    "SELECT max_seq FROM roots WHERE namespace = ?1 AND root = ?2",
                    params![ns, r],
                    |r| r.get(0),
                )
                .optional()
                .map_err(db)?
                .ok_or(MeshError("unknown_root"))?,
        };
        let differing: Option<BTreeSet<String>> = match peer_buckets {
            None => None,
            Some(pb) => {
                if pb.len() != 256 {
                    return Err(MeshError("bad_buckets"));
                }
                let mine = self.bucket_hashes(ns)?;
                Some(
                    (0..256)
                        .filter(|i| mine[*i] != pb[*i])
                        .map(|i| format!("{i:02x}"))
                        .collect(),
                )
            }
        };
        let mut st = self
            .conn
            .prepare(
                "SELECT kind, id, origin, origin_sig, tags, sealed, source_doc FROM items
                 WHERE namespace = ?1 AND state = 'active' AND seq > ?2 ORDER BY seq",
            )
            .map_err(db)?;
        let mut out = Vec::new();
        let mut rows = st.query(params![ns, min_seq]).map_err(db)?;
        while let Some(r) = rows.next().map_err(db)? {
            let id: String = r.get(1).map_err(db)?;
            if let Some(d) = &differing {
                if !d.contains(&id[..2]) {
                    continue;
                }
            }
            if out.len() >= self.cfg.max_delta_rows() {
                return Err(MeshError("delta_too_large"));
            }
            let kind: String = r.get(0).map_err(db)?;
            let tags: String = r.get(4).map_err(db)?;
            let sealed: Vec<u8> = r.get(5).map_err(db)?;
            out.push(WireItem {
                kind: if kind == "row" {
                    ItemType::Row
                } else {
                    ItemType::Claim
                },
                id,
                namespace: ns.to_string(),
                origin: r.get(2).map_err(db)?,
                origin_sig: r.get(3).map_err(db)?,
                tags: tags
                    .split(',')
                    .filter(|t| !t.is_empty())
                    .map(String::from)
                    .collect(),
                sealed: hex::encode(sealed),
                source_doc: r.get(6).map_err(db)?,
            });
        }
        Ok(out)
    }

    // ------------------------------------------------------------------ trust

    fn is_revoked(conn: &Connection, peer: &str) -> Result<bool> {
        Ok(conn
            .query_row(
                "SELECT 1 FROM tombstones WHERE peer = ?1",
                params![peer],
                |_| Ok(()),
            )
            .optional()
            .map_err(db)?
            .is_some())
    }

    /// True when `peer` (hex) is revoked.
    pub fn revoked(&self, peer: &str) -> Result<bool> {
        Self::is_revoked(&self.conn, peer)
    }

    fn rep_tx(tx: &Transaction<'_>, peer: &str, pass: bool, min_trust: f64) -> Result<()> {
        tx.execute(
            "INSERT OR IGNORE INTO peers(peer) VALUES(?1)",
            params![peer],
        )
        .map_err(db)?;
        if pass {
            tx.execute(
                "UPDATE peers SET passes = passes + 1 WHERE peer = ?1",
                params![peer],
            )
            .map_err(db)?;
        } else {
            tx.execute(
                "UPDATE peers SET fails = fails + 1 WHERE peer = ?1",
                params![peer],
            )
            .map_err(db)?;
        }
        let (p, f): (i64, i64) = tx
            .query_row(
                "SELECT passes, fails FROM peers WHERE peer = ?1",
                params![peer],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(db)?;
        if trust_of(p, f) < min_trust {
            tx.execute(
                "UPDATE peers SET quarantined = 1 WHERE peer = ?1",
                params![peer],
            )
            .map_err(db)?;
        }
        Ok(())
    }

    /// Reputation of one peer (`CAP-221`). Unknown peers start at trust 0.5.
    pub fn reputation(&self, peer: &str) -> Result<Reputation> {
        let r = self
            .conn
            .query_row(
                "SELECT passes, fails, quarantined FROM peers WHERE peer = ?1",
                params![peer],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(db)?
            .unwrap_or((0, 0, 0));
        Ok(Reputation {
            peer: peer.into(),
            passes: r.0,
            fails: r.1,
            trust: trust_of(r.0, r.1),
            quarantined: r.2 != 0,
        })
    }

    /// All known peers' reputations.
    pub fn reputations(&self) -> Result<Vec<Reputation>> {
        let mut st = self
            .conn
            .prepare("SELECT peer FROM peers ORDER BY peer")
            .map_err(db)?;
        let peers: Vec<String> = st
            .query_map([], |r| r.get(0))
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        peers.iter().map(|p| self.reputation(p)).collect()
    }

    fn sender_ok(&self, ns: &str, sender: &str) -> Result<()> {
        if sender != self.me.public_hex() && !self.cfg.peer_allowed(ns, sender) {
            return Err(MeshError("peer_not_allowed"));
        }
        if Self::is_revoked(&self.conn, sender)? {
            return Err(MeshError("revoked"));
        }
        let rep = self.reputation(sender)?;
        if rep.quarantined || rep.trust < self.cfg.quarantine.min_peer_trust {
            return Err(MeshError("peer_low_trust"));
        }
        Ok(())
    }

    // ------------------------------------------------------------------ import

    /// Imports items received from `sender` (hex) in batch `batch` (bundle id).
    ///
    /// Each item: origin signature, origin not revoked / purged, origin allowed in the
    /// namespace (or this node), subscription filter, AEAD open, content id recomputed, scrubber
    /// residue check, then the local `verify_row` (rows only). Items that fail the residue check
    /// or the verifier are kept in quarantine and count against the sender's reputation.
    /// Any structural error rolls back the whole import.
    ///
    /// Errors: `peer_not_allowed`, `revoked`, `peer_low_trust`, `delta_too_large`,
    /// `item_sig`, `item_id`, `open`, `decode`, `namespace_mismatch`.
    pub fn import_items(
        &mut self,
        sender: &str,
        batch: &str,
        items: &[WireItem],
        verify_row: &dyn Fn(&GeneralizedRecord) -> bool,
    ) -> Result<ImportReport> {
        if items.len() > self.cfg.max_delta_rows() {
            return Err(MeshError("delta_too_large"));
        }
        let namespaces: BTreeSet<&str> = items.iter().map(|i| i.namespace.as_str()).collect();
        for ns in &namespaces {
            self.check_namespace(ns)?;
            self.sender_ok(ns, sender)?;
        }
        let policy = Policy::from_config(&self.cfg.airlock);
        let me = self.me.public_hex();
        let min_trust = self.cfg.quarantine.min_peer_trust;
        // Decrypt / validate outside the transaction (pure work), then write atomically.
        struct Ready {
            item: WireItem,
            sealed: Vec<u8>,
            state: &'static str,
            blind: Option<(String, String)>,
        }
        let mut ready = Vec::with_capacity(items.len());
        let mut rep = ImportReport::default();
        let mut sender_fail = 0u32;
        let mut sender_pass = 0u32;
        for it in items {
            let origin: [u8; 32] = parse_hex(&it.origin)?;
            if !identity::verify(
                &origin,
                Purpose::Item,
                &item_sig_body(it.kind, &it.id, &it.namespace),
                &hex::decode(&it.origin_sig).map_err(|_| MeshError("item_sig"))?,
            ) {
                return Err(MeshError("item_sig"));
            }
            if Self::is_revoked(&self.conn, &it.origin)?
                || self
                    .conn
                    .query_row(
                        "SELECT 1 FROM purged_ids WHERE id = ?1",
                        params![it.id],
                        |_| Ok(()),
                    )
                    .optional()
                    .map_err(db)?
                    .is_some()
            {
                rep.refused_revoked += 1;
                continue;
            }
            if it.origin != me && !self.cfg.peer_allowed(&it.namespace, &it.origin) {
                return Err(MeshError("peer_not_allowed"));
            }
            if !self.cfg.subscribed(&it.namespace, &it.tags) {
                rep.not_subscribed += 1;
                continue;
            }
            let sealed = hex::decode(&it.sealed).map_err(|_| MeshError("open"))?;
            let pt = self.keys.open(&it.namespace, &it.id, &sealed)?;
            if item_id(it.kind, &it.namespace, &pt) != it.id {
                return Err(MeshError("item_id"));
            }
            // SECURITY: re-run the scrubber's detectors on every text field on ingress: a peer
            // that ships secrets or PII is quarantined, not trusted (defence in depth, SI-3).
            let (state, blind) = match it.kind {
                ItemType::Row => {
                    let rec: GeneralizedRecord =
                        serde_json::from_slice(&pt).map_err(|_| MeshError("decode"))?;
                    let clean = scrubber::is_clean(&rec.problem, &policy)
                        && scrubber::is_clean(&rec.solution_pattern, &policy);
                    (
                        if clean && verify_row(&rec) {
                            "active"
                        } else {
                            "quarantine"
                        },
                        None,
                    )
                }
                ItemType::Claim => {
                    let c: Claim = serde_json::from_slice(&pt).map_err(|_| MeshError("decode"))?;
                    let clean = [&c.subject, &c.predicate, &c.object]
                        .iter()
                        .all(|f| scrubber::is_clean(f, &policy));
                    (
                        if clean { "active" } else { "quarantine" },
                        Some(self.blind(&it.namespace, &c)?),
                    )
                }
            };
            if state == "active" {
                sender_pass += 1;
            } else {
                sender_fail += 1;
            }
            ready.push(Ready {
                item: it.clone(),
                sealed,
                state,
                blind,
            });
        }
        let tx = self.conn.transaction().map_err(db)?;
        for r in ready {
            let seq = Self::next_seq(&tx)?;
            let (sp, ob) = r
                .blind
                .clone()
                .map(|(a, b)| (Some(a), Some(b)))
                .unwrap_or((None, None));
            let n = tx
                .execute(
                    "INSERT OR IGNORE INTO items(id, namespace, kind, origin, origin_sig, batch, tags, sealed, source_doc, state, sp_index, obj_index, seq, added_ms)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)",
                    params![
                        r.item.id, r.item.namespace, kind_str(r.item.kind), r.item.origin, r.item.origin_sig, batch,
                        r.item.tags.join(","), r.sealed, r.item.source_doc, r.state, sp, ob, seq, crate::now_ms() as i64
                    ],
                )
                .map_err(db)?;
            if n == 0 {
                rep.duplicates += 1;
                continue;
            }
            if r.state == "active" {
                rep.accepted += 1;
                if let (Some(sp), Some(ob)) = (&sp, &ob) {
                    rep.conflicts +=
                        Self::link_conflicts(&tx, &r.item.namespace, &r.item.id, sp, ob)?;
                }
            } else {
                rep.quarantined += 1;
            }
        }
        if sender != me {
            for _ in 0..sender_pass.min(1) {
                Self::rep_tx(&tx, sender, true, min_trust)?;
            }
            for _ in 0..sender_fail {
                Self::rep_tx(&tx, sender, false, min_trust)?;
            }
        }
        let ns_list: Vec<&str> = namespaces.into_iter().collect();
        Self::audit_tx(
            &tx,
            "import",
            sender,
            &ns_list.join(","),
            &serde_json::json!({"batch": batch, "report": rep, "config": self.cfg.digest_hex()}),
        )?;
        tx.commit().map_err(db)?;
        Ok(rep)
    }

    // ------------------------------------------------------------------ skills

    /// Imports a `.nxskill` capsule through the quarantine gate (`CAP-209`): the publisher must be
    /// this node or a peer allowed in the capsule's namespace, unrevoked and above the trust
    /// floor; the domain tags must match the subscription; then the **local** `bench` closure runs
    /// the held-out tests and the capsule is mounted only when the measured delta and perplexity
    /// regression are within `[quarantine]`. Otherwise it stays in quarantine and the publisher's
    /// reputation drops.
    pub fn import_skill(
        &mut self,
        bytes: &[u8],
        bench: &dyn Fn(&Capsule) -> Bench,
    ) -> Result<SkillVerdict> {
        let cap = Capsule::parse(bytes)?;
        let ns = cap.manifest.namespace.clone();
        self.check_namespace(&ns)?;
        let publisher = cap.manifest.publisher_pubkey.clone();
        self.sender_ok(&ns, &publisher)?;
        if !self.cfg.subscribed(&ns, &cap.manifest.domain_tags) {
            return Err(MeshError("not_subscribed"));
        }
        let b = bench(&cap);
        let q = &self.cfg.quarantine;
        let reason = if !(b.heldout_delta.is_finite() && b.perplexity_regression.is_finite()) {
            // No (or a broken) local measurement: stay in quarantine (fail closed).
            Some("not_measured")
        } else if b.heldout_delta < q.min_heldout_benchmark_delta {
            Some("benchmark_regression")
        } else if b.perplexity_regression > q.max_perplexity_regression {
            Some("perplexity_regression")
        } else {
            None
        };
        let mounted = reason.is_none();
        let verdict = SkillVerdict {
            capsule_id: cap.capsule_id.clone(),
            mounted,
            bench: b,
            reason,
        };
        crate::telemetry::emit(
            "mesh.quarantine",
            &cap.capsule_id,
            crate::telemetry::Kind::Epistemic,
            f64::from(u8::from(mounted)),
            Some(1.0),
            true,
        );
        let me = self.me.public_hex();
        let min_trust = q.min_peer_trust;
        let tx = self.conn.transaction().map_err(db)?;
        tx.execute(
            "INSERT OR REPLACE INTO skills(capsule_id, name, version, namespace, publisher, state, verdict, added_ms) VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                cap.capsule_id, cap.manifest.name, cap.manifest.version, ns, publisher,
                if mounted { "mounted" } else { "quarantine" },
                serde_json::to_string(&verdict).unwrap_or_default(), crate::now_ms() as i64
            ],
        )
        .map_err(db)?;
        for cid in &cap.manifest.cell_ids {
            tx.execute(
                "INSERT OR REPLACE INTO cells(cell_id, capsule_id, origin, mounted) VALUES(?1, ?2, ?3, ?4)",
                params![cid, cap.capsule_id, publisher, mounted as i64],
            )
            .map_err(db)?;
        }
        if publisher != me {
            Self::rep_tx(&tx, &publisher, mounted, min_trust)?;
        }
        Self::audit_tx(
            &tx,
            "import_skill",
            &publisher,
            &ns,
            &serde_json::json!({"capsule": cap.capsule_id, "mounted": mounted, "reason": reason}),
        )?;
        tx.commit().map_err(db)?;
        Ok(verdict)
    }

    /// Mounted cell ids (across all capsules).
    pub fn mounted_cells(&self) -> Result<Vec<String>> {
        let mut st = self
            .conn
            .prepare("SELECT DISTINCT cell_id FROM cells WHERE mounted = 1 ORDER BY cell_id")
            .map_err(db)?;
        let v = st
            .query_map([], |r| r.get(0))
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        Ok(v)
    }

    // ------------------------------------------------------------------ revocation & purge

    /// Applies a tombstone (`CAP-210`). Accepted when signed by this node (local effect) or by the
    /// pinned cluster CA (mesh-wide; re-exported to peers). A peer member can never revoke
    /// another member mesh-wide (prevents one compromised member from wiping the team).
    /// Unmounts the peer's cells, tombstones its items and skills, zeroes its trust.
    /// Returns the number of items affected.
    pub fn apply_tombstone(&mut self, t: &Tombstone) -> Result<u64> {
        let _: [u8; 32] = parse_hex(&t.peer)?;
        let issuer: [u8; 32] = parse_hex(&t.issuer)?;
        let sig: [u8; 64] = parse_hex(&t.sig)?;
        let ca = self.cfg.ca_pubkey();
        let mesh_wide = issuer == ca;
        if !(mesh_wide || issuer == self.me.public_key()) {
            return Err(MeshError("tombstone_issuer"));
        }
        if !identity::verify(&issuer, Purpose::Tombstone, &t.body(), &sig) {
            return Err(MeshError("tombstone_sig"));
        }
        if t.peer == self.me.public_hex() {
            return Err(MeshError("tombstone_self"));
        }
        let tx = self.conn.transaction().map_err(db)?;
        tx.execute(
            "INSERT OR REPLACE INTO tombstones(peer, issuer, issued_ms, reason, sig, mesh_wide) VALUES(?1,?2,?3,?4,?5,?6)",
            params![t.peer, t.issuer, t.issued_ms as i64, t.reason, t.sig, mesh_wide as i64],
        )
        .map_err(db)?;
        let n = tx
            .execute(
                "UPDATE items SET state = 'tombstoned' WHERE origin = ?1",
                params![t.peer],
            )
            .map_err(db)? as u64;
        tx.execute(
            "UPDATE cells SET mounted = 0 WHERE origin = ?1",
            params![t.peer],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE skills SET state = 'revoked' WHERE publisher = ?1",
            params![t.peer],
        )
        .map_err(db)?;
        tx.execute(
            "INSERT OR IGNORE INTO peers(peer) VALUES(?1)",
            params![t.peer],
        )
        .map_err(db)?;
        tx.execute(
            "UPDATE peers SET quarantined = 1 WHERE peer = ?1",
            params![t.peer],
        )
        .map_err(db)?;
        Self::audit_tx(
            &tx,
            "tombstone",
            &t.peer,
            "",
            &serde_json::json!({"items": n, "mesh_wide": mesh_wide, "reason": t.reason}),
        )?;
        tx.commit().map_err(db)?;
        crate::telemetry::emit(
            "mesh.tombstone",
            &t.peer,
            crate::telemetry::Kind::Progress,
            n as f64,
            None,
            true,
        );
        Ok(n)
    }

    /// Tombstones that propagate to peers (CA-signed only).
    pub fn mesh_tombstones(&self) -> Result<Vec<Tombstone>> {
        let mut st = self
            .conn
            .prepare("SELECT peer, issuer, issued_ms, reason, sig FROM tombstones WHERE mesh_wide = 1 ORDER BY peer")
            .map_err(db)?;
        let v = st
            .query_map([], |r| {
                Ok(Tombstone {
                    peer: r.get(0)?,
                    issuer: r.get(1)?,
                    issued_ms: r.get::<_, i64>(2)? as u64,
                    reason: r.get(3)?,
                    sig: r.get(4)?,
                })
            })
            .map_err(db)?
            .collect::<std::result::Result<_, _>>()
            .map_err(db)?;
        Ok(v)
    }

    /// Applies a purge (`CAP-237`): walks the derivation DAG from `source_doc` (plus items tagged
    /// with that source) and deletes every derived item, unmounts derived cells, and remembers
    /// the ids so a peer cannot sync them back. Signed by this node or the cluster CA.
    /// Returns the number of ids purged.
    pub fn apply_purge(&mut self, p: &PurgeCommand) -> Result<u64> {
        let issuer: [u8; 32] = parse_hex(&p.issuer)?;
        let sig: [u8; 64] = parse_hex(&p.sig)?;
        if !(issuer == self.cfg.ca_pubkey() || issuer == self.me.public_key()) {
            return Err(MeshError("purge_issuer"));
        }
        if !identity::verify(&issuer, Purpose::Purge, &p.body(), &sig) {
            return Err(MeshError("purge_sig"));
        }
        if p.source_doc.is_empty() || p.source_doc.len() > 256 {
            return Err(MeshError("bad_source_doc"));
        }
        let tx = self.conn.transaction().map_err(db)?;
        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut q: VecDeque<String> = VecDeque::new();
        q.push_back(p.source_doc.clone());
        {
            let mut by_src = tx
                .prepare("SELECT id FROM items WHERE source_doc = ?1")
                .map_err(db)?;
            let mut kids = tx
                .prepare("SELECT child FROM derivations WHERE parent = ?1")
                .map_err(db)?;
            while let Some(n) = q.pop_front() {
                if !seen.insert(n.clone()) {
                    continue;
                }
                if seen.len() > MAX_LINEAGE {
                    return Err(MeshError("lineage_too_large"));
                }
                for c in by_src
                    .query_map(params![n], |r| r.get::<_, String>(0))
                    .map_err(db)?
                {
                    q.push_back(c.map_err(db)?);
                }
                for c in kids
                    .query_map(params![n], |r| r.get::<_, String>(0))
                    .map_err(db)?
                {
                    q.push_back(c.map_err(db)?);
                }
            }
        }
        let mut purged = 0u64;
        for id in &seen {
            let d = tx
                .execute("DELETE FROM items WHERE id = ?1", params![id])
                .map_err(db)? as u64;
            tx.execute("DELETE FROM links WHERE a = ?1 OR b = ?1", params![id])
                .map_err(db)?;
            let c = tx
                .execute(
                    "UPDATE cells SET mounted = 0 WHERE cell_id = ?1",
                    params![id],
                )
                .map_err(db)? as u64;
            if d + c > 0 || id == &p.source_doc {
                purged += d + c;
            }
            tx.execute(
                "INSERT OR IGNORE INTO purged_ids(id) VALUES(?1)",
                params![id],
            )
            .map_err(db)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO purges(source_doc, issuer, issued_ms, sig) VALUES(?1, ?2, ?3, ?4)",
            params![p.source_doc, p.issuer, p.issued_ms as i64, p.sig],
        )
        .map_err(db)?;
        Self::audit_tx(
            &tx,
            "purge",
            "",
            "",
            &serde_json::json!({"ids": seen.len(), "removed": purged}),
        )?;
        tx.commit().map_err(db)?;
        Ok(purged)
    }

    // ------------------------------------------------------------------ honey tokens

    /// Seeds a canary claim that no legitimate task matches (`CAP-233`). Kept local (never synced:
    /// stored only in the honey table, not in items). Returns the token id.
    pub fn seed_honey(&mut self, ns: &str) -> Result<String> {
        self.check_namespace(ns)?;
        let mut r = [0u8; 12];
        ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut r)
            .map_err(|_| MeshError("rng"))?;
        let needle = format!("nxcanary{}", hex::encode(r));
        let token_id = hex::encode(&crate::sha256(&[needle.as_bytes()])[..8]);
        self.conn
            .execute(
                "INSERT INTO honey(token_id, namespace, needle) VALUES(?1, ?2, ?3)",
                params![token_id, ns, needle],
            )
            .map_err(db)?;
        Ok(token_id)
    }

    /// The canary needle of a token (for the owner's alert tooling and tests).
    pub fn honey_needle(&self, token_id: &str) -> Result<String> {
        self.conn
            .query_row(
                "SELECT needle FROM honey WHERE token_id = ?1",
                params![token_id],
                |r| r.get(0),
            )
            .map_err(db)
    }

    /// Answers a peer's search over a namespace's claims. Refuses peers outside the namespace,
    /// and when the query touches a canary needle it raises an audit alert and quarantines the
    /// peer (`CAP-233`). Returns matching claims (subject or object contains `needle`).
    pub fn peer_query(&mut self, peer: &str, ns: &str, needle: &str) -> Result<Vec<Claim>> {
        Ok(self
            .peer_query_cited(peer, ns, needle)?
            .into_iter()
            .map(|(_, c)| c)
            .collect())
    }

    /// Like [`Store::peer_query`] but keeps each claim's content id (the citation digest the
    /// asker can re-derive with [`item_id`], CAP-217).
    pub fn peer_query_cited(
        &mut self,
        peer: &str,
        ns: &str,
        needle: &str,
    ) -> Result<Vec<(String, Claim)>> {
        self.sender_ok(ns, peer)?;
        if needle.is_empty() || needle.len() > 256 {
            return Err(MeshError("bad_query"));
        }
        let hit: Option<String> = self
            .conn
            .query_row(
                "SELECT token_id FROM honey WHERE namespace = ?1 AND (instr(?2, needle) > 0 OR instr(needle, ?2) > 0)",
                params![ns, needle],
                |r| r.get(0),
            )
            .optional()
            .map_err(db)?;
        if let Some(tok) = hit {
            let tx = self.conn.transaction().map_err(db)?;
            tx.execute(
                "INSERT OR IGNORE INTO peers(peer) VALUES(?1)",
                params![peer],
            )
            .map_err(db)?;
            tx.execute(
                "UPDATE peers SET quarantined = 1 WHERE peer = ?1",
                params![peer],
            )
            .map_err(db)?;
            Self::audit_tx(
                &tx,
                "honey_token_alert",
                peer,
                ns,
                &serde_json::json!({"token": tok}),
            )?;
            tx.commit().map_err(db)?;
            return Err(MeshError("peer_quarantined"));
        }
        let all = self.claims(ns)?;
        Ok(all
            .into_iter()
            .filter(|(_, c)| c.subject.contains(needle) || c.object.contains(needle))
            .take(100)
            .collect())
    }

    // ------------------------------------------------------------------ task claims

    /// Receives a task-claim beacon (signature and sender checked).
    pub fn receive_task_claim(&mut self, c: &TaskClaim) -> Result<()> {
        let node: [u8; 32] = parse_hex(&c.node)?;
        let _: [u8; 32] = parse_hex(&c.target)?;
        let sig: [u8; 64] = parse_hex(&c.sig)?;
        let known = c.node == self.me.public_hex()
            || self.cfg.peers.iter().any(|p| p.node_pubkey == c.node);
        if !known || self.revoked(&c.node)? {
            return Err(MeshError("peer_not_allowed"));
        }
        if !identity::verify(&node, Purpose::TaskClaim, &c.body(), &sig) {
            return Err(MeshError("task_claim_sig"));
        }
        // Newer beacons replace older ones for the same target and node only.
        self.conn
            .execute(
                "INSERT INTO task_claims(target, node, progress, total, updated_ms, expires_ms, sig) VALUES(?1,?2,?3,?4,?5,?6,?7)
                 ON CONFLICT(target) DO UPDATE SET node=excluded.node, progress=excluded.progress, total=excluded.total,
                   updated_ms=excluded.updated_ms, expires_ms=excluded.expires_ms, sig=excluded.sig
                 WHERE task_claims.node = excluded.node AND excluded.updated_ms >= task_claims.updated_ms
                    OR task_claims.expires_ms <= excluded.updated_ms",
                params![c.target, c.node, c.progress, c.total, c.updated_ms as i64, c.expires_ms as i64, c.sig],
            )
            .map_err(db)?;
        Ok(())
    }

    /// Checks whether this node may start work on `target` at `now_ms` (`CAP-239`). Returns the
    /// other node's live claim when someone else is already on it.
    pub fn duplicate_effort(&self, target: &str, now_ms: u64) -> Result<Option<TaskClaim>> {
        let c = self
            .conn
            .query_row(
                "SELECT target, node, progress, total, updated_ms, expires_ms, sig FROM task_claims WHERE target = ?1",
                params![target],
                |r| {
                    Ok(TaskClaim {
                        target: r.get(0)?,
                        node: r.get(1)?,
                        progress: r.get(2)?,
                        total: r.get(3)?,
                        updated_ms: r.get::<_, i64>(4)? as u64,
                        expires_ms: r.get::<_, i64>(5)? as u64,
                        sig: r.get(6)?,
                    })
                },
            )
            .optional()
            .map_err(db)?;
        Ok(c.filter(|c| c.node != self.me.public_hex() && c.expires_ms > now_ms))
    }

    /// Counts for status / telemetry.
    pub fn status(&self) -> Result<BTreeMap<String, i64>> {
        let mut m = BTreeMap::new();
        for (k, sql) in [
            (
                "items_active",
                "SELECT COUNT(*) FROM items WHERE state='active'",
            ),
            (
                "items_quarantine",
                "SELECT COUNT(*) FROM items WHERE state='quarantine'",
            ),
            (
                "items_tombstoned",
                "SELECT COUNT(*) FROM items WHERE state='tombstoned'",
            ),
            ("skills", "SELECT COUNT(*) FROM skills"),
            (
                "cells_mounted",
                "SELECT COUNT(DISTINCT cell_id) FROM cells WHERE mounted=1",
            ),
            ("tombstones", "SELECT COUNT(*) FROM tombstones"),
            ("conflicts", "SELECT COUNT(*) FROM links"),
            ("audit_events", "SELECT COUNT(*) FROM mesh_audit_log"),
        ] {
            m.insert(
                k.to_string(),
                self.conn.query_row(sql, [], |r| r.get(0)).map_err(db)?,
            );
        }
        Ok(m)
    }

    /// Direct connection access for the `.nxbrain` backup (read-only use).
    /// Mutable connection for crate modules that keep their own tables (dp.rs, sweep.rs ...).
    pub(crate) fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    pub(crate) fn conn(&self) -> &Connection {
        &self.conn
    }
}

/// Trust score: Laplace-smoothed pass rate where a failure weighs three passes, so repeated
/// quarantine failures decay trust quickly (`CAP-221`).
pub fn trust_of(passes: i64, fails: i64) -> f64 {
    (passes as f64 + 1.0) / (passes as f64 + 3.0 * fails as f64 + 2.0)
}

fn audit_hash(
    prev: &str,
    seq: i64,
    ts: i64,
    event: &str,
    peer: &str,
    ns: &str,
    detail: &str,
) -> String {
    hex::encode(crate::sha256(&[
        b"nexus-mesh-audit-v1",
        prev.as_bytes(),
        &seq.to_le_bytes(),
        &ts.to_le_bytes(),
        event.as_bytes(),
        peer.as_bytes(),
        ns.as_bytes(),
        detail.as_bytes(),
    ]))
}
