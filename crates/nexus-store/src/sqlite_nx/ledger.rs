// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/ledger.rs
// Purpose: Bitemporal evidence ledger (CAP-243), contradiction / support graph (CAP-258)
//          and byte-exact multi-hop provenance lineage (CAP-257) for SQLite-NX.
//          Valid time   = when a fact is true in the world  [valid_from, valid_until)
//          Transaction time = when the ledger believed it    [recorded_at, superseded_at)
//          Nothing is overwritten: a correction supersedes the old row (closing its
//          transaction time) and links new -> old with a `supersedes` edge, so any
//          "what did we believe at time T about time V" question can be answered.
// Inputs:  tenant, claim fields, source bytes, timestamps (ms since epoch) from callers.
// Outputs: claims, entity views with open contradictions, lineage hops, seal reports.
// Security controls:
//   - CWE-89: bound parameters only.  CWE-20: allow-listed ids, relations, sizes, spans.
//   - NIST SI-7 / AU-10: each row carries HMAC-SHA256(prev_seal || fields); verify_chain
//     detects edits, deletions, reordering and forged supersessions (CWE-345).
//   - Transactions are IMMEDIATE so the read-max-id / insert pair cannot race (CWE-367).
// Dependencies: rusqlite, ring (HMAC), sha2 (span digests).
// =============================================================================

use super::{validate_tenant, validate_text, SqliteNx, MAX_BODY_BYTES, TIME_MAX};
use crate::StoreError;
use ring::hmac;
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// Deepest lineage walk allowed (CWE-400).
pub const MAX_LINEAGE_HOPS: usize = 16;

/// Byte range of a source artifact that supports a claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpanRef {
    pub artifact_id: String,
    /// Inclusive start byte offset.
    pub start_byte: usize,
    /// Exclusive end byte offset (must be > start_byte).
    pub end_byte: usize,
}

/// Exact provenance stored with a claim (CAP-257).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Provenance {
    pub artifact_id: String,
    pub start_byte: usize,
    pub end_byte: usize,
    /// 1-indexed line of the first byte.
    pub line_start: usize,
    /// 1-indexed line of the last byte.
    pub line_end: usize,
    /// SHA-256 (hex) of exactly bytes[start_byte..end_byte].
    pub span_sha256: String,
}

/// What a caller supplies to record a claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimInput {
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub valid_from: i64,
    /// None = still valid (open-ended).
    pub valid_until: Option<i64>,
    pub span: Option<SpanRef>,
}

/// A stored claim row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub id: i64,
    pub subject: String,
    pub predicate: String,
    pub object: String,
    pub valid_from: i64,
    /// `TIME_MAX` = open-ended.
    pub valid_until: i64,
    pub recorded_at: i64,
    /// `TIME_MAX` = still believed.
    pub superseded_at: i64,
    pub provenance: Option<Provenance>,
}

/// Claim-to-claim relations a caller may add directly (`supersedes` only comes from
/// [`SqliteNx::supersede_claim`], so it always matches a closed transaction time).
pub const CALLER_RELATIONS: &[&str] = &["supports", "contradicts"];

/// An unresolved contradiction touching an entity view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenContradiction {
    pub edge_id: i64,
    pub claim_a: i64,
    pub claim_b: i64,
    /// The claim on the other side when it is not part of the view's own claims.
    pub counterpart: Option<Claim>,
}

/// Claims about one subject as of (valid_at, known_at), plus every contradiction edge that
/// was open at known_at and touches them. Contradictions are preserved, never resolved silently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityView {
    pub claims: Vec<Claim>,
    pub open_contradictions: Vec<OpenContradiction>,
}

/// One step of a lineage walk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LineageHop {
    pub claim_id: i64,
    pub hop: usize,
    pub provenance: Option<Provenance>,
    /// True when the source bytes still hash to `span_sha256` (false = source drifted).
    pub span_ok: bool,
}

/// Result of a seal-chain check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealReport {
    pub rows_checked: usize,
    /// Claim ids whose seal, chain link or supersession record does not verify.
    pub broken: Vec<i64>,
}

fn valid_artifact_id(id: &str) -> Result<(), StoreError> {
    let ok = !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':' | b'/'))
        && !id.contains("..");
    if ok {
        Ok(())
    } else {
        Err(StoreError::Validation(
            "artifact_id must match [A-Za-z0-9_.:/-]{1,128} without '..'".into(),
        ))
    }
}

/// Length-prefixed field encoding, so ("a|b","c") and ("a","b|c") seal differently.
fn push_field(buf: &mut Vec<u8>, f: &[u8]) {
    buf.extend_from_slice(&(f.len() as u64).to_le_bytes());
    buf.extend_from_slice(f);
}

#[allow(clippy::too_many_arguments)]
fn seal_bytes(
    key: &hmac::Key,
    tenant: &str,
    id: i64,
    c: &ClaimInput,
    valid_until: i64,
    recorded_at: i64,
    prov: &Option<Provenance>,
    prev_seal: &str,
) -> String {
    let mut m = Vec::with_capacity(256);
    for f in [
        tenant.as_bytes(),
        &id.to_le_bytes(),
        c.subject.as_bytes(),
        c.predicate.as_bytes(),
        c.object.as_bytes(),
        &c.valid_from.to_le_bytes(),
        &valid_until.to_le_bytes(),
        &recorded_at.to_le_bytes(),
        prev_seal.as_bytes(),
    ] {
        push_field(&mut m, f);
    }
    match prov {
        Some(p) => {
            push_field(&mut m, p.artifact_id.as_bytes());
            push_field(&mut m, &(p.start_byte as u64).to_le_bytes());
            push_field(&mut m, &(p.end_byte as u64).to_le_bytes());
            push_field(&mut m, p.span_sha256.as_bytes());
        }
        None => push_field(&mut m, b"-"),
    }
    // SECURITY: keyed MAC (HMAC-SHA256, FIPS 198-1) so a local script cannot re-seal edits.
    hex::encode(hmac::sign(key, &m).as_ref())
}

/// Constant-time equality for equal-length tags (length itself is public).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 1-indexed line containing byte `pos`.
pub fn line_of(bytes: &[u8], pos: usize) -> usize {
    1 + bytes[..pos.min(bytes.len())]
        .iter()
        .filter(|&&b| b == b'\n')
        .count()
}

fn row_to_claim(r: &rusqlite::Row<'_>) -> rusqlite::Result<Claim> {
    let artifact: Option<String> = r.get(9)?;
    let provenance = match artifact {
        Some(artifact_id) => Some(Provenance {
            artifact_id,
            start_byte: r.get::<_, i64>(10)? as usize,
            end_byte: r.get::<_, i64>(11)? as usize,
            line_start: r.get::<_, i64>(12)? as usize,
            line_end: r.get::<_, i64>(13)? as usize,
            span_sha256: r.get(14)?,
        }),
        None => None,
    };
    Ok(Claim {
        id: r.get(0)?,
        subject: r.get(1)?,
        predicate: r.get(2)?,
        object: r.get(3)?,
        valid_from: r.get(4)?,
        valid_until: r.get(5)?,
        recorded_at: r.get(6)?,
        superseded_at: r.get(7)?,
        provenance,
    })
}

const CLAIM_COLS: &str = "id, subject, predicate, object, valid_from, valid_until, recorded_at, \
     superseded_at, prev_seal, source_artifact, span_start, span_end, line_start, line_end, span_sha256";

impl SqliteNx {
    /// Stores an immutable source artifact used for claim provenance; returns its SHA-256 hex.
    ///
    /// # Errors
    /// `Validation` for a bad id, empty/oversized bytes, or an id already bound to other bytes
    /// (sources are content-pinned: replacing them would silently move every span).
    pub fn put_source(
        &self,
        tenant: &str,
        artifact_id: &str,
        bytes: &[u8],
    ) -> Result<String, StoreError> {
        validate_tenant(tenant)?;
        valid_artifact_id(artifact_id)?;
        if bytes.is_empty() || bytes.len() > MAX_BODY_BYTES {
            return Err(StoreError::Validation("source must be 1..=1 MiB".into()));
        }
        let digest = hex::encode(Sha256::digest(bytes));
        let conn = self.lock();
        let existing: Option<String> = conn
            .query_row(
                "SELECT sha256 FROM nx_sources WHERE tenant = ?1 AND artifact_id = ?2",
                params![tenant, artifact_id],
                |r| r.get(0),
            )
            .optional()?;
        match existing {
            Some(d) if d == digest => Ok(digest),
            Some(_) => Err(StoreError::Validation(
                "artifact_id already holds different bytes".into(),
            )),
            None => {
                conn.execute(
                    "INSERT INTO nx_sources (tenant, artifact_id, bytes, sha256) VALUES (?1, ?2, ?3, ?4)",
                    params![tenant, artifact_id, bytes, digest],
                )?;
                Ok(digest)
            }
        }
    }

    /// Validates a claim input and resolves its span into full provenance.
    fn prepare_claim(
        tx: &rusqlite::Connection,
        tenant: &str,
        c: &ClaimInput,
    ) -> Result<(i64, Option<Provenance>), StoreError> {
        validate_text("subject", &c.subject, 512)?;
        validate_text("predicate", &c.predicate, 256)?;
        validate_text("object", &c.object, MAX_BODY_BYTES)?;
        let valid_until = c.valid_until.unwrap_or(TIME_MAX);
        if c.valid_from >= valid_until {
            return Err(StoreError::Validation(
                "valid_from must be < valid_until".into(),
            ));
        }
        let prov = match &c.span {
            None => None,
            Some(s) => {
                valid_artifact_id(&s.artifact_id)?;
                let bytes: Option<Vec<u8>> = tx
                    .query_row(
                        "SELECT bytes FROM nx_sources WHERE tenant = ?1 AND artifact_id = ?2",
                        params![tenant, s.artifact_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                let bytes = bytes.ok_or_else(|| StoreError::NotFound("source artifact".into()))?;
                // SECURITY: span bounds checked before slicing (CWE-125).
                if s.start_byte >= s.end_byte || s.end_byte > bytes.len() {
                    return Err(StoreError::Validation("span out of range".into()));
                }
                Some(Provenance {
                    artifact_id: s.artifact_id.clone(),
                    start_byte: s.start_byte,
                    end_byte: s.end_byte,
                    line_start: line_of(&bytes, s.start_byte),
                    line_end: line_of(&bytes, s.end_byte - 1),
                    span_sha256: hex::encode(Sha256::digest(&bytes[s.start_byte..s.end_byte])),
                })
            }
        };
        Ok((valid_until, prov))
    }

    fn insert_claim_tx(
        &self,
        tx: &rusqlite::Connection,
        tenant: &str,
        c: &ClaimInput,
        now: i64,
    ) -> Result<i64, StoreError> {
        let (valid_until, prov) = Self::prepare_claim(tx, tenant, c)?;
        if now == TIME_MAX {
            return Err(StoreError::Validation("now out of range".into()));
        }
        let id: i64 = tx.query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM nx_claims", [], |r| {
            r.get(0)
        })?;
        let prev: String = tx
            .query_row(
                "SELECT seal FROM nx_claims WHERE tenant = ?1 ORDER BY id DESC LIMIT 1",
                params![tenant],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or_else(|| "genesis".to_string());
        let seal = seal_bytes(
            self.seal_key(),
            tenant,
            id,
            c,
            valid_until,
            now,
            &prov,
            &prev,
        );
        // SECURITY: every value bound (CWE-89).
        tx.execute(
            "INSERT INTO nx_claims (id, tenant, subject, predicate, object, valid_from, valid_until, \
             recorded_at, superseded_at, source_artifact, span_start, span_end, line_start, line_end, \
             span_sha256, prev_seal, seal) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
            params![
                id,
                tenant,
                c.subject,
                c.predicate,
                c.object,
                c.valid_from,
                valid_until,
                now,
                TIME_MAX,
                prov.as_ref().map(|p| p.artifact_id.clone()),
                prov.as_ref().map(|p| p.start_byte as i64),
                prov.as_ref().map(|p| p.end_byte as i64),
                prov.as_ref().map(|p| p.line_start as i64),
                prov.as_ref().map(|p| p.line_end as i64),
                prov.as_ref().map(|p| p.span_sha256.clone()),
                prev,
                seal
            ],
        )?;
        Ok(id)
    }

    /// Records a new claim with transaction time `now`. Returns its id.
    ///
    /// # Security
    /// Validates every field and span; seals the row into the tenant's HMAC chain.
    pub fn record_claim(&self, tenant: &str, c: &ClaimInput, now: i64) -> Result<i64, StoreError> {
        validate_tenant(tenant)?;
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        let id = self.insert_claim_tx(&tx, tenant, c, now)?;
        tx.commit()?;
        Ok(id)
    }

    /// Corrects a believed claim: closes `old_id`'s transaction time at `now`, records the
    /// replacement with `recorded_at = now`, and links replacement -supersedes-> old.
    /// The old row stays queryable for any `known_at < now`.
    ///
    /// # Errors
    /// `NotFound` for a claim outside this tenant, `Validation` when it is already superseded
    /// or `now` is not after its recorded_at.
    pub fn supersede_claim(
        &self,
        tenant: &str,
        old_id: i64,
        c: &ClaimInput,
        now: i64,
    ) -> Result<i64, StoreError> {
        validate_tenant(tenant)?;
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        let row: Option<(i64, i64)> = tx
            .query_row(
                "SELECT recorded_at, superseded_at FROM nx_claims WHERE tenant = ?1 AND id = ?2",
                params![tenant, old_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (recorded_at, superseded_at) =
            row.ok_or_else(|| StoreError::NotFound("claim".into()))?;
        if superseded_at != TIME_MAX {
            return Err(StoreError::Validation("claim already superseded".into()));
        }
        if now <= recorded_at {
            return Err(StoreError::Validation(
                "now must be after the claim's recorded_at".into(),
            ));
        }
        let new_id = self.insert_claim_tx(&tx, tenant, c, now)?;
        tx.execute(
            "UPDATE nx_claims SET superseded_at = ?1 WHERE tenant = ?2 AND id = ?3",
            params![now, tenant, old_id],
        )?;
        tx.execute(
            "INSERT INTO nx_claim_edges (tenant, from_claim, to_claim, relation, recorded_at) \
             VALUES (?1, ?2, ?3, 'supersedes', ?4)",
            params![tenant, new_id, old_id, now],
        )?;
        tx.commit()?;
        Ok(new_id)
    }

    /// Adds a `supports` or `contradicts` edge between two claims of the same tenant.
    pub fn link_claims(
        &self,
        tenant: &str,
        from: i64,
        to: i64,
        relation: &str,
        now: i64,
    ) -> Result<i64, StoreError> {
        validate_tenant(tenant)?;
        if !CALLER_RELATIONS.contains(&relation) {
            return Err(StoreError::Validation(
                "relation must be supports or contradicts".into(),
            ));
        }
        if from == to {
            return Err(StoreError::Validation(
                "a claim cannot relate to itself".into(),
            ));
        }
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, TransactionBehavior::Immediate)?;
        // SECURITY: both endpoints must belong to this tenant (no cross-tenant edges, CWE-639).
        let n: i64 = tx.query_row(
            "SELECT COUNT(*) FROM nx_claims WHERE tenant = ?1 AND id IN (?2, ?3)",
            params![tenant, from, to],
            |r| r.get(0),
        )?;
        if n != 2 {
            return Err(StoreError::NotFound("claim".into()));
        }
        tx.execute(
            "INSERT INTO nx_claim_edges (tenant, from_claim, to_claim, relation, recorded_at) VALUES (?1,?2,?3,?4,?5)",
            params![tenant, from, to, relation, now],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        Ok(id)
    }

    /// Marks a contradiction edge resolved at `now` (it stays visible for earlier known_at).
    pub fn resolve_contradiction(
        &self,
        tenant: &str,
        edge_id: i64,
        now: i64,
    ) -> Result<(), StoreError> {
        validate_tenant(tenant)?;
        let n = self.lock().execute(
            "UPDATE nx_claim_edges SET resolved_at = ?1 WHERE tenant = ?2 AND id = ?3 \
             AND relation = 'contradicts' AND resolved_at IS NULL AND recorded_at < ?1",
            params![now, tenant, edge_id],
        )?;
        if n == 1 {
            Ok(())
        } else {
            Err(StoreError::NotFound("open contradiction edge".into()))
        }
    }

    /// Point-in-time query: claims about `subject` (optionally one predicate) that were true at
    /// `valid_at` according to what the ledger believed at `known_at`.
    pub fn claims_as_of(
        &self,
        tenant: &str,
        subject: &str,
        predicate: Option<&str>,
        valid_at: i64,
        known_at: i64,
    ) -> Result<Vec<Claim>, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        // SECURITY: CLAIM_COLS is a compile-time constant; all values are bound parameters (CWE-89).
        let sql = format!(
            "SELECT {CLAIM_COLS} FROM nx_claims WHERE tenant = ?1 AND subject = ?2 \
             AND (?3 IS NULL OR predicate = ?3) AND valid_from <= ?4 AND ?4 < valid_until \
             AND recorded_at <= ?5 AND ?5 < superseded_at ORDER BY id"
        );
        let mut st = conn.prepare(&sql)?;
        let rows = st
            .query_map(
                params![tenant, subject, predicate, valid_at, known_at],
                row_to_claim,
            )?
            .collect::<Result<Vec<_>, _>>()?;
        // Telemetry (off unless enabled): claims in the point-in-time view; never their text (CWE-200).
        crate::telemetry::publish(
            "db.ledger",
            "as_of",
            crate::telemetry::TelemetryKind::Progress,
            rows.len() as f64,
            None,
            true,
        );
        Ok(rows)
    }

    fn claim_by_id(
        conn: &rusqlite::Connection,
        tenant: &str,
        id: i64,
    ) -> Result<Option<Claim>, StoreError> {
        // SECURITY: CLAIM_COLS is a compile-time constant; values bound (CWE-89).
        let sql = format!("SELECT {CLAIM_COLS} FROM nx_claims WHERE tenant = ?1 AND id = ?2");
        Ok(conn
            .query_row(&sql, params![tenant, id], row_to_claim)
            .optional()?)
    }

    /// Entity view (CAP-258): the subject's claims as of (valid_at, known_at) plus every
    /// `contradicts` edge recorded by known_at, unresolved at known_at, touching one of them.
    pub fn entity_view(
        &self,
        tenant: &str,
        subject: &str,
        valid_at: i64,
        known_at: i64,
    ) -> Result<EntityView, StoreError> {
        let claims = self.claims_as_of(tenant, subject, None, valid_at, known_at)?;
        let ids: BTreeSet<i64> = claims.iter().map(|c| c.id).collect();
        let conn = self.lock();
        let mut st = conn.prepare(
            "SELECT id, from_claim, to_claim FROM nx_claim_edges WHERE tenant = ?1 AND relation = 'contradicts' \
             AND recorded_at <= ?2 AND (resolved_at IS NULL OR resolved_at > ?2) ORDER BY id",
        )?;
        let edges = st
            .query_map(params![tenant, known_at], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut open = Vec::new();
        for (edge_id, a, b) in edges {
            if !(ids.contains(&a) || ids.contains(&b)) {
                continue;
            }
            let other = if ids.contains(&a) { b } else { a };
            let counterpart = if ids.contains(&other) {
                None
            } else {
                Self::claim_by_id(&conn, tenant, other)?
            };
            open.push(OpenContradiction {
                edge_id,
                claim_a: a,
                claim_b: b,
                counterpart,
            });
        }
        Ok(EntityView {
            claims,
            open_contradictions: open,
        })
    }

    /// Multi-hop provenance lineage (CAP-257): breadth-first over `supports` edges into
    /// `claim_id` (claims that support it, then claims that support those ...), up to
    /// `max_hops` (capped at [`MAX_LINEAGE_HOPS`]). Each hop re-hashes its source span.
    pub fn lineage(
        &self,
        tenant: &str,
        claim_id: i64,
        max_hops: usize,
    ) -> Result<Vec<LineageHop>, StoreError> {
        validate_tenant(tenant)?;
        let max_hops = max_hops.min(MAX_LINEAGE_HOPS);
        let conn = self.lock();
        if Self::claim_by_id(&conn, tenant, claim_id)?.is_none() {
            return Err(StoreError::NotFound("claim".into()));
        }
        let mut seen: BTreeMap<i64, usize> = BTreeMap::new();
        let mut q = VecDeque::from([(claim_id, 0usize)]);
        seen.insert(claim_id, 0);
        let mut st = conn.prepare(
            "SELECT from_claim FROM nx_claim_edges WHERE tenant = ?1 AND to_claim = ?2 AND relation = 'supports' ORDER BY from_claim",
        )?;
        while let Some((c, h)) = q.pop_front() {
            if h == max_hops {
                continue;
            }
            let ups = st
                .query_map(params![tenant, c], |r| r.get::<_, i64>(0))?
                .collect::<Result<Vec<_>, _>>()?;
            for u in ups {
                if let std::collections::btree_map::Entry::Vacant(e) = seen.entry(u) {
                    e.insert(h + 1);
                    q.push_back((u, h + 1));
                }
            }
        }
        drop(st);
        let mut out = Vec::new();
        let mut order: Vec<(usize, i64)> = seen.iter().map(|(&id, &h)| (h, id)).collect();
        order.sort();
        for (hop, id) in order {
            let claim = Self::claim_by_id(&conn, tenant, id)?
                .ok_or_else(|| StoreError::NotFound("claim".into()))?;
            let span_ok = match &claim.provenance {
                None => false,
                Some(p) => {
                    let bytes: Option<Vec<u8>> = conn
                        .query_row(
                            "SELECT bytes FROM nx_sources WHERE tenant = ?1 AND artifact_id = ?2",
                            params![tenant, p.artifact_id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    bytes.is_some_and(|b| {
                        p.end_byte <= b.len()
                            && hex::encode(Sha256::digest(&b[p.start_byte..p.end_byte]))
                                == p.span_sha256
                    })
                }
            };
            out.push(LineageHop {
                claim_id: id,
                hop,
                provenance: claim.provenance,
                span_ok,
            });
        }
        Ok(out)
    }

    /// Re-verifies the tenant's whole seal chain and every supersession.
    ///
    /// A row is reported when: its HMAC does not match its fields; its prev_seal is not the
    /// previous row's seal; it is marked superseded without a matching `supersedes` edge from
    /// a claim recorded at exactly that time; or a `supersedes` edge points at a row that is
    /// not closed at the edge time.
    pub fn verify_chain(&self, tenant: &str) -> Result<SealReport, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        // SECURITY: CLAIM_COLS is a compile-time constant; values bound (CWE-89).
        let sql = format!("SELECT {CLAIM_COLS}, seal FROM nx_claims WHERE tenant = ?1 ORDER BY id");
        let mut st = conn.prepare(&sql)?;
        let rows = st
            .query_map(params![tenant], |r| {
                Ok((
                    row_to_claim(r)?,
                    r.get::<_, String>(8)?,
                    r.get::<_, String>(15)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        let mut sup = conn.prepare(
            "SELECT e.to_claim, e.recorded_at, n.recorded_at FROM nx_claim_edges e \
             JOIN nx_claims n ON n.id = e.from_claim WHERE e.tenant = ?1 AND e.relation = 'supersedes'",
        )?;
        let edges: BTreeMap<i64, (i64, i64)> = sup
            .query_map(params![tenant], |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    (r.get::<_, i64>(1)?, r.get::<_, i64>(2)?),
                ))
            })?
            .collect::<Result<_, _>>()?;
        let mut broken = BTreeSet::new();
        let mut prev = "genesis".to_string();
        for (c, prev_seal, seal) in &rows {
            let input = ClaimInput {
                subject: c.subject.clone(),
                predicate: c.predicate.clone(),
                object: c.object.clone(),
                valid_from: c.valid_from,
                valid_until: None,
                span: None,
            };
            let want = seal_bytes(
                self.seal_key(),
                tenant,
                c.id,
                &input,
                c.valid_until,
                c.recorded_at,
                &c.provenance,
                prev_seal,
            );
            // SECURITY: constant-time compare of MAC tags (CWE-208).
            let mac_ok = ct_eq(want.as_bytes(), seal.as_bytes());
            if !mac_ok || *prev_seal != prev {
                broken.insert(c.id);
            }
            let sup_ok = match edges.get(&c.id) {
                None => c.superseded_at == TIME_MAX,
                Some(&(edge_t, new_rec)) => c.superseded_at == edge_t && new_rec == edge_t,
            };
            if !sup_ok {
                broken.insert(c.id);
            }
            prev = seal.clone();
        }
        Ok(SealReport {
            rows_checked: rows.len(),
            broken: broken.into_iter().collect(),
        })
    }
}
