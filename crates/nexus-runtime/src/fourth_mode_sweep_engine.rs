// =============================================================================
// File: crates/nexus-runtime/src/fourth_mode_sweep_engine.rs
// @security NIST SP 800-53 SI-7 / SI-10 / SC-13 / AU-9 / AU-10 / CP-10, NIST SSDF PW.5 / PW.8,
//           OWASP ASVS L2 V5.1 / V6 / V12, CWE-20 / CWE-22 / CWE-89 / CWE-345 / CWE-347 / CWE-367 /
//           CWE-400 / CWE-502
// Purpose: Fourth Model Mode, Domain II sweep engine built 2026-12-07 on top of
//          `fourth_mode::ProgressiveModelCycler` (opt-in; the default runtime path does not call it).
//            - persistent SQLite sweep cursor                                       (CAP-041)
//            - atomic, size-bounded, integrity-tagged checkpoint files + resume       (CAP-045)
//            - signed cross-device migration bundle                                  (CAP-046)
//            - novelty-first (farthest-centroid) slice ordering                      (CAP-047)
//            - cumulative SQLite audit / evidence ledger                             (CAP-051)
//            - finding de-duplication + contradiction resolution                     (CAP-052)
//            - adaptive slice widening on high surprise                               (CAP-054)
//            - coupled weight-slice + dataset-shard co-cycling                        (CAP-058)
//            - cortical atlas tagging                                                 (CAP-059)
//            - pinned + background hybrid scheduling                                  (CAP-060)
//            - saturation auto-stop                                                   (CAP-062)
//            - mid-sweep priority injection                                           (CAP-063)
//            - tournament bracket selection                                           (CAP-066)
//            - longitudinal health drift                                              (CAP-068)
//            - zero-allocation arena recycling                                        (CAP-069)
//            - speculative next-slice prefetch                                        (CAP-070)
//            - sub-slice micro-cycling                                                (CAP-072)
//            - slice presets book                                                     (CAP-074)
//            - dead-slice detection + compression                                     (CAP-075)
//            - retroactive re-evaluation of prompt history                            (CAP-076)
//            - weighted importance sampling over the dataset ledger                   (CAP-077)
//            - failure-resilient handover queue                                       (CAP-078)
//            - multi-model federation cycling                                         (CAP-080)
// Scope:   planning and bookkeeping for sweeps at unit scale. It does not run a model; real model
//          sweeps over data are `crate::sweep_exec`. 600B-scale behaviour is a PC-pass item.
// Inputs:  sweep ids, findings, file paths chosen by the local operator (checkpoint dir, SQLite file).
// Dependencies: rusqlite (workspace pin, bundled SQLite; parameterized SQL only), ring (Ed25519),
//          sha2/hex, serde_json. No new crates.
// =============================================================================

use crate::error::{Result, RuntimeError};
use crate::fourth_mode::{ProgressiveModelCycler, SliceSwarmConfig, SweepCheckpoint, SweepFinding};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::{Path, PathBuf};

fn bad(msg: impl Into<String>) -> RuntimeError {
    RuntimeError::InvalidInput(msg.into())
}

/// Allow-list for sweep ids used in file names and SQL keys (CWE-20, CWE-22).
pub fn validate_sweep_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 128
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        || id.starts_with('.')
    {
        return Err(bad(
            "sweep id must be 1..=128 chars of [A-Za-z0-9_.-] and not start with '.'",
        ));
    }
    Ok(())
}

/// Rebuilds a cycler from a checkpoint and the slice configuration it was made with.
/// Every field is cross-checked against the re-computed plan, so a checkpoint for a different
/// model size or slice size is refused (CWE-20, CWE-345).
pub fn resume_from_checkpoint(
    ckpt: &SweepCheckpoint,
    config: SliceSwarmConfig,
) -> Result<ProgressiveModelCycler> {
    validate_sweep_id(&ckpt.sweep_id)?;
    if (config.total_model_b - ckpt.total_model_b).abs() > 1e-9
        || (config.slice_size_b - ckpt.slice_size_b).abs() > 1e-9
    {
        return Err(bad("checkpoint does not match the slice configuration"));
    }
    let mut c = ProgressiveModelCycler::new(
        ckpt.sweep_id.clone(),
        ckpt.workspace_id.clone(),
        config,
        ckpt.policy,
    )?;
    if ckpt.total_slices != c.allocation.total_slices_count
        || ckpt.visited_bitmap.len() != ckpt.total_slices
        || ckpt.cursor_position >= ckpt.total_slices.max(1)
        || ckpt.ssm_recurrent_state_h.len() != c.ssm_recurrent_state_h.len()
        || ckpt.ssm_recurrent_state_h.iter().any(|v| !v.is_finite())
    {
        return Err(bad("checkpoint fields are inconsistent"));
    }
    c.cursor_position = ckpt.cursor_position;
    c.visited_bitmap = ckpt.visited_bitmap.clone();
    c.ssm_recurrent_state_h = ckpt.ssm_recurrent_state_h.clone();
    Ok(c)
}

// =============================================================================
// CAP-041: persistent SQLite sweep cursor
// =============================================================================

/// Durable cursor store: one row per sweep, survives process restarts and reboots.
pub struct SweepCursorStore {
    conn: rusqlite::Connection,
}

fn sql_err(e: rusqlite::Error) -> RuntimeError {
    RuntimeError::Format(format!("sqlite: {e}"))
}

impl SweepCursorStore {
    /// Opens (or creates) the store at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        let conn = rusqlite::Connection::open(path).map_err(sql_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS sweep_cursor (
                 sweep_id TEXT PRIMARY KEY,
                 checkpoint_json TEXT NOT NULL,
                 updated_unix INTEGER NOT NULL);",
        )
        .map_err(sql_err)?;
        Ok(Self { conn })
    }

    /// Upserts the cursor (the full checkpoint JSON) for the cycler.
    pub fn save(&self, cycler: &ProgressiveModelCycler) -> Result<()> {
        validate_sweep_id(&cycler.sweep_id)?;
        let json = serde_json::to_string(&cycler.export_checkpoint())?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        // SECURITY: parameterized statement; no SQL built from input (CWE-89).
        self.conn
            .execute(
                "INSERT INTO sweep_cursor (sweep_id, checkpoint_json, updated_unix) VALUES (?1, ?2, ?3)
                 ON CONFLICT(sweep_id) DO UPDATE SET checkpoint_json=excluded.checkpoint_json, updated_unix=excluded.updated_unix",
                rusqlite::params![cycler.sweep_id, json, now],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    /// Loads a stored cursor and resumes it with `config`.
    pub fn load(
        &self,
        sweep_id: &str,
        config: SliceSwarmConfig,
    ) -> Result<Option<ProgressiveModelCycler>> {
        validate_sweep_id(sweep_id)?;
        let mut stmt = self
            .conn
            .prepare("SELECT checkpoint_json FROM sweep_cursor WHERE sweep_id = ?1")
            .map_err(sql_err)?;
        let mut rows = stmt.query(rusqlite::params![sweep_id]).map_err(sql_err)?;
        match rows.next().map_err(sql_err)? {
            Some(row) => {
                let json: String = row.get(0).map_err(sql_err)?;
                let ckpt: SweepCheckpoint = serde_json::from_str(&json)?;
                Ok(Some(resume_from_checkpoint(&ckpt, config)?))
            }
            None => Ok(None),
        }
    }
}

// =============================================================================
// CAP-045: atomic per-slice checkpoint files
// =============================================================================

/// Largest checkpoint file accepted (encyclopedia: `< 16 MB`).
pub const CHECKPOINT_MAX_BYTES: usize = 16 * 1024 * 1024;
const CKPT_MAGIC: &[u8] = b"NXSWEEPCKPT1\n";

/// Writes `ckpt` to `<dir>/<sweep_id>.nxckpt` atomically: temp file, fsync, rename, fsync dir.
/// A crash leaves either the old file or the new one, never a torn file (CWE-367 / CP-10).
/// Format: magic | JSON | 32-byte SHA-256 of magic+JSON.
pub fn write_checkpoint_atomic(dir: &Path, ckpt: &SweepCheckpoint) -> Result<PathBuf> {
    use std::io::Write;
    validate_sweep_id(&ckpt.sweep_id)?;
    let json = serde_json::to_vec(ckpt)?;
    let mut body = Vec::with_capacity(CKPT_MAGIC.len() + json.len() + 32);
    body.extend_from_slice(CKPT_MAGIC);
    body.extend_from_slice(&json);
    let tag = Sha256::digest(&body);
    body.extend_from_slice(&tag);
    if body.len() > CHECKPOINT_MAX_BYTES {
        return Err(bad("checkpoint exceeds the 16 MB bound"));
    }
    let final_path = dir.join(format!("{}.nxckpt", ckpt.sweep_id));
    let tmp = dir.join(format!(".{}.nxckpt.tmp", ckpt.sweep_id));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&body)?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, &final_path)?;
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(final_path)
}

/// Reads and verifies a checkpoint file (size cap, magic, integrity tag).
pub fn read_checkpoint(path: &Path) -> Result<SweepCheckpoint> {
    let meta = std::fs::metadata(path)?;
    if meta.len() as usize > CHECKPOINT_MAX_BYTES {
        return Err(bad("checkpoint file too large"));
    }
    let bytes = std::fs::read(path)?;
    if bytes.len() < CKPT_MAGIC.len() + 32 || !bytes.starts_with(CKPT_MAGIC) {
        return Err(bad("not a sweep checkpoint"));
    }
    let (body, tag) = bytes.split_at(bytes.len() - 32);
    if Sha256::digest(body).as_slice() != tag {
        return Err(bad("checkpoint integrity tag mismatch (torn or altered)"));
    }
    Ok(serde_json::from_slice(&body[CKPT_MAGIC.len()..])?)
}

// =============================================================================
// CAP-046: signed cross-device migration bundle
// =============================================================================

/// Everything a second device needs to finish a sweep: config, checkpoint, findings; signed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SweepMigrationBundle {
    pub format: String,
    pub config: SliceSwarmConfig,
    pub checkpoint: SweepCheckpoint,
    pub findings: Vec<SweepFinding>,
    pub source_public_key_hex: String,
    pub signature_hex: String,
}

const MIGRATION_DOMAIN: &[u8] = b"NEXUS-SWEEP-MIGRATION-V1\n";

fn migration_signed_bytes(
    config: &SliceSwarmConfig,
    ckpt: &SweepCheckpoint,
    findings: &[SweepFinding],
) -> Result<Vec<u8>> {
    let mut v = MIGRATION_DOMAIN.to_vec();
    v.extend(serde_json::to_vec(&(config, ckpt, findings))?);
    Ok(v)
}

/// Exports a migration bundle signed with the source device's Ed25519 key (PKCS#8).
pub fn export_migration_bundle(
    c: &ProgressiveModelCycler,
    pkcs8: &[u8],
) -> Result<SweepMigrationBundle> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8)
        .map_err(|_| RuntimeError::Security("bad Ed25519 key".into()))?;
    let ckpt = c.export_checkpoint();
    let config = c.allocation.config.clone();
    let sig = kp.sign(&migration_signed_bytes(&config, &ckpt, &c.findings)?);
    // FM-V 2026-12-08 (CAP-907): export step on the telemetry stream (visited slices / total; not done yet).
    let visited = ckpt.visited_bitmap.iter().filter(|v| **v).count();
    crate::telemetry_bus::publish(
        "sweep.migrate",
        &crate::telemetry_bus::id_of(&c.sweep_id),
        crate::telemetry_bus::TelemetryKind::Progress,
        visited as f64,
        Some(ckpt.total_slices as f64),
        false,
    );
    Ok(SweepMigrationBundle {
        format: "nxsweep-migration/v1".into(),
        config,
        checkpoint: ckpt,
        findings: c.findings.clone(),
        source_public_key_hex: hex::encode(kp.public_key().as_ref()),
        signature_hex: hex::encode(sig.as_ref()),
    })
}

/// Imports a bundle on the destination device. The signer must be in `trusted_keys`; the findings
/// must hash to the checkpoint's findings root. Then the sweep continues exactly where it stopped.
pub fn import_migration_bundle(
    b: &SweepMigrationBundle,
    trusted_keys: &[String],
) -> Result<ProgressiveModelCycler> {
    use ring::signature::{UnparsedPublicKey, ED25519};
    if b.format != "nxsweep-migration/v1" {
        return Err(bad("unknown migration format"));
    }
    if !trusted_keys.iter().any(|k| k == &b.source_public_key_hex) {
        return Err(RuntimeError::Security(
            "migration bundle from an untrusted device".into(),
        ));
    }
    let pk = hex::decode(&b.source_public_key_hex).map_err(|_| bad("hex"))?;
    let sig = hex::decode(&b.signature_hex).map_err(|_| bad("hex"))?;
    UnparsedPublicKey::new(&ED25519, pk)
        .verify(
            &migration_signed_bytes(&b.config, &b.checkpoint, &b.findings)?,
            &sig,
        )
        .map_err(|_| RuntimeError::Security("migration bundle signature invalid".into()))?;
    let mut c = resume_from_checkpoint(&b.checkpoint, b.config.clone())?;
    c.findings = b.findings.clone();
    if c.compute_findings_merkle_root() != b.checkpoint.findings_merkle_root {
        return Err(bad("findings do not match the checkpoint root"));
    }
    // FM-V 2026-12-08 (CAP-907): only a verified import (trusted signer, matching findings root) is `done`.
    let visited = c.visited_bitmap.iter().filter(|v| **v).count();
    crate::telemetry_bus::publish(
        "sweep.migrate",
        &crate::telemetry_bus::id_of(&c.sweep_id),
        crate::telemetry_bus::TelemetryKind::Progress,
        visited as f64,
        Some(c.visited_bitmap.len() as f64),
        true,
    );
    Ok(c)
}

/// Slices not yet visited (what the second device still has to run).
pub fn remaining_slices(c: &ProgressiveModelCycler) -> Vec<usize> {
    c.visited_bitmap
        .iter()
        .enumerate()
        .filter(|(_, v)| !**v)
        .map(|(i, _)| i)
        .collect()
}

// =============================================================================
// CAP-047: novelty-first slice ordering
// =============================================================================

/// Orders unvisited slices farthest-first: each next slice maximises its minimum squared distance
/// to every slice already visited or already chosen (ties by lower index). With nothing visited,
/// starts from the slice farthest from the mean centroid.
pub fn novelty_first_order(centroids: &[Vec<f32>], visited: &[bool]) -> Result<Vec<usize>> {
    if centroids.len() != visited.len() || centroids.len() > 100_000 {
        return Err(bad("novelty order: shape"));
    }
    let d = centroids.first().map(|c| c.len()).unwrap_or(0);
    if centroids
        .iter()
        .any(|c| c.len() != d || c.iter().any(|v| !v.is_finite()))
    {
        return Err(bad("novelty order: centroid shape"));
    }
    let dist = |a: &[f32], b: &[f32]| a.iter().zip(b).map(|(x, y)| (x - y) * (x - y)).sum::<f32>();
    let mut chosen: Vec<usize> = (0..visited.len()).filter(|&i| visited[i]).collect();
    let mut left: Vec<usize> = (0..visited.len()).filter(|&i| !visited[i]).collect();
    let mut out = Vec::with_capacity(left.len());
    if chosen.is_empty() && !left.is_empty() {
        let mut mean = vec![0f32; d];
        for c in centroids {
            for (m, v) in mean.iter_mut().zip(c) {
                *m += v / centroids.len() as f32;
            }
        }
        let first = *left
            .iter()
            .max_by(|&&a, &&b| {
                dist(&centroids[a], &mean)
                    .total_cmp(&dist(&centroids[b], &mean))
                    .then(b.cmp(&a))
            })
            .unwrap();
        out.push(first);
        chosen.push(first);
        left.retain(|&i| i != first);
    }
    let mut mind: Vec<f32> = left
        .iter()
        .map(|&i| {
            chosen
                .iter()
                .map(|&j| dist(&centroids[i], &centroids[j]))
                .fold(f32::INFINITY, f32::min)
        })
        .collect();
    while !left.is_empty() {
        let (k, _) = mind
            .iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1).then(left[b.0].cmp(&left[a.0])))
            .unwrap();
        let pick = left.remove(k);
        mind.remove(k);
        out.push(pick);
        for (m, &i) in mind.iter_mut().zip(&left) {
            *m = m.min(dist(&centroids[i], &centroids[pick]));
        }
    }
    Ok(out)
}

// =============================================================================
// CAP-051: cumulative SQLite audit & evidence ledger
// =============================================================================

/// Append-only findings ledger across every slice of every sweep. Nothing is merged or dropped on
/// write (non-lossy); consolidation (CAP-052) is a separate read-side pass.
pub struct SweepAuditLedger {
    conn: rusqlite::Connection,
}

impl SweepAuditLedger {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = rusqlite::Connection::open(path).map_err(sql_err)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS sweep_findings (
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 sweep_id TEXT NOT NULL,
                 slice_id INTEGER NOT NULL,
                 target_symbol TEXT NOT NULL,
                 cwe_or_category TEXT NOT NULL,
                 summary TEXT NOT NULL,
                 confidence REAL NOT NULL,
                 proof_artifact_id TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS idx_findings_sweep ON sweep_findings(sweep_id, slice_id);",
        )
        .map_err(sql_err)?;
        Ok(Self { conn })
    }

    /// Appends one finding (bounded text fields, finite confidence in 0..=1).
    pub fn record(&self, sweep_id: &str, f: &SweepFinding) -> Result<()> {
        validate_sweep_id(sweep_id)?;
        if !f.epistemic_confidence.is_finite() || !(0.0..=1.0).contains(&f.epistemic_confidence) {
            return Err(bad("finding confidence must be in 0..=1"));
        }
        for s in [
            &f.target_symbol,
            &f.cwe_or_category,
            &f.summary,
            &f.proof_artifact_id,
        ] {
            if s.len() > 8192 {
                return Err(bad("finding field too long"));
            }
        }
        // SECURITY: parameterized insert (CWE-89).
        self.conn
            .execute(
                "INSERT INTO sweep_findings (sweep_id, slice_id, target_symbol, cwe_or_category, summary, confidence, proof_artifact_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                rusqlite::params![sweep_id, f.slice_id as i64, f.target_symbol, f.cwe_or_category, f.summary, f.epistemic_confidence as f64, f.proof_artifact_id],
            )
            .map_err(sql_err)?;
        Ok(())
    }

    /// All findings of a sweep in insertion order (optionally one slice).
    pub fn findings(&self, sweep_id: &str, slice: Option<usize>) -> Result<Vec<SweepFinding>> {
        validate_sweep_id(sweep_id)?;
        let mut stmt = self
            .conn
            .prepare(
                "SELECT slice_id, target_symbol, cwe_or_category, summary, confidence, proof_artifact_id
                 FROM sweep_findings WHERE sweep_id = ?1 AND (?2 IS NULL OR slice_id = ?2) ORDER BY seq",
            )
            .map_err(sql_err)?;
        let rows = stmt
            .query_map(rusqlite::params![sweep_id, slice.map(|s| s as i64)], |r| {
                Ok(SweepFinding {
                    slice_id: r.get::<_, i64>(0)? as usize,
                    target_symbol: r.get(1)?,
                    cwe_or_category: r.get(2)?,
                    summary: r.get(3)?,
                    epistemic_confidence: r.get::<_, f64>(4)? as f32,
                    proof_artifact_id: r.get(5)?,
                })
            })
            .map_err(sql_err)?;
        rows.collect::<std::result::Result<Vec<_>, _>>()
            .map_err(sql_err)
    }

    /// Same Merkle root the cycler computes for the same finding sequence (binds ledger to certificate).
    pub fn findings_merkle_root(&self, sweep_id: &str) -> Result<String> {
        let mut c = ProgressiveModelCycler::new(
            sweep_id,
            "ledger",
            SliceSwarmConfig::for_model(1.0, 1.0, 1, crate::fourth_mode::QuorumMode::SingleSlice),
            crate::fourth_mode::CyclePolicy::IncrementalTurns,
        )?;
        c.findings = self.findings(sweep_id, None)?;
        Ok(c.compute_findings_merkle_root())
    }
}

// =============================================================================
// CAP-052: de-duplication + contradiction resolution
// =============================================================================

/// A finding plus its verdict (true = the slice says the symbol is vulnerable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerdictFinding {
    pub finding: SweepFinding,
    pub vulnerable: bool,
}

/// Result of the consolidation pass.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Consolidation {
    /// One entry per (symbol, category): the winning verdict and the slices that reported it.
    pub merged: Vec<(String, String, bool, Vec<usize>, f32)>,
    /// (symbol, category) pairs where slices disagreed.
    pub contradictions: Vec<(String, String)>,
}

/// Merges findings on the same (symbol, category). Within a key the verdict with the higher summed
/// confidence wins (ties resolve to "vulnerable": fail safe). Disagreements are reported, not hidden.
pub fn consolidate_findings(items: &[VerdictFinding]) -> Consolidation {
    let mut groups: BTreeMap<(String, String), Vec<&VerdictFinding>> = BTreeMap::new();
    for i in items {
        groups
            .entry((
                i.finding.target_symbol.clone(),
                i.finding.cwe_or_category.clone(),
            ))
            .or_default()
            .push(i);
    }
    let mut merged = Vec::new();
    let mut contradictions = Vec::new();
    for ((sym, cat), g) in groups {
        let yes: f32 = g
            .iter()
            .filter(|i| i.vulnerable)
            .map(|i| i.finding.epistemic_confidence)
            .sum();
        let no: f32 = g
            .iter()
            .filter(|i| !i.vulnerable)
            .map(|i| i.finding.epistemic_confidence)
            .sum();
        if yes > 0.0 && no > 0.0
            || g.iter().any(|i| i.vulnerable) && g.iter().any(|i| !i.vulnerable)
        {
            contradictions.push((sym.clone(), cat.clone()));
        }
        let verdict = yes >= no;
        let mut slices: Vec<usize> = g
            .iter()
            .filter(|i| i.vulnerable == verdict)
            .map(|i| i.finding.slice_id)
            .collect();
        slices.sort_unstable();
        slices.dedup();
        merged.push((sym, cat, verdict, slices, if verdict { yes } else { no }));
    }
    Consolidation {
        merged,
        contradictions,
    }
}

// =============================================================================
// CAP-054: adaptive slice widening
// =============================================================================

/// Per-module slice size: starts at `base_b`, doubles once per `threshold` of surprise above
/// the threshold, capped at `max_b` ("auto-zoom 1B -> 4B on hard functions").
pub fn widen_on_surprise(
    base_b: f64,
    surprises: &[f64],
    threshold: f64,
    max_b: f64,
) -> Result<Vec<f64>> {
    if !(base_b > 0.0 && max_b >= base_b && threshold > 0.0)
        || !base_b.is_finite()
        || !max_b.is_finite()
    {
        return Err(bad("widening: bad sizes"));
    }
    surprises
        .iter()
        .map(|&s| {
            if !s.is_finite() || s < 0.0 {
                return Err(bad("widening: surprise must be finite and >= 0"));
            }
            let doublings = if s > threshold {
                (s / threshold).log2().floor() as i32 + 1
            } else {
                0
            };
            Ok((base_b * 2f64.powi(doublings.min(30))).min(max_b))
        })
        .collect()
}

// =============================================================================
// CAP-058: coupled weight-slice + dataset-shard co-cycling
// =============================================================================

/// Steps weight slices and dataset shards in lock step: step t mounts weight `t mod W` and shard
/// `t mod D`. After `max(W, D)` steps both sets are fully covered; after `lcm(W, D)` the joint
/// schedule repeats.
pub fn co_cycle_schedule(
    weight_slices: usize,
    data_shards: usize,
    steps: usize,
) -> Result<Vec<(usize, usize)>> {
    if weight_slices == 0 || data_shards == 0 || steps > 10_000_000 {
        return Err(bad("co-cycle: sizes"));
    }
    Ok((0..steps)
        .map(|t| (t % weight_slices, t % data_shards))
        .collect())
}

// =============================================================================
// CAP-059: cortical atlas
// =============================================================================

/// Tags each slice with the label whose vector has the highest dot product with the slice centroid.
pub fn build_cortical_atlas(
    centroids: &[Vec<f32>],
    labels: &[(String, Vec<f32>)],
) -> Result<Vec<String>> {
    if labels.is_empty() {
        return Err(bad("atlas: no labels"));
    }
    centroids
        .iter()
        .map(|c| {
            labels
                .iter()
                .map(|(name, v)| {
                    if v.len() != c.len() {
                        return Err(bad("atlas: dimension mismatch"));
                    }
                    Ok((name, v.iter().zip(c).map(|(a, b)| a * b).sum::<f32>()))
                })
                .collect::<Result<Vec<_>>>()
                .map(|scored| {
                    scored
                        .into_iter()
                        .fold((String::new(), f32::NEG_INFINITY), |acc, (n, s)| {
                            if s > acc.1 {
                                (n.clone(), s)
                            } else {
                                acc
                            }
                        })
                        .0
                })
        })
        .collect()
}

/// Human-readable atlas: label -> slice ranges, e.g. `rust: 0-3, 9`.
pub fn render_cortical_atlas(tags: &[String]) -> String {
    let mut by: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, t) in tags.iter().enumerate() {
        by.entry(t).or_default().push(i);
    }
    let mut lines = Vec::new();
    for (label, ids) in by {
        let mut parts = Vec::new();
        let mut i = 0;
        while i < ids.len() {
            let mut j = i;
            while j + 1 < ids.len() && ids[j + 1] == ids[j] + 1 {
                j += 1;
            }
            parts.push(if i == j {
                ids[i].to_string()
            } else {
                format!("{}-{}", ids[i], ids[j])
            });
            i = j + 1;
        }
        lines.push(format!("{label}: {}", parts.join(", ")));
    }
    lines.join("\n")
}

// =============================================================================
// CAP-060: pinned + background hybrid
// =============================================================================

/// Every step mounts all `pinned` slices plus the next `m - pinned.len()` background slices.
pub struct HybridPinnedScheduler {
    pub pinned: Vec<usize>,
    pub background: Vec<usize>,
    pub m: usize,
    cursor: usize,
}

impl HybridPinnedScheduler {
    pub fn new(total: usize, pinned: Vec<usize>, m: usize) -> Result<Self> {
        let set: BTreeSet<usize> = pinned.iter().copied().collect();
        if set.len() != pinned.len() || pinned.iter().any(|&p| p >= total) || m <= set.len() {
            return Err(bad(
                "hybrid: pinned must be distinct, in range, and fewer than M",
            ));
        }
        let background = (0..total).filter(|i| !set.contains(i)).collect();
        Ok(Self {
            pinned,
            background,
            m,
            cursor: 0,
        })
    }
    pub fn step(&mut self) -> Vec<usize> {
        let mut out = self.pinned.clone();
        let k = (self.m - self.pinned.len()).min(self.background.len());
        for i in 0..k {
            out.push(self.background[(self.cursor + i) % self.background.len()]);
        }
        if !self.background.is_empty() {
            self.cursor = (self.cursor + k) % self.background.len();
        }
        out
    }
}

// =============================================================================
// CAP-062: saturation auto-stop
// =============================================================================

/// Stops a sweep once `window` consecutive steps add no new distinct (symbol, category) finding.
pub struct SaturationDetector {
    pub window: usize,
    seen: BTreeSet<(String, String)>,
    quiet: usize,
}

impl SaturationDetector {
    pub fn new(window: usize) -> Self {
        Self {
            window: window.max(1),
            seen: BTreeSet::new(),
            quiet: 0,
        }
    }
    /// Feeds one step's findings; returns true when the sweep should stop.
    pub fn observe_step(&mut self, findings: &[SweepFinding]) -> bool {
        let mut new = false;
        for f in findings {
            new |= self
                .seen
                .insert((f.target_symbol.clone(), f.cwe_or_category.clone()));
        }
        self.quiet = if new { 0 } else { self.quiet + 1 };
        self.quiet >= self.window
    }
}

// =============================================================================
// CAP-063: mid-sweep priority injection
// =============================================================================

/// Base order plus an injection queue served first; a slice is never served twice.
pub struct SteerableSweepQueue {
    base: VecDeque<usize>,
    injected: VecDeque<usize>,
    served: BTreeSet<usize>,
}

impl SteerableSweepQueue {
    pub fn new(order: Vec<usize>) -> Self {
        Self {
            base: order.into(),
            injected: VecDeque::new(),
            served: BTreeSet::new(),
        }
    }
    pub fn inject(&mut self, slice: usize) {
        if !self.served.contains(&slice) && !self.injected.contains(&slice) {
            self.injected.push_back(slice);
        }
    }
    pub fn next_slice(&mut self) -> Option<usize> {
        while let Some(s) = self.injected.pop_front().or_else(|| self.base.pop_front()) {
            if self.served.insert(s) {
                return Some(s);
            }
        }
        None
    }
}

// =============================================================================
// CAP-066: tournament bracket
// =============================================================================

/// Single-elimination bracket. Returns the winner and the number of rounds (`ceil(log2 n)`).
/// `better(a, b)` says whether candidate `a` beats `b`.
pub fn tournament_select<F: Fn(usize, usize) -> bool>(
    n: usize,
    better: F,
) -> Option<(usize, usize)> {
    if n == 0 {
        return None;
    }
    let mut round: Vec<usize> = (0..n).collect();
    let mut rounds = 0;
    while round.len() > 1 {
        round = round
            .chunks(2)
            .map(|p| {
                if p.len() == 2 && better(p[1], p[0]) {
                    p[1]
                } else {
                    p[0]
                }
            })
            .collect();
        rounds += 1;
    }
    Some((round[0], rounds))
}

// =============================================================================
// CAP-068: longitudinal health drift
// =============================================================================

/// Drift between two sweeps of the same project.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HealthDrift {
    pub new_issues: Vec<(String, String)>,
    pub resolved: Vec<(String, String)>,
    pub persisting: Vec<(String, String)>,
}

pub fn health_drift(previous: &[SweepFinding], current: &[SweepFinding]) -> HealthDrift {
    let key = |f: &SweepFinding| (f.target_symbol.clone(), f.cwe_or_category.clone());
    let a: BTreeSet<_> = previous.iter().map(key).collect();
    let b: BTreeSet<_> = current.iter().map(key).collect();
    HealthDrift {
        new_issues: b.difference(&a).cloned().collect(),
        resolved: a.difference(&b).cloned().collect(),
        persisting: a.intersection(&b).cloned().collect(),
    }
}

// =============================================================================
// CAP-069: zero-allocation arena recycling
// =============================================================================

/// One reusable buffer for consecutive slices; grows at most once to the largest slice.
pub struct SliceArena {
    buf: Vec<u8>,
    pub growths: usize,
}

impl SliceArena {
    pub fn with_capacity(bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(bytes),
            growths: 0,
        }
    }
    /// Loads a slice into the arena, reusing the allocation when it fits.
    pub fn load(&mut self, payload: &[u8]) -> &[u8] {
        if payload.len() > self.buf.capacity() {
            self.growths += 1;
        }
        self.buf.clear();
        self.buf.extend_from_slice(payload);
        &self.buf
    }
    pub fn as_ptr(&self) -> *const u8 {
        self.buf.as_ptr()
    }
}

// =============================================================================
// CAP-070: speculative next-slice prefetch
// =============================================================================

/// Runs `verify` on each slice while a scoped worker loads the next one. Results equal the plain
/// sequential loop; the returned log shows load(i+1) started before verify(i) finished.
pub fn run_with_prefetch<L, V, T>(slices: &[usize], load: L, verify: V) -> (Vec<T>, Vec<String>)
where
    L: Fn(usize) -> Vec<u8> + Sync,
    V: Fn(usize, &[u8]) -> T,
{
    let log = std::sync::Mutex::new(Vec::new());
    let mut out = Vec::with_capacity(slices.len());
    if slices.is_empty() {
        return (out, Vec::new());
    }
    let mut current = load(slices[0]);
    for (k, &s) in slices.iter().enumerate() {
        let next = std::thread::scope(|scope| {
            let handle = slices.get(k + 1).map(|&n| {
                let log = &log;
                let load = &load;
                scope.spawn(move || {
                    log.lock().unwrap().push(format!("load {n} start"));
                    let b = load(n);
                    log.lock().unwrap().push(format!("load {n} done"));
                    b
                })
            });
            log.lock().unwrap().push(format!("verify {s} start"));
            out.push(verify(s, &current));
            log.lock().unwrap().push(format!("verify {s} done"));
            handle.map(|h| h.join().expect("prefetch worker panicked"))
        });
        if let Some(n) = next {
            current = n;
        }
    }
    (out, log.into_inner().unwrap())
}

// =============================================================================
// CAP-072: sub-slice micro-cycling
// =============================================================================

/// Splits a `slice_b` envelope into `step_b` micro-steps (in millions of parameters, exact integers).
pub fn micro_cycle_ranges(slice_params: u64, step_params: u64) -> Result<Vec<(u64, u64)>> {
    if step_params == 0 || slice_params == 0 || slice_params / step_params > 1_000_000 {
        return Err(bad("micro-cycle: sizes"));
    }
    Ok((0..slice_params)
        .step_by(step_params as usize)
        .map(|s| (s, (s + step_params).min(slice_params)))
        .collect())
}

// =============================================================================
// CAP-074: slice presets
// =============================================================================

/// Named, saved `M x #B` combinations.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SlicePresetBook {
    pub presets: BTreeMap<String, SliceSwarmConfig>,
}

impl SlicePresetBook {
    /// Adds a preset after validating its name and that the config plans cleanly.
    pub fn add(&mut self, name: &str, cfg: SliceSwarmConfig) -> Result<()> {
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b" _-".contains(&c))
        {
            return Err(bad("preset name must be 1..=64 chars of [A-Za-z0-9 _-]"));
        }
        if self.presets.len() >= 256 && !self.presets.contains_key(name) {
            return Err(bad("too many presets"));
        }
        cfg.compute_allocation()?;
        self.presets.insert(name.to_string(), cfg);
        Ok(())
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec_pretty(self)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }
    /// Loads and re-validates every preset (a hand-edited file cannot smuggle a bad plan, CWE-20).
    pub fn load(path: &Path) -> Result<Self> {
        if std::fs::metadata(path)?.len() > 1024 * 1024 {
            return Err(bad("preset file too large"));
        }
        let raw: Self = serde_json::from_slice(&std::fs::read(path)?)?;
        let mut out = Self::default();
        for (k, v) in raw.presets {
            out.add(&k, v)?;
        }
        Ok(out)
    }
}

// =============================================================================
// CAP-075: dead-slice detection + compression
// =============================================================================

/// A slice after compilation: either live weights or a "dead" marker storing only its length.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum CompiledSlice {
    Live(Vec<f32>),
    Dead { len: usize },
}

/// Marks slices whose max |w| is <= `eps` as dead and drops their payload.
pub fn compile_dead_slices(slices: &[Vec<f32>], eps: f32) -> Vec<CompiledSlice> {
    slices
        .iter()
        .map(|s| {
            if s.iter().all(|v| v.abs() <= eps) {
                CompiledSlice::Dead { len: s.len() }
            } else {
                CompiledSlice::Live(s.clone())
            }
        })
        .collect()
}

impl CompiledSlice {
    /// Expands back to weights (dead slices become zeros).
    pub fn expand(&self) -> Vec<f32> {
        match self {
            Self::Live(v) => v.clone(),
            Self::Dead { len } => vec![0.0; *len],
        }
    }
}

// =============================================================================
// CAP-076: retroactive re-evaluation
// =============================================================================

/// When a later slice discovers a critical rule (a literal pattern, matched case-insensitively,
/// no regex so no ReDoS), returns the ids of earlier prompts whose text the rule applies to.
pub fn retroactive_matches(history: &[(u64, String)], rule_pattern: &str) -> Result<Vec<u64>> {
    if rule_pattern.trim().is_empty() || rule_pattern.len() > 1024 {
        return Err(bad("retroactive: pattern must be 1..=1024 chars"));
    }
    let p = rule_pattern.to_lowercase();
    Ok(history
        .iter()
        .filter(|(_, t)| t.to_lowercase().contains(&p))
        .map(|(id, _)| *id)
        .collect())
}

// =============================================================================
// CAP-077: weighted importance sampling
// =============================================================================

/// Deterministic weighted sampling without replacement (Efraimidis-Spirakis keys `u^(1/w)`,
/// xorshift PRNG from `seed`). Zero-weight rows are never drawn.
pub fn importance_sample(weights: &[f64], k: usize, seed: u64) -> Result<Vec<usize>> {
    if weights.iter().any(|w| !w.is_finite() || *w < 0.0) || weights.len() > 10_000_000 {
        return Err(bad("sampling: weights must be finite and >= 0"));
    }
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    let mut keys: Vec<(f64, usize)> = weights
        .iter()
        .enumerate()
        .filter(|(_, w)| **w > 0.0)
        .map(|(i, &w)| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let u = ((x >> 11) as f64 + 0.5) / (1u64 << 53) as f64;
            (u.ln() / w, i)
        })
        .collect();
    keys.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    Ok(keys.into_iter().take(k).map(|(_, i)| i).collect())
}

// =============================================================================
// CAP-078: failure-resilient handover
// =============================================================================

/// Work queue where a failed or reset device returns its in-flight slices; nothing is lost.
#[derive(Debug, Default)]
pub struct HandoverQueue {
    pending: VecDeque<usize>,
    in_flight: HashMap<String, BTreeSet<usize>>,
    pub done: BTreeSet<usize>,
    pub retries: u64,
}

impl HandoverQueue {
    pub fn new(total: usize) -> Self {
        Self {
            pending: (0..total).collect(),
            ..Default::default()
        }
    }
    pub fn claim(&mut self, device: &str) -> Option<usize> {
        let s = self.pending.pop_front()?;
        self.in_flight
            .entry(device.to_string())
            .or_default()
            .insert(s);
        Some(s)
    }
    pub fn complete(&mut self, device: &str, slice: usize) -> Result<()> {
        let ok = self
            .in_flight
            .get_mut(device)
            .map(|s| s.remove(&slice))
            .unwrap_or(false);
        if !ok {
            return Err(bad("handover: slice not claimed by that device"));
        }
        self.done.insert(slice);
        Ok(())
    }
    /// Device failed (ECC error, GPU reset, crash): its in-flight slices go back to the front.
    pub fn device_failed(&mut self, device: &str) {
        if let Some(set) = self.in_flight.remove(device) {
            for s in set.into_iter().rev() {
                self.pending.push_front(s);
                self.retries += 1;
            }
        }
    }
    pub fn is_complete(&self, total: usize) -> bool {
        self.done.len() == total
    }
}

// =============================================================================
// CAP-080: multi-model federation cycling
// =============================================================================

/// Cycles several distinct local models, giving each a share of steps proportional to its size
/// (largest remaining deficit first) until all are fully covered.
pub fn federated_cycle(
    cyclers: &mut [ProgressiveModelCycler],
    max_steps: usize,
) -> Vec<(usize, Vec<usize>)> {
    let mut log = Vec::new();
    let total: f64 = cyclers
        .iter()
        .map(|c| c.allocation.config.total_model_b)
        .sum::<f64>()
        .max(1e-9);
    let mut steps_taken = vec![0usize; cyclers.len()];
    for t in 0..max_steps {
        let candidates: Vec<usize> = (0..cyclers.len())
            .filter(|&i| cyclers[i].coverage_ratio() < 1.0)
            .collect();
        if candidates.is_empty() {
            break;
        }
        let pick = *candidates
            .iter()
            .max_by(|&&a, &&b| {
                let da = cyclers[a].allocation.config.total_model_b / total * (t + 1) as f64
                    - steps_taken[a] as f64;
                let db = cyclers[b].allocation.config.total_model_b / total * (t + 1) as f64
                    - steps_taken[b] as f64;
                da.total_cmp(&db).then(b.cmp(&a))
            })
            .unwrap();
        let mounted = cyclers[pick].step_turn(1.0, None);
        steps_taken[pick] += 1;
        log.push((pick, mounted));
    }
    log
}
