// =============================================================================
// File: crates/nexus-share/src/index.rs
// Purpose: the local listing index and search (plan row CSH-8, section 6). Every node keeps the signed manifests
//          it has seen in one SQLite file with an FTS5 full-text table, so search works offline over whatever has
//          been seen; filters cover kind, category, tag, licence, base model / family ("fits my models"), size,
//          publisher, post-quantum signatures, the mature switch and "newest version only". Signed index
//          snapshots (crate::snapshot) are merged here entry by entry. Benchmark scores (plan row NBS-26) are
//          loaded from a `nexus-bench-scores-v1` export and add score filters and sorts.
// Inputs / trust boundaries: manifest bytes and snapshot pages from peers, gateways and hubs (UNTRUSTED); a scores
//          file from the person's own `nexus-bench export` (unsigned derived data, strictly parsed); search
//          text and filters from the local person (UNTRUSTED text, validated); the index file (local, owner-only).
// Outputs: verified listings and search results; the index never holds content files.
// Security controls:
//   - CWE-347 / CWE-345 (NIST SI-7): only manifests that pass `manifest::verify_bytes` are stored; snapshot
//     entries are verified one by one, never trusted because the page signature is good.
//   - CWE-89 (ASVS V5.3.4): every value is a bound parameter; the only SQL text built at run time is joined from
//     fixed string constants in this file.
//   - CWE-74 / FTS5 query injection: search text is cut into alphanumeric tokens, each wrapped in double quotes,
//     so FTS5 operators (`OR`, `NEAR`, `:`, `*`, `^`, parentheses) in user text are plain words.
//   - CWE-400: caps on rows (`MAX_ITEMS`), result limit, token count and length; snapshots are page-capped.
//   - Equivocation: one publisher signing two different manifests for the same name and version is refused and
//     reported (`Added::Conflict`), the first one seen stays.
//   - CWE-276 / NIST AC-3: the index file is created owner-only (0600) on Unix.
// Dependencies: rusqlite (workspace pin 0.43, bundled SQLite with FTS5), serde_json, crate::manifest,
//          crate::snapshot.
// =============================================================================

//! Local listing index with full-text search and filters.

use std::path::Path;

use nexus_pq_sign::hybrid::Policy;
use rusqlite::types::Value as SqlValue;
use rusqlite::{params, params_from_iter, Connection, OptionalExtension};
use serde::Serialize;
use serde_json::Value;

use crate::canonical::canonical;
use crate::kinds::{is_doc, Kind};
use crate::manifest::{slug_ok, verify_bytes, Manifest, Verified, TOP_CATEGORIES};
use crate::snapshot;

/// Most listings one index keeps.
pub const MAX_ITEMS: i64 = 200_000;
/// Most results one search returns.
pub const MAX_LIMIT: u32 = 200;
/// Most search words used.
const MAX_TOKENS: usize = 16;
/// Longest search word kept.
const MAX_TOKEN_CHARS: usize = 64;

const SCHEMA: &str = "
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS items(
  cid TEXT PRIMARY KEY,
  publisher TEXT NOT NULL,
  pq INTEGER NOT NULL,
  name TEXT NOT NULL,
  version TEXT NOT NULL,
  major INTEGER NOT NULL, minor INTEGER NOT NULL, patch INTEGER NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  licence TEXT NOT NULL,
  bytes INTEGER NOT NULL,
  family TEXT,
  base_sha256 TEXT,
  mature INTEGER NOT NULL,
  scripts INTEGER NOT NULL,
  pointer_only INTEGER NOT NULL,
  root_cid TEXT NOT NULL,
  created_at TEXT NOT NULL,
  seen_at TEXT NOT NULL,
  manifest BLOB NOT NULL,
  UNIQUE(publisher, name, version)
);
CREATE TABLE IF NOT EXISTS item_cats(cid TEXT NOT NULL REFERENCES items(cid) ON DELETE CASCADE, cat TEXT NOT NULL,
  PRIMARY KEY(cid, cat));
CREATE TABLE IF NOT EXISTS item_tags(cid TEXT NOT NULL REFERENCES items(cid) ON DELETE CASCADE, tag TEXT NOT NULL,
  PRIMARY KEY(cid, tag));
CREATE INDEX IF NOT EXISTS item_cats_cat ON item_cats(cat);
CREATE INDEX IF NOT EXISTS item_tags_tag ON item_tags(tag);
CREATE INDEX IF NOT EXISTS items_family ON items(family);
CREATE INDEX IF NOT EXISTS items_base ON items(base_sha256);
CREATE VIRTUAL TABLE IF NOT EXISTS items_fts USING fts5(cid UNINDEXED, name, title, summary, tags, categories);
CREATE TABLE IF NOT EXISTS item_scores(
  model TEXT PRIMARY KEY,
  universal INTEGER,
  universal_network INTEGER,
  quality INTEGER NOT NULL,
  imported INTEGER NOT NULL,
  best_type TEXT,
  best_type_score INTEGER,
  score_per_gib REAL,
  tokens_per_second REAL
);
CREATE TABLE IF NOT EXISTS item_type_scores(model TEXT NOT NULL, signature TEXT NOT NULL, score INTEGER NOT NULL,
  coverage INTEGER NOT NULL, provisional INTEGER NOT NULL, PRIMARY KEY(model, signature));
CREATE TABLE IF NOT EXISTS scores_meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS item_single_file(cid TEXT PRIMARY KEY REFERENCES items(cid) ON DELETE CASCADE,
  file_cid TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS item_single_file_cid ON item_single_file(file_cid);
CREATE TABLE IF NOT EXISTS item_proofs(cid TEXT PRIMARY KEY REFERENCES items(cid) ON DELETE CASCADE,
  n INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS item_model(cid TEXT PRIMARY KEY REFERENCES items(cid) ON DELETE CASCADE,
  sha256 TEXT, layers TEXT);
CREATE INDEX IF NOT EXISTS item_model_sha ON item_model(sha256);
CREATE INDEX IF NOT EXISTS item_model_layers ON item_model(layers);
CREATE TABLE IF NOT EXISTS item_conflicts(publisher TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL,
  cid TEXT NOT NULL, seen_at TEXT NOT NULL, PRIMARY KEY(publisher, name, version));
CREATE INDEX IF NOT EXISTS items_publisher ON items(publisher, seen_at);
";

/// Benchmark score export format the index reads (written by `nexus-bench export`, plan row NBS-26).
pub const SCORES_FORMAT: &str = "nexus-bench-scores-v1";
/// Which scores key a listing uses: its listing (manifest) CID, which is what the hub queues benchmark jobs under
/// (NBS-16); else the CID of its one content file ([`scored_file`]: a model benchmarked as a bare artefact, e.g. one
/// GGUF); else the CID of its content root. Fixed SQL text, no input.
const SCORE_KEY: &str = "COALESCE((SELECT x.model FROM item_scores x WHERE x.model = items.cid), \
     (SELECT f.file_cid FROM item_single_file f JOIN item_scores y ON y.model = f.file_cid WHERE f.cid = items.cid), \
     items.root_cid)";

/// Schema version kept in `PRAGMA user_version`; 1 = `item_single_file` filled for every one-file listing, 2 = also
/// for a listing whose other files are only documents, 3 = or proof records, and `item_proofs` is filled (CSH-28), 4 =
/// `item_model` is filled (CSH-49).
const SCHEMA_VERSION: i64 = 4;

/// The content id of the one file that a package is about: its only file, or its only file that is neither a document
/// nor a proof record. A full copy of an Apache-2.0 or MIT model must carry its licence text (CSH-22), so a one-model
/// package normally has two files.
///
/// Security: a second weights file, a config or a tokenizer in the package gives `None`, because a score of one file
/// would then not be about everything the listing holds (CWE-345).
fn scored_file(m: &Manifest) -> Option<&str> {
    let proof = |p: &str| crate::proof::allowed(m.kind) && crate::proof::path_ok(p);
    let mut content = m
        .files
        .iter()
        .filter(|f| m.files.len() == 1 || !(is_doc(&f.path) || proof(&f.path)));
    match (content.next(), content.next()) {
        (Some(f), None) => Some(&f.cid),
        _ => None,
    }
}

/// What names the weights of a `model` listing: the SHA-256 of its weights when they are one file, and the fingerprint
/// of its layer sizes when the publisher's program could read them (CSH-49). `None` for another kind.
pub(crate) fn model_facts(m: &Manifest) -> Option<(Option<String>, Option<String>)> {
    if m.kind != Kind::Model {
        return None;
    }
    let weights = |p: &str| {
        let p = p.to_ascii_lowercase();
        [".gguf", ".safetensors", ".nxm", ".nexus", ".nxdbp"]
            .iter()
            .any(|e| p.ends_with(e))
    };
    let mut w = m.files.iter().filter(|f| weights(&f.path));
    let sha = match (w.next(), w.next()) {
        (Some(f), None) => Some(f.sha256.clone()),
        _ => None,
    };
    // SECURITY: a model without readable layers has the fingerprint of an empty list; that is no likeness (CWE-345).
    let layers = m
        .compat
        .as_ref()
        .filter(|c| c["layer_count"].as_u64().is_some_and(|n| n > 0))
        .and_then(|c| c["layer_fingerprint"].as_str())
        .map(String::from);
    Some((sha, layers))
}

/// Most models one scores file may carry (same cap as listings).
const MAX_SCORED: usize = 200_000;

/// How search results are ordered.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SortBy {
    /// Best text match first (when there is search text), then newest.
    #[default]
    Newest,
    /// NEXUS Universal Score, highest first; unscored last.
    Universal,
    /// The type score named in `Query::score_type`, highest first.
    TypeScore,
    /// Score per GiB of peak memory (value view), highest first.
    Value,
    /// Smallest package first (CSH-32): with a score floor this answers "the smallest listed model that is good
    /// enough".
    Smallest,
}

/// Benchmark scores shown on a search result (from the last loaded scores file).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ListingScores {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub universal: Option<u32>,
    /// Universal Score from network-verified results only (`bench_verified`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub universal_network: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub best_type_score: Option<u32>,
    /// Share of the evidence that is imported, thousandths.
    pub imported_milli: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub score_per_gib: Option<f64>,
}

/// What loading a scores file did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ScoresLoaded {
    pub models: usize,
    /// Scored models that are listings in this index (by listing CID or content root CID).
    pub listed: usize,
    pub scoring_version: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ScoreType {
    signature: String,
    score: u32,
    coverage_milli: u32,
    provisional: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ScoreModel {
    model: String,
    names: Vec<String>,
    #[serde(default)]
    universal: Option<u32>,
    #[serde(default)]
    universal_network: Option<u32>,
    #[serde(default)]
    peak: Option<u32>,
    quality_milli: u32,
    breadth_milli: u32,
    imported_milli: u32,
    benchmarks: u32,
    types: Vec<ScoreType>,
    #[serde(default)]
    score_per_gib: Option<f64>,
    #[serde(default)]
    tokens_per_second: Option<f64>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ScoresFileIn {
    format: String,
    scoring_version: String,
    created_at: String,
    models: Vec<ScoreModel>,
}

/// The shape of the times this index stores: `YYYY-MM-DDTHH:MM:SSZ`.
fn time_ok(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 20 && b[4] == b'-' && b[10] == b'T' && b[19] == b'Z'
}

fn plain_text(s: &str, max: usize) -> bool {
    !s.is_empty() && s.chars().count() <= max && !s.chars().any(char::is_control)
}

/// What happened to one manifest offered to the index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "result")]
pub enum Added {
    /// New listing stored.
    New { cid: String },
    /// Exactly this manifest was already there.
    Duplicate { cid: String },
    /// The same publisher already signed a different manifest for this name and version; the first one stays.
    Conflict { cid: String, existing: String },
}

/// Totals from merging one snapshot page.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct MergeReport {
    pub issuer_key: String,
    pub added: u32,
    pub duplicate: u32,
    pub conflict: u32,
    /// Entries whose own signature or checks failed (dropped).
    pub rejected: u32,
}

/// Search text and filters. Empty fields do not filter.
#[derive(Debug, Clone, Default)]
pub struct Query {
    pub text: Option<String>,
    pub kind: Option<Kind>,
    /// A top category (`adapters`) or a full one (`adapters/sql`).
    pub category: Option<String>,
    pub tag: Option<String>,
    pub licence: Option<String>,
    /// "Fits my models": listings whose base family OR base digest is in these lists.
    pub families: Vec<String>,
    pub base_sha256: Vec<String>,
    /// With the two lists above: `model` listings whose one weights file has one of these SHA-256 values, or whose layer
    /// sizes have one of these fingerprints (CSH-49).
    pub model_sha256: Vec<String>,
    pub model_layers: Vec<String>,
    pub max_bytes: Option<u64>,
    /// Only these publisher keys (for example the ones the person trusts).
    pub publishers: Vec<String>,
    /// Only listings this computer first saw after this time (`YYYY-MM-DDTHH:MM:SSZ`, CSH-54).
    pub seen_after: Option<String>,
    pub pq_only: bool,
    /// Mature listings are hidden unless the person's mature switch is on.
    pub include_mature: bool,
    /// Only the highest version per (publisher, name).
    pub latest_only: bool,
    /// Only models whose Universal Score is at least this (0..1000; NBS-26).
    pub min_universal: Option<u32>,
    /// A model type signature (`t2t`, `t2i`, ...): only models with a score for it.
    pub score_type: Option<String>,
    /// With `score_type`: only type scores at least this (0..1000).
    pub min_type_score: Option<u32>,
    /// Only models with a Universal Score from network-verified results alone (not the publisher MFA badge).
    pub bench_verified: bool,
    /// Only listings that carry signed proof records (CSH-28).
    pub with_proof: bool,
    pub sort: SortBy,
    pub limit: u32,
    pub offset: u32,
}

/// One search result (preview-card fields; the full manifest is read with [`Index::manifest`]).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Listing {
    pub cid: String,
    pub publisher: String,
    pub pq: bool,
    pub name: String,
    pub version: String,
    pub kind: String,
    pub title: String,
    pub summary: String,
    pub licence: String,
    pub bytes: u64,
    pub family: Option<String>,
    pub base_sha256: Option<String>,
    pub mature: bool,
    pub contains_scripts: bool,
    pub pointer_only: bool,
    pub root_cid: String,
    pub created_at: String,
    pub categories: Vec<String>,
    pub tags: Vec<String>,
    /// Signed proof records in the package (CSH-28): how many the signed file list names, not what they say.
    pub proofs: u32,
    /// Benchmark scores, when a scores file covering this listing was loaded (NBS-26).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scores: Option<ListingScores>,
}

/// A listed higher version of a package (CSH-47).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NewerVersion {
    pub cid: String,
    pub version: String,
    pub created_at: String,
}

/// What this index knows about one publisher key (CSH-57). Nothing here comes from a statement of the publisher about
/// itself except the item names: the rest is counted from listings whose signature was checked.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PublisherFacts {
    /// Every listed version, mature ones too.
    pub versions: u32,
    /// Different item names.
    pub items: u32,
    /// How many of the items are marked mature, so that a hidden one is said and not kept quiet.
    pub mature: u32,
    /// When this computer first saw a listing of the key; not when the key was made.
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    /// Two different manifests signed for one name and version: the newest [`MAX_CONFLICTS`].
    pub conflicts: Vec<VersionConflict>,
}

/// A publisher signed two different contents under one name and version. Both signatures were valid; the index keeps
/// the first one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VersionConflict {
    pub name: String,
    pub version: String,
    /// The refused second manifest.
    pub cid: String,
    pub seen_at: String,
}

/// Most conflicts [`Index::publisher`] gives.
pub const MAX_CONFLICTS: u32 = 20;

/// Most higher versions [`Index::newer_versions`] gives.
const MAX_NEWER: u32 = 16;

/// True when `new` can take the place of `old` as a later version of the same package.
///
/// # Security
/// The same publisher key, the same name and the same kind, and a higher version number: another key cannot pose as the
/// next version of somebody's package, a prompt cannot turn into a package with scripts, and nobody is led back to an
/// older version (CWE-345). It says nothing about the content: a person decides after seeing what changes.
#[must_use]
pub fn is_update(old: &Verified, new: &Verified) -> bool {
    let (a, b) = (&old.manifest, &new.manifest);
    old.publisher_key == new.publisher_key
        && a.name == b.name
        && a.kind == b.kind
        && semver(&b.version) > semver(&a.version)
}

/// The local index.
pub struct Index {
    db: Connection,
}

fn sql_err(_: rusqlite::Error) -> String {
    // SECURITY: no SQL text or paths in error strings shown to people (CWE-209).
    "index_error".into()
}

fn semver(v: &str) -> (i64, i64, i64) {
    let mut it = v.split('.').map(|p| p.parse::<i64>().unwrap_or(0));
    (
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
        it.next().unwrap_or(0),
    )
}

/// Base family and base digest from a kind's `compat` block (`base.family` / `base.sha256` for LoRA,
/// `family` for models).
fn base_of(compat: Option<&Value>) -> (Option<String>, Option<String>) {
    let Some(c) = compat else {
        return (None, None);
    };
    let pick = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_string);
    let base = c.get("base");
    let family = pick(base.and_then(|b| b.get("family"))).or_else(|| pick(c.get("family")));
    let sha = pick(base.and_then(|b| b.get("sha256")));
    (family, sha)
}

/// Turns free text into a safe FTS5 query: quoted alphanumeric words joined by AND, the last one as a prefix.
fn fts_query(text: &str) -> Option<String> {
    let words: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty())
        .take(MAX_TOKENS)
        .map(|w| {
            w.chars()
                .take(MAX_TOKEN_CHARS)
                .collect::<String>()
                .to_lowercase()
        })
        .collect();
    if words.is_empty() {
        return None;
    }
    // SECURITY: each word is quoted and holds only alphanumerics, so FTS5 syntax in user text is inert (CWE-74).
    let n = words.len();
    let parts: Vec<String> = words
        .into_iter()
        .enumerate()
        .map(|(i, w)| {
            if i + 1 == n {
                format!("\"{w}\"*")
            } else {
                format!("\"{w}\"")
            }
        })
        .collect();
    Some(parts.join(" "))
}

fn category_ok(c: &str) -> bool {
    let mut it = c.splitn(2, '/');
    let top = it.next().unwrap_or("");
    TOP_CATEGORIES.contains(&top) && it.next().is_none_or(|s| slug_ok(s, 32))
}

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Stores what is worked out from a listing's file list: its one content file and the number of its proof records.
fn add_derived(tx: &rusqlite::Transaction<'_>, cid: &str, m: &Manifest) -> Result<(), String> {
    if let Some(fc) = scored_file(m) {
        // Scores keyed by that file's CID are this listing's scores (NBS-26).
        tx.execute(
            "INSERT OR REPLACE INTO item_single_file(cid,file_cid) VALUES(?1,?2)",
            params![cid, fc],
        )
        .map_err(sql_err)?;
    }
    if let Some((sha, layers)) = model_facts(m) {
        // SECURITY: parameterized (CWE-89).
        tx.execute(
            "INSERT OR REPLACE INTO item_model(cid,sha256,layers) VALUES(?1,?2,?3)",
            params![cid, sha, layers],
        )
        .map_err(sql_err)?;
    }
    let n = crate::proof::count(m.kind, &m.files);
    if n > 0 {
        // SECURITY: parameterized (CWE-89); a count, never text from a record.
        tx.execute(
            "INSERT OR REPLACE INTO item_proofs(cid,n) VALUES(?1,?2)",
            params![cid, i64::try_from(n).unwrap_or(i64::MAX)],
        )
        .map_err(sql_err)?;
    }
    Ok(())
}

impl Index {
    /// Opens (or creates) the index file.
    ///
    /// # Errors
    /// `index_error` when the file cannot be opened or the schema cannot be created.
    pub fn open(path: &Path) -> Result<Index, String> {
        let fresh = !path.exists();
        let db = Connection::open(path).map_err(sql_err)?;
        #[cfg(unix)]
        if fresh {
            use std::os::unix::fs::PermissionsExt;
            // SECURITY: the index records what the person browsed; owner-only (CWE-276, NIST AC-3).
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|_| "index_error")?;
        }
        #[cfg(not(unix))]
        let _ = fresh;
        db.execute_batch(SCHEMA).map_err(sql_err)?;
        let mut ix = Index { db };
        ix.upgrade()?;
        Ok(ix)
    }

    /// Brings an index written by an older build up to `SCHEMA_VERSION`: fills `item_single_file` and `item_proofs` from
    /// the stored (already verified) manifests. Runs once per file.
    fn upgrade(&mut self) -> Result<(), String> {
        let v: i64 = self
            .db
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .map_err(sql_err)?;
        if v >= SCHEMA_VERSION {
            return Ok(());
        }
        let tx = self.db.transaction().map_err(sql_err)?;
        {
            let mut q = tx
                .prepare("SELECT cid, manifest FROM items")
                .map_err(sql_err)?;
            let rows: Vec<(String, Vec<u8>)> = q
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
            for (cid, bytes) in rows {
                // The stored bytes passed verify_bytes when they were added.
                let Ok(m) = serde_json::from_slice::<Manifest>(&bytes) else {
                    continue;
                };
                add_derived(&tx, &cid, &m)?;
            }
        }
        // SECURITY: fixed constant, not input; PRAGMA cannot take a bound parameter (CWE-89).
        tx.execute_batch(&format!("PRAGMA user_version = {SCHEMA_VERSION}"))
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)
    }

    /// An index held in memory (tests, one-off searches).
    ///
    /// # Errors
    /// `index_error`.
    pub fn in_memory() -> Result<Index, String> {
        let db = Connection::open_in_memory().map_err(sql_err)?;
        db.execute_batch(SCHEMA).map_err(sql_err)?;
        let mut ix = Index { db };
        ix.upgrade()?;
        Ok(ix)
    }

    /// Number of listings.
    ///
    /// # Errors
    /// `index_error`.
    pub fn len(&self) -> Result<i64, String> {
        self.db
            .query_row("SELECT count(*) FROM items", [], |r| r.get(0))
            .map_err(sql_err)
    }

    /// True when the index holds no listings.
    ///
    /// # Errors
    /// `index_error`.
    pub fn is_empty(&self) -> Result<bool, String> {
        Ok(self.len()? == 0)
    }

    /// Verifies manifest bytes and stores the listing.
    ///
    /// # Errors
    /// Manifest refusal codes, `index_full`, `index_error`.
    pub fn add(&mut self, bytes: &[u8], policy: Policy, seen_at: &str) -> Result<Added, String> {
        let v = verify_bytes(bytes, policy)?;
        self.add_verified(&v, bytes, seen_at)
    }

    fn add_verified(&mut self, v: &Verified, bytes: &[u8], seen_at: &str) -> Result<Added, String> {
        let m = &v.manifest;
        let cid = v.manifest_cid.to_string();
        let tx = self.db.transaction().map_err(sql_err)?;
        let same: Option<String> = tx
            .query_row(
                "SELECT cid FROM items WHERE publisher=?1 AND name=?2 AND version=?3",
                params![v.publisher_key, m.name, m.version],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_err)?;
        if let Some(existing) = same {
            if existing == cid {
                return Ok(Added::Duplicate { cid });
            }
            // CSH-57: remembered for the publisher page. Both signatures are good, so this is a fact about the key.
            // SECURITY: one row per listed version, so the table cannot outgrow the capped item table (CWE-400).
            tx.execute(
                "INSERT OR IGNORE INTO item_conflicts(publisher,name,version,cid,seen_at) VALUES(?1,?2,?3,?4,?5)",
                params![v.publisher_key, m.name, m.version, cid, seen_at],
            )
            .map_err(sql_err)?;
            tx.commit().map_err(sql_err)?;
            return Ok(Added::Conflict { cid, existing });
        }
        let n: i64 = tx
            .query_row("SELECT count(*) FROM items", [], |r| r.get(0))
            .map_err(sql_err)?;
        // SECURITY: bounded growth from untrusted snapshots (CWE-400).
        if n >= MAX_ITEMS {
            return Err("index_full".into());
        }
        let (major, minor, patch) = semver(&m.version);
        let (family, base_sha) = base_of(m.compat.as_ref());
        let total: u64 = m.files.iter().map(|f| f.bytes).sum();
        let bytes_i = i64::try_from(total).unwrap_or(i64::MAX);
        // SECURITY: parameterized insert (CWE-89).
        tx.execute(
            "INSERT INTO items(cid,publisher,pq,name,version,major,minor,patch,kind,title,summary,licence,bytes,\
             family,base_sha256,mature,scripts,pointer_only,root_cid,created_at,seen_at,manifest) \
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22)",
            params![
                cid,
                v.publisher_key,
                v.pq_key_id.is_some(),
                m.name,
                m.version,
                major,
                minor,
                patch,
                m.kind.as_str(),
                m.title,
                m.summary,
                m.licence,
                bytes_i,
                family,
                base_sha,
                m.labels.mature,
                m.labels.contains_scripts,
                m.pointer_only,
                m.root_cid,
                m.created_at,
                seen_at,
                bytes
            ],
        )
        .map_err(sql_err)?;
        add_derived(&tx, &cid, m)?;
        for c in &m.categories {
            tx.execute(
                "INSERT OR IGNORE INTO item_cats(cid,cat) VALUES(?1,?2)",
                params![cid, c],
            )
            .map_err(sql_err)?;
        }
        for t in &m.tags {
            tx.execute(
                "INSERT OR IGNORE INTO item_tags(cid,tag) VALUES(?1,?2)",
                params![cid, t],
            )
            .map_err(sql_err)?;
        }
        tx.execute(
            "INSERT INTO items_fts(cid,name,title,summary,tags,categories) VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                cid,
                m.name.replace('-', " "),
                m.title,
                m.summary,
                m.tags.join(" ").replace('-', " "),
                m.categories.join(" ").replace(['/', '-'], " ")
            ],
        )
        .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(Added::New { cid })
    }

    /// Verifies a snapshot page and merges every entry that verifies on its own.
    ///
    /// `trusted_issuers`: when given, pages from other issuers are refused (`untrusted_issuer`).
    ///
    /// # Errors
    /// Snapshot refusal codes, `untrusted_issuer`, `index_full`, `index_error`.
    pub fn merge_snapshot(
        &mut self,
        page: &[u8],
        policy: Policy,
        trusted_issuers: Option<&[String]>,
        seen_at: &str,
    ) -> Result<MergeReport, String> {
        let vs = snapshot::verify(page, policy)?;
        if trusted_issuers.is_some_and(|t| !t.contains(&vs.issuer_key)) {
            return Err("untrusted_issuer".into());
        }
        let mut rep = MergeReport {
            issuer_key: vs.issuer_key.clone(),
            ..MergeReport::default()
        };
        for e in &vs.snapshot.entries {
            // SECURITY: every entry is verified on its own (CWE-345); a bad entry is dropped, not trusted.
            let Ok(bytes) = canonical(e) else {
                rep.rejected += 1;
                continue;
            };
            match self.add(&bytes, policy, seen_at) {
                Ok(Added::New { .. }) => rep.added += 1,
                Ok(Added::Duplicate { .. }) => rep.duplicate += 1,
                Ok(Added::Conflict { .. }) => rep.conflict += 1,
                Err(e) if e == "index_full" || e == "index_error" => return Err(e),
                Err(_) => rep.rejected += 1,
            }
        }
        Ok(rep)
    }

    /// The stored manifest bytes for a listing.
    ///
    /// # Errors
    /// `index_error`.
    pub fn manifest(&self, cid: &str) -> Result<Option<Vec<u8>>, String> {
        self.db
            .query_row(
                "SELECT manifest FROM items WHERE cid=?1",
                params![cid],
                |r| r.get(0),
            )
            .optional()
            .map_err(sql_err)
    }

    /// The listed versions that can take the place of the package `of`, the highest first (the rule of [`is_update`]).
    ///
    /// # Errors
    /// `index_error`.
    ///
    /// # Security
    /// Every value is a bound parameter (CWE-89), and the number of rows is capped (CWE-400).
    pub fn newer_versions(&self, of: &Verified) -> Result<Vec<NewerVersion>, String> {
        let m = &of.manifest;
        let (major, minor, patch) = semver(&m.version);
        let mut st = self
            .db
            .prepare(
                "SELECT cid, version, created_at FROM items WHERE publisher=?1 AND name=?2 AND kind=?3 \
                 AND (major, minor, patch) > (?4, ?5, ?6) ORDER BY major DESC, minor DESC, patch DESC LIMIT ?7",
            )
            .map_err(sql_err)?;
        let rows = st
            .query_map(
                params![
                    of.publisher_key,
                    m.name,
                    m.kind.as_str(),
                    major,
                    minor,
                    patch,
                    MAX_NEWER
                ],
                |r| {
                    Ok(NewerVersion {
                        cid: r.get(0)?,
                        version: r.get(1)?,
                        created_at: r.get(2)?,
                    })
                },
            )
            .map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    }

    /// Removes one listing (for example after a revocation).
    ///
    /// # Errors
    /// `index_error`.
    pub fn remove(&mut self, cid: &str) -> Result<bool, String> {
        let tx = self.db.transaction().map_err(sql_err)?;
        tx.execute("DELETE FROM items_fts WHERE cid=?1", params![cid])
            .map_err(sql_err)?;
        let n = tx
            .execute("DELETE FROM items WHERE cid=?1", params![cid])
            .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(n > 0)
    }

    /// What the index knows about one publisher key (CSH-57); all zero for a key it has never seen.
    ///
    /// # Errors
    /// `bad_publisher`, `index_error`.
    pub fn publisher(&self, key: &str) -> Result<PublisherFacts, String> {
        if !hex64(key) {
            return Err("bad_publisher".into());
        }
        // SECURITY: every value is bound (CWE-89).
        let mut out = self
            .db
            .query_row(
                "SELECT count(*), count(DISTINCT name), count(DISTINCT CASE WHEN mature THEN name END), \
                 min(seen_at), max(seen_at) FROM items WHERE publisher=?1",
                params![key],
                |r| {
                    Ok(PublisherFacts {
                        versions: r.get(0)?,
                        items: r.get(1)?,
                        mature: r.get(2)?,
                        first_seen: r.get(3)?,
                        last_seen: r.get(4)?,
                        conflicts: Vec::new(),
                    })
                },
            )
            .map_err(sql_err)?;
        let mut q = self
            .db
            .prepare(
                "SELECT name, version, cid, seen_at FROM item_conflicts WHERE publisher=?1 \
                 ORDER BY seen_at DESC, name, version LIMIT ?2",
            )
            .map_err(sql_err)?;
        out.conflicts = q
            .query_map(params![key, MAX_CONFLICTS], |r| {
                Ok(VersionConflict {
                    name: r.get(0)?,
                    version: r.get(1)?,
                    cid: r.get(2)?,
                    seen_at: r.get(3)?,
                })
            })
            .map_err(sql_err)?
            .collect::<Result<_, _>>()
            .map_err(sql_err)?;
        Ok(out)
    }

    /// Removes every listing of one publisher key (local block list).
    ///
    /// # Errors
    /// `index_error`.
    pub fn remove_publisher(&mut self, key: &str) -> Result<usize, String> {
        let tx = self.db.transaction().map_err(sql_err)?;
        tx.execute(
            "DELETE FROM items_fts WHERE cid IN (SELECT cid FROM items WHERE publisher=?1)",
            params![key],
        )
        .map_err(sql_err)?;
        let n = tx
            .execute("DELETE FROM items WHERE publisher=?1", params![key])
            .map_err(sql_err)?;
        tx.execute(
            "DELETE FROM item_conflicts WHERE publisher=?1",
            params![key],
        )
        .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(n)
    }

    /// Canonical manifest bytes of the listings matching `q` (no limit cap beyond `MAX_ITEMS`), for exporting a
    /// snapshot.
    ///
    /// # Errors
    /// Query validation codes, `index_error`.
    pub fn export_manifests(&self, q: &Query) -> Result<Vec<Vec<u8>>, String> {
        let (sql, args) = build(q, true)?;
        let mut st = self.db.prepare(&sql).map_err(sql_err)?;
        let rows = st
            .query_map(params_from_iter(args.iter()), |r| r.get::<_, Vec<u8>>(0))
            .map_err(sql_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)
    }

    /// Searches the index.
    ///
    /// # Errors
    /// `bad_category`, `bad_tag`, `bad_licence`, `bad_family`, `bad_digest`, `bad_publisher`, `index_error`.
    /// Replaces the index's benchmark scores with a `nexus-bench-scores-v1` file (plan row NBS-26).
    ///
    /// The file is a complete snapshot: all earlier scores are removed in the same transaction. Scores are keyed by
    /// model: a listing matches by its listing CID (what the hub queues jobs under) or its content root CID; models that are not listed here are kept too, so a
    /// listing that arrives later shows its scores at once.
    ///
    /// # Errors
    /// `bad_scores_file`, `bad_scores_format`, `bad_scores_entry`, `index_error`.
    ///
    /// # Security
    /// The file is unsigned, derived data: load it only from a trusted local `nexus-bench export`. Every field is
    /// range-checked (CWE-20) and bound as a parameter (CWE-89); unknown fields are refused.
    pub fn set_scores(&mut self, bytes: &[u8]) -> Result<ScoresLoaded, String> {
        let f: ScoresFileIn = serde_json::from_slice(bytes).map_err(|_| "bad_scores_file")?;
        if f.format != SCORES_FORMAT
            || !plain_text(&f.scoring_version, 32)
            || !time_ok(&f.created_at)
        {
            return Err("bad_scores_format".into());
        }
        if f.models.len() > MAX_SCORED {
            return Err("bad_scores_entry".into());
        }
        let milli = |v: u32| v <= 1000;
        let fin = |v: Option<f64>| v.is_none_or(|x| x.is_finite() && x >= 0.0);
        for m in &f.models {
            let ok = plain_text(&m.model, 200)
                && m.names.len() <= 16
                && m.names.iter().all(|n| plain_text(n, 200))
                && m.universal.is_none_or(milli)
                && m.universal_network.is_none_or(milli)
                && m.peak.is_none_or(milli)
                && milli(m.quality_milli)
                && milli(m.breadth_milli)
                && milli(m.imported_milli)
                && m.benchmarks <= 100_000
                && m.types.len() <= 32
                && m.types.iter().all(|t| {
                    slug_ok(&t.signature, 16) && milli(t.score) && milli(t.coverage_milli)
                })
                && fin(m.score_per_gib)
                && fin(m.tokens_per_second);
            if !ok {
                return Err("bad_scores_entry".into());
            }
        }
        let tx = self.db.transaction().map_err(sql_err)?;
        tx.execute_batch(
            "DELETE FROM item_scores; DELETE FROM item_type_scores; DELETE FROM scores_meta;",
        )
        .map_err(sql_err)?;
        let mut listed = 0usize;
        {
            let mut ins = tx
                .prepare(
                    "INSERT OR REPLACE INTO item_scores(model,universal,universal_network,quality,imported,best_type,\
                     best_type_score,score_per_gib,tokens_per_second) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9)",
                )
                .map_err(sql_err)?;
            let mut ins_t = tx
                .prepare(
                    "INSERT OR REPLACE INTO item_type_scores(model,signature,score,coverage,provisional) \
                     VALUES(?1,?2,?3,?4,?5)",
                )
                .map_err(sql_err)?;
            let mut is_listed = tx
                .prepare(
                    "SELECT 1 FROM items WHERE cid=?1 OR root_cid=?1 \
                     OR cid IN (SELECT cid FROM item_single_file WHERE file_cid=?1)",
                )
                .map_err(sql_err)?;
            for m in &f.models {
                // Best firm (non-provisional) type, else the best type.
                let best = m
                    .types
                    .iter()
                    .filter(|t| !t.provisional)
                    .max_by_key(|t| t.score)
                    .or_else(|| m.types.iter().max_by_key(|t| t.score));
                ins.execute(params![
                    m.model,
                    m.universal,
                    m.universal_network,
                    m.quality_milli,
                    m.imported_milli,
                    best.map(|t| t.signature.clone()),
                    best.map(|t| t.score),
                    m.score_per_gib,
                    m.tokens_per_second
                ])
                .map_err(sql_err)?;
                for t in &m.types {
                    ins_t
                        .execute(params![
                            m.model,
                            t.signature,
                            t.score,
                            t.coverage_milli,
                            t.provisional
                        ])
                        .map_err(sql_err)?;
                }
                if is_listed.exists(params![m.model]).map_err(sql_err)? {
                    listed += 1;
                }
            }
        }
        tx.execute(
            "INSERT INTO scores_meta(k,v) VALUES('scoring_version',?1),('created_at',?2)",
            params![f.scoring_version, f.created_at],
        )
        .map_err(sql_err)?;
        tx.commit().map_err(sql_err)?;
        Ok(ScoresLoaded {
            models: f.models.len(),
            listed,
            scoring_version: f.scoring_version,
        })
    }

    /// The weights hash and the layer fingerprint of the listed models that match one of the two (CSH-49), at most 200.
    ///
    /// # Errors
    /// `index_error`.
    pub(crate) fn models_like(
        &self,
        sha256: Option<&str>,
        layers: Option<&str>,
    ) -> Result<Vec<(Option<String>, Option<String>)>, String> {
        let mut st = self
            .db
            .prepare("SELECT DISTINCT sha256, layers FROM item_model WHERE sha256 = ?1 OR layers = ?2 LIMIT 200")
            .map_err(sql_err)?;
        let rows = st
            .query_map(params![sha256, layers], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(sql_err)?;
        rows.collect::<Result<_, _>>().map_err(sql_err)
    }

    pub fn search(&self, q: &Query) -> Result<Vec<Listing>, String> {
        let (sql, args) = build(q, false)?;
        let mut st = self.db.prepare(&sql).map_err(sql_err)?;
        let rows = st
            .query_map(params_from_iter(args.iter()), |r| {
                Ok(Listing {
                    cid: r.get(0)?,
                    publisher: r.get(1)?,
                    pq: r.get(2)?,
                    name: r.get(3)?,
                    version: r.get(4)?,
                    kind: r.get(5)?,
                    title: r.get(6)?,
                    summary: r.get(7)?,
                    licence: r.get(8)?,
                    bytes: u64::try_from(r.get::<_, i64>(9)?).unwrap_or(0),
                    family: r.get(10)?,
                    base_sha256: r.get(11)?,
                    mature: r.get(12)?,
                    contains_scripts: r.get(13)?,
                    pointer_only: r.get(14)?,
                    root_cid: r.get(15)?,
                    created_at: r.get(16)?,
                    categories: Vec::new(),
                    tags: Vec::new(),
                    proofs: u32::try_from(r.get::<_, i64>(23)?).unwrap_or(0),
                    scores: match r.get::<_, Option<i64>>(21)? {
                        None => None,
                        Some(imported) => Some(ListingScores {
                            universal: r.get::<_, Option<u32>>(17)?,
                            universal_network: r.get::<_, Option<u32>>(18)?,
                            best_type: r.get(19)?,
                            best_type_score: r.get::<_, Option<u32>>(20)?,
                            imported_milli: u32::try_from(imported).unwrap_or(0),
                            score_per_gib: r.get(22)?,
                        }),
                    },
                })
            })
            .map_err(sql_err)?;
        let mut out = rows.collect::<Result<Vec<_>, _>>().map_err(sql_err)?;
        let mut cats = self
            .db
            .prepare("SELECT cat FROM item_cats WHERE cid=?1 ORDER BY cat")
            .map_err(sql_err)?;
        let mut tags = self
            .db
            .prepare("SELECT tag FROM item_tags WHERE cid=?1 ORDER BY tag")
            .map_err(sql_err)?;
        for l in &mut out {
            l.categories = cats
                .query_map(params![l.cid], |r| r.get(0))
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
            l.tags = tags
                .query_map(params![l.cid], |r| r.get(0))
                .map_err(sql_err)?
                .collect::<Result<_, _>>()
                .map_err(sql_err)?;
        }
        Ok(out)
    }
}

/// Builds the search statement from FIXED fragments plus bound parameters.
fn build(q: &Query, manifests_only: bool) -> Result<(String, Vec<SqlValue>), String> {
    let mut sql = String::from(if manifests_only {
        "SELECT items.manifest FROM items"
    } else {
        "SELECT items.cid,items.publisher,items.pq,items.name,items.version,items.kind,items.title,items.summary,\
         items.licence,items.bytes,items.family,items.base_sha256,items.mature,items.scripts,items.pointer_only,\
         items.root_cid,items.created_at,s.universal,s.universal_network,s.best_type,s.best_type_score,\
         s.imported,s.score_per_gib,\
         COALESCE((SELECT p.n FROM item_proofs p WHERE p.cid = items.cid), 0) FROM items"
    });
    let mut args: Vec<SqlValue> = Vec::new();
    let fts = q.text.as_deref().and_then(fts_query);
    if fts.is_some() {
        sql.push_str(" JOIN items_fts ON items_fts.cid = items.cid");
    }
    // Scores are optional per listing: LEFT JOIN, so unscored listings still match unless a score filter is set.
    sql.push_str(" LEFT JOIN item_scores s ON s.model = ");
    sql.push_str(SCORE_KEY);
    sql.push_str(" WHERE 1=1");
    if let Some(f) = fts {
        // SECURITY: the FTS5 expression is a bound value built only from quoted alphanumeric words (CWE-89/74).
        sql.push_str(" AND items_fts MATCH ?");
        args.push(SqlValue::Text(f));
    }
    if let Some(k) = q.kind {
        sql.push_str(" AND items.kind = ?");
        args.push(SqlValue::Text(k.as_str().into()));
    }
    if let Some(c) = &q.category {
        if !category_ok(c) {
            return Err("bad_category".into());
        }
        if c.contains('/') {
            sql.push_str(
                " AND EXISTS (SELECT 1 FROM item_cats WHERE item_cats.cid = items.cid AND cat = ?)",
            );
            args.push(SqlValue::Text(c.clone()));
        } else {
            // Top category: itself or any sub-category. The value is a checked slug, so it has no LIKE wildcards.
            sql.push_str(
                " AND EXISTS (SELECT 1 FROM item_cats WHERE item_cats.cid = items.cid AND (cat = ? OR substr(cat, 1, length(?) + 1) = ? || '/'))",
            );
            args.push(SqlValue::Text(c.clone()));
            args.push(SqlValue::Text(c.clone()));
            args.push(SqlValue::Text(c.clone()));
        }
    }
    if let Some(t) = &q.tag {
        if !slug_ok(t, 32) {
            return Err("bad_tag".into());
        }
        sql.push_str(
            " AND EXISTS (SELECT 1 FROM item_tags WHERE item_tags.cid = items.cid AND tag = ?)",
        );
        args.push(SqlValue::Text(t.clone()));
    }
    if let Some(l) = &q.licence {
        if l.is_empty() || l.len() > 64 || l.chars().any(char::is_control) {
            return Err("bad_licence".into());
        }
        sql.push_str(" AND items.licence = ?");
        args.push(SqlValue::Text(l.clone()));
    }
    if !(q.families.is_empty()
        && q.base_sha256.is_empty()
        && q.model_sha256.is_empty()
        && q.model_layers.is_empty())
    {
        if q.families.len() > 64
            || q.base_sha256.len() > 256
            || q.model_sha256.len() > 256
            || q.model_layers.len() > 64
        {
            return Err("too_many_models".into());
        }
        if q.families
            .iter()
            .any(|f| f.is_empty() || f.len() > 64 || f.chars().any(char::is_control))
        {
            return Err("bad_family".into());
        }
        let fingerprint = |d: &String| d.strip_prefix("sha256:").is_some_and(hex64);
        if q.base_sha256
            .iter()
            .chain(&q.model_sha256)
            .any(|d| !hex64(d))
            || !q.model_layers.iter().all(fingerprint)
        {
            return Err("bad_digest".into());
        }
        sql.push_str(" AND (0");
        for f in &q.families {
            sql.push_str(" OR items.family = ?");
            args.push(SqlValue::Text(f.clone()));
        }
        for d in &q.base_sha256 {
            sql.push_str(" OR items.base_sha256 = ?");
            args.push(SqlValue::Text(d.clone()));
        }
        for d in &q.model_sha256 {
            sql.push_str(
                " OR EXISTS (SELECT 1 FROM item_model m WHERE m.cid = items.cid AND m.sha256 = ?)",
            );
            args.push(SqlValue::Text(d.clone()));
        }
        for d in &q.model_layers {
            sql.push_str(
                " OR EXISTS (SELECT 1 FROM item_model m WHERE m.cid = items.cid AND m.layers = ?)",
            );
            args.push(SqlValue::Text(d.clone()));
        }
        sql.push(')');
    }
    if let Some(b) = q.max_bytes {
        sql.push_str(" AND items.bytes <= ?");
        args.push(SqlValue::Integer(i64::try_from(b).unwrap_or(i64::MAX)));
    }
    if !q.publishers.is_empty() {
        if q.publishers.len() > 256 || q.publishers.iter().any(|k| !hex64(k)) {
            return Err("bad_publisher".into());
        }
        sql.push_str(" AND items.publisher IN (");
        for (i, k) in q.publishers.iter().enumerate() {
            sql.push_str(if i == 0 { "?" } else { ",?" });
            args.push(SqlValue::Text(k.clone()));
        }
        sql.push(')');
    }
    if let Some(t) = &q.seen_after {
        if !time_ok(t) {
            return Err("bad_time".into());
        }
        // Every stored time has this one shape, so the order of the text is the order of the times.
        sql.push_str(" AND items.seen_at > ?");
        args.push(SqlValue::Text(t.clone()));
    }
    if q.pq_only {
        sql.push_str(" AND items.pq = 1");
    }
    if !q.include_mature {
        // SECURITY: mature listings follow the person's own switch (default off).
        sql.push_str(" AND items.mature = 0");
    }
    if q.latest_only {
        sql.push_str(
            " AND NOT EXISTS (SELECT 1 FROM items i2 WHERE i2.publisher = items.publisher AND i2.name = items.name \
             AND (i2.major, i2.minor, i2.patch) > (items.major, items.minor, items.patch))",
        );
    }
    // Score filters (NBS-26). SECURITY: values are range-checked and bound; SQL text is fixed fragments (CWE-89).
    if let Some(m) = q.min_universal {
        if m > 1000 {
            return Err("bad_score".into());
        }
        sql.push_str(" AND s.universal >= ?");
        args.push(SqlValue::Integer(i64::from(m)));
    }
    if q.bench_verified {
        sql.push_str(" AND s.universal_network IS NOT NULL");
    }
    if q.with_proof {
        sql.push_str(" AND EXISTS (SELECT 1 FROM item_proofs p WHERE p.cid = items.cid)");
    }
    if let Some(t) = &q.score_type {
        if !slug_ok(t, 16) {
            return Err("bad_score_type".into());
        }
        let m = q.min_type_score.unwrap_or(0);
        if m > 1000 {
            return Err("bad_score".into());
        }
        sql.push_str(" AND EXISTS (SELECT 1 FROM item_type_scores t WHERE t.model = ");
        sql.push_str(SCORE_KEY);
        sql.push_str(" AND t.signature = ? AND t.score >= ?)");
        args.push(SqlValue::Text(t.clone()));
        args.push(SqlValue::Integer(i64::from(m)));
    } else if q.min_type_score.is_some() || q.sort == SortBy::TypeScore {
        return Err("score_type_required".into());
    }
    if manifests_only {
        sql.push_str(" ORDER BY items.created_at DESC, items.cid LIMIT ?");
        args.push(SqlValue::Integer(MAX_ITEMS));
    } else {
        match q.sort {
            SortBy::Universal => sql.push_str(
                " ORDER BY s.universal IS NULL, s.universal DESC, items.created_at DESC, items.cid",
            ),
            SortBy::Value => sql.push_str(
                " ORDER BY s.score_per_gib IS NULL, s.score_per_gib DESC, items.created_at DESC, items.cid",
            ),
            SortBy::TypeScore => {
                // The type was checked above (score_type_required / slug).
                sql.push_str(" ORDER BY (SELECT t.score FROM item_type_scores t WHERE t.model = ");
                sql.push_str(SCORE_KEY);
                sql.push_str(" AND t.signature = ?) DESC, items.created_at DESC, items.cid");
                args.push(SqlValue::Text(q.score_type.clone().unwrap_or_default()));
            }
            // SECURITY: a fixed SQL fragment; no request text reaches the ORDER BY (CWE-89).
            SortBy::Smallest => sql.push_str(" ORDER BY items.bytes ASC, items.created_at DESC, items.cid"),
            SortBy::Newest => {
                if q.text.as_deref().and_then(fts_query).is_some() {
                    sql.push_str(" ORDER BY bm25(items_fts), items.created_at DESC, items.cid");
                } else {
                    sql.push_str(" ORDER BY items.created_at DESC, items.cid");
                }
            }
        }
        let limit = if q.limit == 0 {
            50
        } else {
            q.limit.min(MAX_LIMIT)
        };
        sql.push_str(" LIMIT ? OFFSET ?");
        args.push(SqlValue::Integer(i64::from(limit)));
        args.push(SqlValue::Integer(i64::from(q.offset.min(1_000_000))));
    }
    Ok((sql, args))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::tests::{key, sample};
    use crate::manifest::Labels;

    const T: &str = "2026-12-21T07:00:00Z";

    fn lora(k: &ring::signature::Ed25519KeyPair, name: &str, ver: &str, family: &str) -> Vec<u8> {
        let mut m = sample();
        m.kind = Kind::Lora;
        m.name = name.into();
        m.version = ver.into();
        m.title = format!("{name} adapter");
        m.summary = "Writes careful PostgreSQL queries.".into();
        m.categories = vec!["adapters/sql".into()];
        m.tags = vec!["sql".into(), "postgres".into()];
        let targets = vec![crate::lora::Target {
            name: "blk.0.attn_q".into(),
            input: 896,
            output: 896,
        }];
        let c = crate::lora::LoraCompat {
            format: "peft-safetensors".into(),
            base: crate::lora::BaseRef {
                name: None,
                sha256: Some("ab".repeat(32)),
                family: Some(family.into()),
                architecture: None,
                params: None,
            },
            rank: 16,
            alpha_milli: 32_000,
            shape_fingerprint: crate::lora::shape_fingerprint(&targets),
            targets,
            tested_on: vec![],
        };
        m.compat = Some(serde_json::to_value(c).unwrap());
        m.sign(k, None).unwrap()
    }

    #[test]
    fn smallest_first_sort_orders_by_signed_size() {
        // CSH-32: with a size sort (and, when scores are loaded, a score floor) the first row is the smallest
        // listing that is good enough.
        let k = key();
        let mut ix = Index::in_memory().unwrap();
        for (name, bytes) in [("big", 9_000u64), ("small", 7), ("middle", 512)] {
            let mut m = sample();
            m.name = name.into();
            m.files[0].bytes = bytes;
            ix.add(&m.sign(&k, None).unwrap(), Policy::default(), T)
                .unwrap();
        }
        let r = ix
            .search(&Query {
                sort: SortBy::Smallest,
                ..Query::default()
            })
            .unwrap();
        assert_eq!(
            r.iter()
                .map(|l| (l.name.as_str(), l.bytes))
                .collect::<Vec<_>>(),
            [("small", 7), ("middle", 512), ("big", 9_000)]
        );
        // The size cap and the sort work together.
        let r = ix
            .search(&Query {
                sort: SortBy::Smallest,
                max_bytes: Some(600),
                ..Query::default()
            })
            .unwrap();
        assert_eq!(
            r.iter().map(|l| l.name.as_str()).collect::<Vec<_>>(),
            ["small", "middle"]
        );
    }

    #[test]
    fn only_a_higher_version_of_the_same_package_by_the_same_key_is_an_update() {
        // CSH-47. The order is by number, not by text: 1.10.0 is newer than 1.9.0.
        let (k, other) = (key(), key());
        let mut ix = Index::in_memory().unwrap();
        let signed = |k: &ring::signature::Ed25519KeyPair, name: &str, version: &str, kind| {
            let mut m = sample();
            (m.name, m.version, m.kind) = (name.into(), version.into(), kind);
            m.sign(k, None).unwrap()
        };
        let kind = sample().kind;
        for (k, name, version, kind) in [
            (&k, "mine", "1.8.0", kind),
            (&k, "mine", "1.9.0", kind),
            (&k, "mine", "1.9.1", kind),
            (&k, "mine", "1.10.0", kind),
            // None of these: another key, another name, another kind.
            (&other, "mine", "3.0.0", kind),
            (&k, "mine-too", "3.0.0", kind),
            (&k, "mine", "4.0.0", Kind::Skill),
        ] {
            ix.add(&signed(k, name, version, kind), Policy::default(), T)
                .unwrap();
        }
        let have = |v: &str| verify_bytes(&signed(&k, "mine", v, kind), Policy::default()).unwrap();
        let newer = |v: &str| -> Vec<String> {
            let r = ix.newer_versions(&have(v)).unwrap();
            r.into_iter().map(|n| n.version).collect()
        };
        assert_eq!(newer("1.9.0"), ["1.10.0", "1.9.1"]);
        assert_eq!(newer("1.10.0"), [] as [&str; 0]);
        // A version that is not listed here (any more) still has its newer ones.
        assert_eq!(newer("1.9.7"), ["1.10.0"]);
        assert!(is_update(&have("1.9.0"), &have("1.10.0")));
        assert!(!is_update(&have("1.10.0"), &have("1.10.0")));
        assert!(!is_update(&have("1.10.0"), &have("1.9.0")));
        let posing = verify_bytes(&signed(&other, "mine", "3.0.0", kind), Policy::default());
        assert!(!is_update(&have("1.9.0"), &posing.unwrap()));
    }

    #[test]
    fn add_search_filters() {
        let k = key();
        let mut ix = Index::in_memory().unwrap();
        assert!(matches!(
            ix.add(&lora(&k, "sql-a", "1.0.0", "qwen2.5"), Policy::default(), T)
                .unwrap(),
            Added::New { .. }
        ));
        ix.add(&lora(&k, "sql-a", "1.1.0", "qwen2.5"), Policy::default(), T)
            .unwrap();
        ix.add(&lora(&k, "sql-b", "1.0.0", "llama3"), Policy::default(), T)
            .unwrap();
        let mut p = sample();
        p.name = "chef".into();
        p.title = "Chef persona".into();
        p.summary = "Cooks.".into();
        p.labels = Labels {
            contains_scripts: false,
            mature: true,
        };
        ix.add(&p.sign(&k, None).unwrap(), Policy::default(), T)
            .unwrap();
        assert_eq!(ix.len().unwrap(), 4);

        let all = |q: Query| ix.search(&q).unwrap();
        // Text search, prefix on last word.
        assert_eq!(
            all(Query {
                text: Some("postgre".into()),
                ..Query::default()
            })
            .len(),
            3
        );
        // Kind + family ("fits my models").
        let r = all(Query {
            kind: Some(Kind::Lora),
            families: vec!["qwen2.5".into()],
            ..Query::default()
        });
        assert_eq!(r.len(), 2);
        assert!(r.iter().all(|l| l.family.as_deref() == Some("qwen2.5")));
        // Newest version only.
        let r = all(Query {
            families: vec!["qwen2.5".into()],
            latest_only: true,
            ..Query::default()
        });
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].version, "1.1.0");
        // Top category matches sub-categories.
        assert_eq!(
            all(Query {
                category: Some("adapters".into()),
                ..Query::default()
            })
            .len(),
            3
        );
        assert_eq!(
            all(Query {
                category: Some("adapters/sql".into()),
                ..Query::default()
            })
            .len(),
            3
        );
        assert_eq!(
            ix.search(&Query {
                category: Some("adapter".into()),
                ..Query::default()
            })
            .unwrap_err(),
            "bad_category"
        );
        // Mature hidden by default.
        assert_eq!(
            all(Query {
                text: Some("chef".into()),
                ..Query::default()
            })
            .len(),
            0
        );
        assert_eq!(
            all(Query {
                text: Some("chef".into()),
                include_mature: true,
                ..Query::default()
            })
            .len(),
            1
        );
        // Tags and categories come back on listings.
        let r = all(Query {
            tag: Some("postgres".into()),
            limit: 1,
            ..Query::default()
        });
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].tags, vec!["postgres".to_string(), "sql".to_string()]);
        assert_eq!(r[0].categories, vec!["adapters/sql".to_string()]);
    }

    #[test]
    fn benchmark_scores_filter_and_sort() {
        let k = key();
        let mut ix = Index::in_memory().unwrap();
        let cid = |r: Added| match r {
            Added::New { cid } => cid,
            other => panic!("{other:?}"),
        };
        let a = cid(ix
            .add(&lora(&k, "sql-a", "1.0.0", "qwen2.5"), Policy::default(), T)
            .unwrap());
        let b = cid(ix
            .add(&lora(&k, "sql-b", "1.0.0", "llama3"), Policy::default(), T)
            .unwrap());
        let c = cid(ix
            .add(&lora(&k, "sql-c", "1.0.0", "llama3"), Policy::default(), T)
            .unwrap());
        // A model scored as a bare artefact (keyed by its content root CID) matches listings without their own entry.
        let root = ix.search(&Query::default()).unwrap()[0].root_cid.clone();
        let file = serde_json::json!({
        "format": SCORES_FORMAT, "scoring_version": "nbs-1", "created_at": "2026-12-22T06:00:00Z",
        "models": [
            {"model": a, "names": ["sql-a"], "universal": 610, "universal_network": 600, "peak": 700,
             "quality_milli": 610, "breadth_milli": 500, "imported_milli": 0, "benchmarks": 5,
             "types": [{"signature": "t2t", "score": 640, "coverage_milli": 800, "provisional": false}],
             "score_per_gib": 900.5, "tokens_per_second": 30.0},
            {"model": b, "names": ["sql-b"], "universal": 720, "quality_milli": 720, "breadth_milli": 400,
             "imported_milli": 1000, "benchmarks": 3,
             "types": [{"signature": "t2t", "score": 500, "coverage_milli": 400, "provisional": true},
                       {"signature": "i2t", "score": 300, "coverage_milli": 700, "provisional": false}]},
            {"model": root, "names": [], "universal": 100, "quality_milli": 100, "breadth_milli": 100,
             "imported_milli": 0, "benchmarks": 1, "types": []},
            {"model": "not-listed-here", "names": [], "quality_milli": 0, "breadth_milli": 0,
             "imported_milli": 0, "benchmarks": 0, "types": []}
        ]});
        let r = ix
            .set_scores(serde_json::to_vec(&file).unwrap().as_slice())
            .unwrap();
        assert_eq!((r.models, r.listed), (4, 3));
        fn s_in(ix: &Index, q: Query) -> Vec<String> {
            ix.search(&q).unwrap().into_iter().map(|l| l.cid).collect()
        }
        macro_rules! s {
            ($q:expr) => {
                s_in(&ix, $q)
            };
        }
        // Unscored listings still show without score filters; sort by score puts them last.
        assert_eq!(
            s!(Query {
                sort: SortBy::Universal,
                ..Query::default()
            }),
            vec![b.clone(), a.clone(), c.clone()]
        );
        assert_eq!(
            s!(Query {
                min_universal: Some(650),
                ..Query::default()
            }),
            vec![b.clone()]
        );
        assert_eq!(
            s!(Query {
                bench_verified: true,
                ..Query::default()
            }),
            vec![a.clone()]
        );
        assert_eq!(
            s!(Query {
                score_type: Some("t2t".into()),
                min_type_score: Some(550),
                ..Query::default()
            }),
            vec![a.clone()]
        );
        assert_eq!(
            s!(Query {
                score_type: Some("t2t".into()),
                sort: SortBy::TypeScore,
                ..Query::default()
            }),
            vec![a.clone(), b.clone()]
        );
        assert_eq!(
            s!(Query {
                sort: SortBy::Value,
                ..Query::default()
            })[0],
            a
        );
        // The listing carries its scores; best firm type wins over a higher provisional one.
        let l = ix
            .search(&Query {
                min_universal: Some(700),
                ..Query::default()
            })
            .unwrap();
        let sc = l[0].scores.clone().unwrap();
        assert_eq!(
            (
                sc.best_type.as_deref(),
                sc.best_type_score,
                sc.imported_milli
            ),
            (Some("i2t"), Some(300), 1000)
        );
        // Bad filters fail closed.
        for q in [
            Query {
                min_universal: Some(1001),
                ..Query::default()
            },
            Query {
                score_type: Some("t2t' OR 1=1".into()),
                ..Query::default()
            },
            Query {
                min_type_score: Some(5),
                ..Query::default()
            },
            Query {
                sort: SortBy::TypeScore,
                ..Query::default()
            },
        ] {
            assert!(ix.search(&q).is_err());
        }
        // Strict reader: unknown keys, wrong format, out-of-range values and NaN-like numbers are refused, and a
        // refused file leaves the earlier scores in place.
        let mut bad = file.clone();
        bad["models"][0]["extra"] = serde_json::json!(1);
        assert_eq!(
            ix.set_scores(&serde_json::to_vec(&bad).unwrap()),
            Err("bad_scores_file".into())
        );
        let mut bad = file.clone();
        bad["format"] = serde_json::json!("other");
        assert_eq!(
            ix.set_scores(&serde_json::to_vec(&bad).unwrap()),
            Err("bad_scores_format".into())
        );
        let mut bad = file.clone();
        bad["models"][0]["universal"] = serde_json::json!(1001);
        assert_eq!(
            ix.set_scores(&serde_json::to_vec(&bad).unwrap()),
            Err("bad_scores_entry".into())
        );
        let mut bad = file.clone();
        bad["models"][0]["score_per_gib"] = serde_json::json!(-1.0);
        assert_eq!(
            ix.set_scores(&serde_json::to_vec(&bad).unwrap()),
            Err("bad_scores_entry".into())
        );
        assert_eq!(
            s!(Query {
                min_universal: Some(1),
                ..Query::default()
            })
            .len(),
            3
        );
        // A new snapshot replaces the old one.
        let mut fresh = file.clone();
        fresh["models"] = serde_json::json!([]);
        ix.set_scores(&serde_json::to_vec(&fresh).unwrap()).unwrap();
        assert!(s!(Query {
            min_universal: Some(0),
            ..Query::default()
        })
        .is_empty());
        // A one-file listing matches scores keyed by its file CID (a model benchmarked as a bare artefact).
        let file_cid = |c: &str| -> String {
            let v: Value = serde_json::from_slice(&ix.manifest(c).unwrap().unwrap()).unwrap();
            v["files"][0]["cid"].as_str().unwrap().to_string()
        };
        let fc = file_cid(&c);
        let want: Vec<String> = [&a, &b, &c]
            .into_iter()
            .filter(|x| file_cid(x) == fc)
            .cloned()
            .collect();
        let mut by_file = file.clone();
        by_file["models"] = serde_json::json!([{"model": fc, "names": [], "universal": 400, "quality_milli": 400,
            "breadth_milli": 400, "imported_milli": 0, "benchmarks": 1, "types": []}]);
        let r = ix
            .set_scores(&serde_json::to_vec(&by_file).unwrap())
            .unwrap();
        assert_eq!(r.listed, 1);
        let mut got = s!(Query {
            min_universal: Some(400),
            ..Query::default()
        });
        got.sort();
        let mut want = want;
        want.sort();
        assert_eq!(got, want);
        assert!(got.contains(&c));
    }

    /// A model listed with its licence text shows the score measured for the model file; a package with more
    /// content than that one file does not.
    #[test]
    fn a_model_with_its_licence_text_shows_its_score() {
        let k = key();
        let mut ix = Index::in_memory().unwrap();
        let cid = |n: u8| crate::cid::Cid::of(crate::cid::CODEC_RAW, &[n]).to_string();
        let mut list = |name: &str, files: &[(&str, u8)]| {
            let mut m = sample();
            (m.kind, m.name, m.readme) = (Kind::Model, name.into(), None);
            m.files = files
                .iter()
                .map(|(path, n)| crate::manifest::FileEntry {
                    path: (*path).into(),
                    cid: cid(*n),
                    ..m.files[0].clone()
                })
                .collect();
            m.root_cid = cid(200 + files.len() as u8);
            let signed = m.sign(&k, None).unwrap();
            ix.add(&signed, Policy::default(), T).unwrap();
        };
        list(
            "with-licence",
            &[("LICENSE", 1), ("README.md", 2), ("m.gguf", 9)],
        );
        list("alone", &[("m.gguf", 9)]);
        // SECURITY: the score of `m.gguf` must not stand for these (CWE-345).
        list("two-models", &[("a.gguf", 3), ("m.gguf", 9)]);
        list(
            "with-config",
            &[("LICENSE", 1), ("config.json", 4), ("m.gguf", 9)],
        );
        list("texts-only", &[("LICENSE", 1), ("README.md", 2)]);
        // Proof records are about the model, so they don't hide its score (CSH-28); in another folder a JSON file is a
        // part of the model.
        list(
            "with-proof",
            &[("LICENSE", 1), ("evidence/run.json", 5), ("m.gguf", 9)],
        );
        list("with-data", &[("data/run.json", 5), ("m.gguf", 9)]);
        let scores = serde_json::json!({"format": SCORES_FORMAT, "scoring_version": "x",
            "created_at": "2026-12-22T00:00:00Z", "models": [{"model": cid(9), "names": [], "universal": 400,
            "quality_milli": 400, "breadth_milli": 400, "imported_milli": 0, "benchmarks": 1, "types": []}]});
        let r = ix.set_scores(scores.to_string().as_bytes()).unwrap();
        assert_eq!((r.models, r.listed), (1, 1));
        let mut found: Vec<String> = ix
            .search(&Query {
                min_universal: Some(400),
                ..Query::default()
            })
            .unwrap()
            .into_iter()
            .map(|l| l.name)
            .collect();
        found.sort();
        assert_eq!(found, ["alone", "with-licence", "with-proof"]);
    }

    #[test]
    fn listings_with_proof_records_are_counted_and_found() {
        let k = key();
        let mut ix = Index::in_memory().unwrap();
        let mut list = |name: &str, kind: Kind, extra: &[&str]| {
            let mut m: Manifest =
                serde_json::from_slice(&lora(&k, name, "1.0.0", "qwen2.5")).unwrap();
            m.readme = None;
            m.kind = kind;
            if kind != Kind::Lora {
                m.compat = None;
            }
            let one = m.files[0].clone();
            m.files = extra
                .iter()
                .chain(&["weights.gguf"])
                .map(|p| crate::manifest::FileEntry {
                    path: (*p).into(),
                    ..one.clone()
                })
                .collect();
            ix.add(&m.sign(&k, None).unwrap(), Policy::default(), T)
                .unwrap();
        };
        list("none", Kind::Lora, &[]);
        list("two", Kind::Lora, &["evidence/a.json", "evidence/b.json"]);
        list("one", Kind::Model, &["evidence/a.json"]);
        // Not a record's place or name, and a kind that has no records.
        list("elsewhere", Kind::Model, &["config/evidence/a.json"]);
        list("skill", Kind::Prompt, &["evidence/a.json"]);
        let counts = |ix: &Index, with_proof: bool| {
            let mut v: Vec<(String, u32)> = ix
                .search(&Query {
                    with_proof,
                    ..Query::default()
                })
                .unwrap()
                .into_iter()
                .map(|l| (l.name, l.proofs))
                .collect();
            v.sort();
            v
        };
        let only: Vec<(String, u32)> = vec![("one".into(), 1), ("two".into(), 2)];
        assert_eq!(counts(&ix, true), only);
        assert_eq!(counts(&ix, false).len(), 5);
        assert_eq!(counts(&ix, false).iter().map(|c| c.1).sum::<u32>(), 3);
        // The count goes away with its listing.
        let cid = ix
            .search(&Query {
                with_proof: true,
                text: Some("two".into()),
                ..Query::default()
            })
            .unwrap()[0]
            .cid
            .clone();
        ix.remove(&cid).unwrap();
        assert_eq!(counts(&ix, true), only[..1]);
    }

    #[test]
    fn hostile_search_text_is_inert() {
        let k = key();
        let mut ix = Index::in_memory().unwrap();
        ix.add(&lora(&k, "sql-a", "1.0.0", "qwen2.5"), Policy::default(), T)
            .unwrap();
        for evil in [
            "\" OR 1=1 --",
            "sql OR chef",
            "title:sql",
            "NEAR(sql postgres)",
            "'; DROP TABLE items; --",
            "^sql*",
            "))))",
        ] {
            assert!(
                ix.search(&Query {
                    text: Some(evil.into()),
                    ..Query::default()
                })
                .is_ok(),
                "{evil}"
            );
        }
        assert_eq!(ix.len().unwrap(), 1);
        // Invalid filters are refused, not passed through.
        assert_eq!(
            ix.search(&Query {
                category: Some("adapters/%".into()),
                ..Query::default()
            })
            .unwrap_err(),
            "bad_category"
        );
        assert_eq!(
            ix.search(&Query {
                tag: Some("a b".into()),
                ..Query::default()
            })
            .unwrap_err(),
            "bad_tag"
        );
        assert_eq!(
            ix.search(&Query {
                base_sha256: vec!["xyz".into()],
                ..Query::default()
            })
            .unwrap_err(),
            "bad_digest"
        );
        assert_eq!(
            ix.search(&Query {
                publishers: vec!["k".into()],
                ..Query::default()
            })
            .unwrap_err(),
            "bad_publisher"
        );
    }

    #[test]
    fn equivocation_and_bad_manifests() {
        let k = key();
        let mut ix = Index::in_memory().unwrap();
        let a = lora(&k, "sql-a", "1.0.0", "qwen2.5");
        let b = lora(&k, "sql-a", "1.0.0", "llama3");
        assert!(matches!(
            ix.add(&a, Policy::default(), T).unwrap(),
            Added::New { .. }
        ));
        assert!(matches!(
            ix.add(&a, Policy::default(), T).unwrap(),
            Added::Duplicate { .. }
        ));
        assert!(matches!(
            ix.add(&b, Policy::default(), T).unwrap(),
            Added::Conflict { .. }
        ));
        // Another publisher may use the same name.
        assert!(matches!(
            ix.add(&lora(&key(), "sql-a", "1.0.0", "x"), Policy::default(), T)
                .unwrap(),
            Added::New { .. }
        ));
        // Tampered bytes never enter.
        let mut bad = a.clone();
        let i = bad.windows(7).position(|w| w == b"careful").unwrap();
        bad[i] = b'C';
        assert!(ix.add(&bad, Policy::default(), T).is_err());
        assert_eq!(ix.len().unwrap(), 2);
    }

    #[test]
    fn snapshot_merge_reverifies_entries() {
        let k = key();
        let issuer = key();
        let mut src = Index::in_memory().unwrap();
        for i in 0..5 {
            src.add(
                &lora(&k, &format!("item-{i}"), "1.0.0", "qwen2.5"),
                Policy::default(),
                T,
            )
            .unwrap();
        }
        let ms = src.export_manifests(&Query::default()).unwrap();
        assert_eq!(ms.len(), 5);
        // A page whose issuer signed a forged entry: the page verifies, the entry does not.
        let mut forged: Value = serde_json::from_slice(&ms[0]).unwrap();
        forged["summary"] = Value::from("Forged by the issuer.");
        let mut entries: Vec<Value> = ms
            .iter()
            .map(|m| serde_json::from_slice(m).unwrap())
            .collect();
        entries[0] = forged;
        let mut s = snapshot::Snapshot {
            format: snapshot::FORMAT.into(),
            created_at: T.into(),
            page: 1,
            pages: 1,
            entries,
            sig: None,
        };
        let page = s.sign(&issuer, None).unwrap();
        let mut dst = Index::in_memory().unwrap();
        let rep = dst
            .merge_snapshot(&page, Policy::default(), None, T)
            .unwrap();
        assert_eq!((rep.added, rep.rejected), (4, 1));
        // Merging again only finds duplicates.
        let rep = dst
            .merge_snapshot(&page, Policy::default(), None, T)
            .unwrap();
        assert_eq!((rep.added, rep.duplicate, rep.rejected), (0, 4, 1));
        // Issuer allow-list.
        let other = vec!["00".repeat(32)];
        assert_eq!(
            dst.merge_snapshot(&page, Policy::default(), Some(&other), T)
                .unwrap_err(),
            "untrusted_issuer"
        );
        // Export -> pages -> merge round trip.
        let pages = snapshot::export(&ms, T, &issuer, None).unwrap();
        let mut d2 = Index::in_memory().unwrap();
        for p in &pages {
            d2.merge_snapshot(
                p,
                Policy::default(),
                Some(std::slice::from_ref(&rep.issuer_key)),
                T,
            )
            .unwrap();
        }
        assert_eq!(d2.len().unwrap(), 5);
    }

    #[test]
    fn remove_and_block_publisher() {
        let k = key();
        let k2 = key();
        let mut ix = Index::in_memory().unwrap();
        let Added::New { cid } = ix
            .add(&lora(&k, "sql-a", "1.0.0", "q"), Policy::default(), T)
            .unwrap()
        else {
            panic!()
        };
        ix.add(&lora(&k2, "sql-b", "1.0.0", "q"), Policy::default(), T)
            .unwrap();
        ix.add(&lora(&k2, "sql-c", "1.0.0", "q"), Policy::default(), T)
            .unwrap();
        assert!(ix.manifest(&cid).unwrap().is_some());
        assert!(ix.remove(&cid).unwrap());
        assert!(ix.manifest(&cid).unwrap().is_none());
        let key2 = ix.search(&Query::default()).unwrap()[0].publisher.clone();
        assert_eq!(ix.remove_publisher(&key2).unwrap(), 2);
        assert!(ix.is_empty().unwrap());
        assert!(ix
            .search(&Query {
                text: Some("sql".into()),
                ..Query::default()
            })
            .unwrap()
            .is_empty());
    }

    #[test]
    fn a_publisher_is_described_by_what_was_checked() {
        let mut ix = Index::in_memory().unwrap();
        let one = key();
        let sign = |version: &str, title: &str, mature: bool, name: &str| {
            let mut m = sample();
            m.name = name.into();
            m.version = version.into();
            m.title = title.into();
            m.labels.mature = mature;
            m.sign(&one, None).unwrap()
        };
        let p = Policy::default();
        let early = "2026-12-20T10:00:00Z";
        let late = "2026-12-21T10:00:00Z";
        ix.add(&sign("1.0.0", "One", false, "a"), p, early).unwrap();
        ix.add(&sign("1.1.0", "Two", false, "a"), p, late).unwrap();
        ix.add(&sign("1.0.0", "Adult", true, "b"), p, early)
            .unwrap();
        let k = verify_bytes(&sign("1.0.0", "One", false, "a"), p)
            .unwrap()
            .publisher_key;
        let f = ix.publisher(&k).unwrap();
        assert_eq!((f.versions, f.items, f.mature), (3, 2, 1));
        assert_eq!(f.first_seen.as_deref(), Some(early));
        assert_eq!(f.last_seen.as_deref(), Some(late));
        assert!(f.conflicts.is_empty());
        // The same content again is no conflict; another content under the same version is, and it is kept once.
        ix.add(&sign("1.0.0", "One", false, "a"), p, late).unwrap();
        assert!(ix.publisher(&k).unwrap().conflicts.is_empty());
        for title in ["Changed", "Changed again"] {
            let r = ix.add(&sign("1.0.0", title, false, "a"), p, late).unwrap();
            assert!(matches!(r, Added::Conflict { .. }));
        }
        let c = ix.publisher(&k).unwrap().conflicts;
        assert_eq!(c.len(), 1);
        assert_eq!((c[0].name.as_str(), c[0].version.as_str()), ("a", "1.0.0"));
        // Only what came after a time, and only of the named keys.
        let after = |t: &str, keys: Vec<String>| {
            ix.search(&Query {
                publishers: keys,
                seen_after: Some(t.into()),
                ..Query::default()
            })
        };
        let l = after(early, vec![k.clone()]).unwrap();
        assert_eq!(l.len(), 1);
        assert_eq!(l[0].version, "1.1.0");
        assert!(after(late, vec![k.clone()]).unwrap().is_empty());
        assert_eq!(after("yesterday", vec![k.clone()]).unwrap_err(), "bad_time");
        // An unknown key is all zero, and only a key is taken.
        assert_eq!(
            ix.publisher(&"0".repeat(64)).unwrap(),
            PublisherFacts::default()
        );
        assert_eq!(ix.publisher("' OR 1=1 --").unwrap_err(), "bad_publisher");
        ix.remove_publisher(&k).unwrap();
        assert_eq!(ix.publisher(&k).unwrap(), PublisherFacts::default());
    }

    #[test]
    fn file_index_is_owner_only() {
        let dir =
            std::env::temp_dir().join(format!("nxshare-ix-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("index.sqlite");
        {
            let mut ix = Index::open(&p).unwrap();
            let mut m: Manifest =
                serde_json::from_slice(&lora(&key(), "sql-a", "1.0.0", "q")).unwrap();
            m.readme = None;
            let record = crate::manifest::FileEntry {
                path: "evidence/a.json".into(),
                ..m.files[0].clone()
            };
            m.files.truncate(1);
            m.files[0].path = "weights.gguf".into();
            m.files.insert(0, record);
            ix.add(&m.sign(&key(), None).unwrap(), Policy::default(), T)
                .unwrap();
        }
        assert_eq!(Index::open(&p).unwrap().len().unwrap(), 1);
        // An index from a build before NBS-26 (no one-file rows, user_version 0), from before the licence text of a
        // model was left out of the count (1), or from before proof records (2) is upgraded once on open.
        for before in [0, 1, 2] {
            {
                let db = Connection::open(&p).unwrap();
                db.execute_batch("DELETE FROM item_single_file; DROP TABLE item_proofs;")
                    .unwrap();
                db.pragma_update(None, "user_version", before).unwrap();
            }
            let ix = Index::open(&p).unwrap();
            for count in [
                "SELECT count(*) FROM item_single_file",
                "SELECT count(*) FROM item_proofs",
            ] {
                let n: i64 = ix.db.query_row(count, [], |r| r.get(0)).unwrap();
                assert_eq!(n, 1, "{count} after version {before}");
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
