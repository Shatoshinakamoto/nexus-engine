// =============================================================================
// File: crates/nexus-share/src/index.rs
// Purpose: the local listing index and search (plan row CSH-8, section 6). Every node keeps the signed manifests
//          it has seen in one SQLite file with an FTS5 full-text table, so search works offline over whatever has
//          been seen; filters cover kind, category, tag, licence, base model / family ("fits my models"), size,
//          publisher, post-quantum signatures, the mature switch and "newest version only". Signed index
//          snapshots (crate::snapshot) are merged here entry by entry.
// Inputs / trust boundaries: manifest bytes and snapshot pages from peers, gateways and hubs (UNTRUSTED); search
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
use crate::kinds::Kind;
use crate::manifest::{slug_ok, verify_bytes, Verified, TOP_CATEGORIES};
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
";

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
    pub max_bytes: Option<u64>,
    /// Only these publisher keys (for example the ones the person trusts).
    pub publishers: Vec<String>,
    pub pq_only: bool,
    /// Mature listings are hidden unless the person's mature switch is on.
    pub include_mature: bool,
    /// Only the highest version per (publisher, name).
    pub latest_only: bool,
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
        Ok(Index { db })
    }

    /// An index held in memory (tests, one-off searches).
    ///
    /// # Errors
    /// `index_error`.
    pub fn in_memory() -> Result<Index, String> {
        let db = Connection::open_in_memory().map_err(sql_err)?;
        db.execute_batch(SCHEMA).map_err(sql_err)?;
        Ok(Index { db })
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
            return Ok(if existing == cid {
                Added::Duplicate { cid }
            } else {
                Added::Conflict { cid, existing }
            });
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
         items.root_cid,items.created_at FROM items"
    });
    let mut args: Vec<SqlValue> = Vec::new();
    let fts = q.text.as_deref().and_then(fts_query);
    if fts.is_some() {
        sql.push_str(" JOIN items_fts ON items_fts.cid = items.cid");
    }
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
    if !q.families.is_empty() || !q.base_sha256.is_empty() {
        if q.families.len() > 64 || q.base_sha256.len() > 256 {
            return Err("too_many_models".into());
        }
        if q.families
            .iter()
            .any(|f| f.is_empty() || f.len() > 64 || f.chars().any(char::is_control))
        {
            return Err("bad_family".into());
        }
        if q.base_sha256.iter().any(|d| !hex64(d)) {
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
    if manifests_only {
        sql.push_str(" ORDER BY items.created_at DESC, items.cid LIMIT ?");
        args.push(SqlValue::Integer(MAX_ITEMS));
    } else {
        if q.text.as_deref().and_then(fts_query).is_some() {
            sql.push_str(" ORDER BY bm25(items_fts), items.created_at DESC, items.cid");
        } else {
            sql.push_str(" ORDER BY items.created_at DESC, items.cid");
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
    fn file_index_is_owner_only() {
        let dir =
            std::env::temp_dir().join(format!("nxshare-ix-{}-{}", std::process::id(), line!()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("index.sqlite");
        {
            let mut ix = Index::open(&p).unwrap();
            ix.add(&lora(&key(), "sql-a", "1.0.0", "q"), Policy::default(), T)
                .unwrap();
        }
        assert_eq!(Index::open(&p).unwrap().len().unwrap(), 1);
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
