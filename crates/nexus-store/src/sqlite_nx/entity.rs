// =============================================================================
// Security references in this file: CWE-20, CWE-400, CWE-89 (cited in the comments below).
//
// File: crates/nexus-store/src/sqlite_nx/entity.rs
// Purpose: Automatic entity resolution & canonical alias merging (fourth mode CAP-264).
//          "NexusStore", "nexus_store" and "crates/nexus-store/src/lib.rs" become ONE canonical
//          entity with three alias edges instead of three disconnected graph nodes. Three
//          signals, cheapest first:
//            1. lexical blocking: a name is split into lower-case word tokens (camelCase,
//               snake_case, kebab-case, path segments; a crate-root path such as
//               `crates/<name>/src/lib.rs` contributes `<name>`); the FIRST token is the
//               block key. Only names in the same block are compared;
//            2. high-threshold embedding agreement: the deterministic trigram embedding of the
//               normalised token string must reach `MERGE_COSINE` (0.95) with the entity's
//               canonical form;
//            3. AST symbol resolution: when the name is a source path the code twin knows,
//               the path's type definitions (struct/enum/trait) are resolved too, so
//               `src/db.rs` defining `struct NexusStore` joins the NexusStore entity even
//               though its own tokens differ.
//          Every name ever seen stays as an alias row with the method that merged it, so
//          merges are explainable and can be undone (`split_alias`).
// Inputs:  tenant, names (identifiers or relative paths, <= 512 bytes).
// Outputs: canonical entity ids, alias lists.
// Security controls:
//   - CWE-20 / CWE-400: name length cap, token cap, bound per-block candidate scan.
//   - CWE-89: bound parameters only.
//   - Tenant scoping on every row (no cross-tenant merges).
// Dependencies: rusqlite, sha2, crate::compute_deterministic_embedding / cosine_similarity.
// =============================================================================

use super::{validate_tenant, SqliteNx};
use crate::{compute_deterministic_embedding, cosine_similarity, StoreError};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS nx_entities (
    tenant TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    canonical TEXT NOT NULL,
    block_key TEXT NOT NULL,
    PRIMARY KEY (tenant, entity_id)
);
CREATE INDEX IF NOT EXISTS nx_entities_block ON nx_entities(tenant, block_key);
CREATE TABLE IF NOT EXISTS nx_entity_aliases (
    tenant TEXT NOT NULL,
    alias TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    method TEXT NOT NULL CHECK (method IN ('canonical','lexical+embedding','ast-symbol','manual')),
    PRIMARY KEY (tenant, alias)
);
CREATE INDEX IF NOT EXISTS nx_entity_aliases_entity ON nx_entity_aliases(tenant, entity_id);
"#;

/// Minimum embedding cosine for a lexical-block merge.
pub const MERGE_COSINE: f64 = 0.95;
/// Longest name accepted.
pub const MAX_NAME_BYTES: usize = 512;
const EMBED_DIMS: usize = 128;

/// Result of resolving one name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Resolution {
    pub entity_id: String,
    pub canonical: String,
    /// `canonical` (new entity), `lexical+embedding`, `ast-symbol`, or `existing-alias`.
    pub method: String,
    pub cosine: f64,
}

/// Splits a name into lower-case word tokens. Paths: crate roots (`lib.rs`, `main.rs`,
/// `mod.rs`) are named by their directory (`crates/nexus-store/src/lib.rs` -> nexus, store);
/// other files by their stem. Noise segments (`crates`, `src`, extensions) are dropped.
pub fn name_tokens(name: &str) -> Vec<String> {
    let name = name.trim();
    let core: String = if name.contains('/') || name.ends_with(".rs") {
        let segs: Vec<&str> = name.split('/').filter(|s| !s.is_empty()).collect();
        let file = segs.last().copied().unwrap_or("");
        let stem = file.rsplit_once('.').map(|x| x.0).unwrap_or(file);
        if matches!(stem, "lib" | "main" | "mod") {
            // crate root or module root: the nearest meaningful directory names it.
            segs.iter()
                .rev()
                .skip(1)
                .find(|s| !matches!(**s, "src" | "crates" | "lib" | "bin"))
                .map(|s| s.to_string())
                .unwrap_or_default()
        } else {
            stem.to_string()
        }
    } else {
        name.to_string()
    };
    let mut toks = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = core.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_alphanumeric() {
            if !cur.is_empty() {
                toks.push(std::mem::take(&mut cur));
            }
            continue;
        }
        // camelCase boundary: lower->Upper, or Upper followed by lower after an Upper run.
        let boundary = c.is_uppercase()
            && !cur.is_empty()
            && (chars[i - 1].is_lowercase()
                || chars.get(i + 1).is_some_and(|n| n.is_lowercase())
                    && chars[i - 1].is_uppercase());
        if boundary {
            toks.push(std::mem::take(&mut cur));
        }
        cur.extend(c.to_lowercase());
        if toks.len() > 32 {
            break;
        }
    }
    if !cur.is_empty() {
        toks.push(cur);
    }
    toks.truncate(32);
    toks
}

/// Normalised form: tokens joined by one space (word order matters).
pub fn normal_form(name: &str) -> String {
    name_tokens(name).join(" ")
}

/// Lexical block key: the first token (cheap blocking; the embedding decides inside a block).
pub fn block_key(name: &str) -> String {
    name_tokens(name).into_iter().next().unwrap_or_default()
}

fn entity_id_for(tenant: &str, canonical: &str) -> String {
    let d = Sha256::digest(format!("nx-entity\0{tenant}\0{canonical}").as_bytes());
    format!("ent_{}", hex::encode(&d[..8]))
}

impl SqliteNx {
    /// Resolves `name` to a canonical entity, creating one or merging into an existing one.
    ///
    /// # Errors
    /// `Validation` for empty / oversized names or names without word characters.
    pub fn resolve_entity(&self, tenant: &str, name: &str) -> Result<Resolution, StoreError> {
        validate_tenant(tenant)?;
        super::validate_text("name", name, MAX_NAME_BYTES)?;
        let name = name.trim();
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, rusqlite::TransactionBehavior::Immediate)?;
        if let Some(eid) = tx
            .query_row(
                "SELECT entity_id FROM nx_entity_aliases WHERE tenant = ?1 AND alias = ?2",
                params![tenant, name],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            let canonical: String = tx.query_row(
                "SELECT canonical FROM nx_entities WHERE tenant = ?1 AND entity_id = ?2",
                params![tenant, eid],
                |r| r.get(0),
            )?;
            return Ok(Resolution {
                entity_id: eid,
                canonical,
                method: "existing-alias".into(),
                cosine: 1.0,
            });
        }
        let key = block_key(name);
        if key.is_empty() {
            return Err(StoreError::Validation("name has no word characters".into()));
        }
        let qv = compute_deterministic_embedding(&normal_form(name), EMBED_DIMS);
        // 1+2: lexical block, then high-threshold embedding check against the canonical form.
        let cands: Vec<(String, String)> = {
            let mut st = tx.prepare("SELECT entity_id, canonical FROM nx_entities WHERE tenant = ?1 AND block_key = ?2 LIMIT 64")?;
            let v = st
                .query_map(params![tenant, key], |r| Ok((r.get(0)?, r.get(1)?)))?
                .collect::<Result<_, _>>()?;
            v
        };
        let mut best: Option<(String, String, f64)> = None;
        for (eid, canonical) in cands {
            let cv = compute_deterministic_embedding(&normal_form(&canonical), EMBED_DIMS);
            let cos = cosine_similarity(&qv, &cv);
            if cos >= MERGE_COSINE && best.as_ref().is_none_or(|b| cos > b.2) {
                best = Some((eid, canonical, cos));
            }
        }
        let mut method = "lexical+embedding";
        // 3: AST symbol resolution for paths the twin knows.
        if best.is_none() && (name.contains('/') || name.ends_with(".rs")) {
            let defs: Vec<String> = {
                let mut st = tx.prepare(
                    "SELECT short_name FROM nx_twin_symbols WHERE tenant = ?1 AND path = ?2
                     AND kind IN ('struct','enum','trait') ORDER BY line LIMIT 16",
                )?;
                let v = st
                    .query_map(params![tenant, name], |r| r.get(0))?
                    .collect::<Result<_, _>>()?;
                v
            };
            for d in defs {
                let dn = normal_form(&d);
                let hits: Vec<(String, String)> = {
                    let mut st = tx.prepare(
                        "SELECT entity_id, canonical FROM nx_entities WHERE tenant = ?1 AND block_key = ?2 LIMIT 64",
                    )?;
                    let v = st
                        .query_map(params![tenant, block_key(&d)], |r| {
                            Ok((r.get(0)?, r.get(1)?))
                        })?
                        .collect::<Result<_, _>>()?;
                    v
                };
                // The definition's normal form must equal the entity's (exact symbol match).
                if let Some((eid, canonical)) = hits.into_iter().find(|(_, c)| normal_form(c) == dn)
                {
                    best = Some((eid, canonical, 1.0));
                    method = "ast-symbol";
                    break;
                }
            }
        }
        let res = match best {
            Some((eid, canonical, cos)) => {
                tx.execute(
                    "INSERT INTO nx_entity_aliases(tenant, alias, entity_id, method) VALUES (?1, ?2, ?3, ?4)",
                    params![tenant, name, eid, method],
                )?;
                Resolution {
                    entity_id: eid,
                    canonical,
                    method: method.into(),
                    cosine: cos,
                }
            }
            None => {
                let eid = entity_id_for(tenant, name);
                tx.execute(
                    "INSERT INTO nx_entities(tenant, entity_id, canonical, block_key) VALUES (?1, ?2, ?3, ?4)",
                    params![tenant, eid, name, key],
                )?;
                tx.execute(
                    "INSERT INTO nx_entity_aliases(tenant, alias, entity_id, method) VALUES (?1, ?2, ?3, 'canonical')",
                    params![tenant, name, eid],
                )?;
                Resolution {
                    entity_id: eid,
                    canonical: name.to_string(),
                    method: "canonical".into(),
                    cosine: 1.0,
                }
            }
        };
        tx.commit()?;
        Ok(res)
    }

    /// All aliases of an entity with the method that merged each one, sorted by alias.
    pub fn entity_aliases(
        &self,
        tenant: &str,
        entity_id: &str,
    ) -> Result<Vec<(String, String)>, StoreError> {
        validate_tenant(tenant)?;
        let conn = self.lock();
        let mut st = conn.prepare("SELECT alias, method FROM nx_entity_aliases WHERE tenant = ?1 AND entity_id = ?2 ORDER BY alias")?;
        let v = st
            .query_map(params![tenant, entity_id], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// Undoes a wrong merge: `alias` becomes its own canonical entity again.
    pub fn split_alias(&self, tenant: &str, alias: &str) -> Result<String, StoreError> {
        validate_tenant(tenant)?;
        let mut conn = self.lock();
        let tx = crate::conncell::begin_write(&mut conn, rusqlite::TransactionBehavior::Deferred)?;
        let n = tx.execute(
            "DELETE FROM nx_entity_aliases WHERE tenant = ?1 AND alias = ?2 AND method <> 'canonical'",
            params![tenant, alias],
        )?;
        if n == 0 {
            return Err(StoreError::NotFound(format!("merged alias {alias}")));
        }
        let eid = entity_id_for(tenant, alias);
        // A split alias gets a block key no other name shares, so it is not re-merged at once.
        tx.execute(
            "INSERT INTO nx_entities(tenant, entity_id, canonical, block_key) VALUES (?1, ?2, ?3, ?4)",
            params![tenant, eid, alias, format!("split:{alias}")],
        )?;
        tx.execute(
            "INSERT INTO nx_entity_aliases(tenant, alias, entity_id, method) VALUES (?1, ?2, ?3, 'manual')",
            params![tenant, alias, eid],
        )?;
        tx.commit()?;
        Ok(eid)
    }
}
