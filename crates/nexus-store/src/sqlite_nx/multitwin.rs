// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/multitwin.rs
// Purpose: Multi-workspace federation query (fourth mode CAP-275). Several project twins (one
//          SQLite-NX file per repository) are mounted READ-ONLY at once, so a model can search a
//          symbol across every authorized repository in one pass and check that a producer
//          service's struct (the wire contract it serialises) is compatible with the struct a
//          consumer service deserialises:
//            - breaking: a field the consumer requires (non-`Option`) that the producer lacks,
//              or a field present in both with different types;
//            - tolerated: producer-only fields (ignored by the consumer) and consumer `Option`
//              fields the producer does not send.
// Inputs:  operator allow-list of repository roots, mount list (alias, twin file, tenant),
//          symbol / struct names.
// Outputs: cross-repo symbol hits, `ContractReport`.
// Security controls:
//   - NIST AC-3 / CWE-22: a twin file is mounted only if its canonical path lies under one of
//     the operator's authorized roots; aliases are allow-listed identifiers.
//   - Read-only: files are opened with SQLITE_OPEN_READ_ONLY (no write can reach them).
//   - CWE-89: bound parameters only; CWE-400: at most 32 mounts, 1,000 hits.
// Dependencies: rusqlite.
// =============================================================================

use super::validate_tenant;
use crate::StoreError;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const MAX_MOUNTS: usize = 32;

/// A symbol found in one mounted repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FedHit {
    pub repo: String,
    pub path: String,
    pub qual_name: String,
    pub kind: String,
    pub line: i64,
}

/// Producer/consumer compatibility of one struct.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractReport {
    pub compatible: bool,
    /// Required consumer fields the producer does not send.
    pub missing_required: Vec<String>,
    /// (field, producer type, consumer type).
    pub type_mismatch: Vec<(String, String, String)>,
    /// Producer fields the consumer ignores.
    pub ignored_by_consumer: Vec<String>,
    /// Optional consumer fields the producer does not send.
    pub optional_absent: Vec<String>,
}

struct Mount {
    conn: Connection,
    tenant: String,
}

/// Read-only federation over several twin files.
pub struct FederatedTwins {
    mounts: BTreeMap<String, Mount>,
}

fn alias_ok(a: &str) -> bool {
    !a.is_empty()
        && a.len() <= 32
        && a.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

impl FederatedTwins {
    /// Mounts `(alias, twin file, tenant)` entries; every file must be under an authorized root.
    pub fn mount(
        authorized_roots: &[PathBuf],
        mounts: &[(&str, &Path, &str)],
    ) -> Result<Self, StoreError> {
        if mounts.is_empty() || mounts.len() > MAX_MOUNTS {
            return Err(StoreError::Validation(format!(
                "mount 1..={MAX_MOUNTS} twins"
            )));
        }
        let roots: Vec<PathBuf> = authorized_roots
            .iter()
            .filter_map(|r| r.canonicalize().ok())
            .collect();
        let mut out = BTreeMap::new();
        for (alias, file, tenant) in mounts {
            validate_tenant(tenant)?;
            if !alias_ok(alias) || out.contains_key(*alias) {
                return Err(StoreError::Validation("bad or duplicate alias".into()));
            }
            let canon = file
                .canonicalize()
                .map_err(|_| StoreError::Validation("twin file not found".into()))?;
            // SECURITY: only twins inside an authorized repository root are mounted (CWE-22, AC-3).
            if !roots.iter().any(|r| canon.starts_with(r)) {
                return Err(StoreError::Validation(
                    "twin file is outside the authorized repositories".into(),
                ));
            }
            let conn = Connection::open_with_flags(
                &canon,
                OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
            )?;
            conn.execute_batch("PRAGMA query_only = ON;")?;
            out.insert(
                alias.to_string(),
                Mount {
                    conn,
                    tenant: tenant.to_string(),
                },
            );
        }
        Ok(Self { mounts: out })
    }

    /// Mounted aliases.
    pub fn repos(&self) -> Vec<String> {
        self.mounts.keys().cloned().collect()
    }

    /// Definitions of `name` (short or qualified) in every mounted repository.
    pub fn search_symbol(&self, name: &str) -> Result<Vec<FedHit>, StoreError> {
        super::validate_text("name", name, 256)?;
        let mut hits = Vec::new();
        for (alias, m) in &self.mounts {
            let mut st = m.conn.prepare(
                "SELECT path, qual_name, kind, line FROM nx_twin_symbols WHERE tenant = ?1 AND (short_name = ?2 OR qual_name = ?2) ORDER BY path, line LIMIT 1000",
            )?;
            for r in st.query_map(params![m.tenant, name], |r| {
                Ok(FedHit {
                    repo: alias.clone(),
                    path: r.get(0)?,
                    qual_name: r.get(1)?,
                    kind: r.get(2)?,
                    line: r.get(3)?,
                })
            })? {
                hits.push(r?);
            }
        }
        hits.truncate(1000);
        Ok(hits)
    }

    fn fields(&self, alias: &str, st_name: &str) -> Result<BTreeMap<String, String>, StoreError> {
        // SECURITY: constant SQL with bound parameters; `alias` only selects a mount (CWE-89).
        let m = self
            .mounts
            .get(alias)
            .ok_or_else(|| StoreError::NotFound(format!("mount {alias}")))?;
        let mut st = m.conn.prepare(
            "SELECT field, ty FROM nx_twin_fields WHERE tenant = ?1 AND struct_name = ?2",
        )?;
        let v: BTreeMap<String, String> = st
            .query_map(params![m.tenant, st_name], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<_, _>>()?;
        if v.is_empty() {
            return Err(StoreError::NotFound(format!("struct {st_name} in {alias}")));
        }
        Ok(v)
    }

    /// Checks that `consumer`'s `struct_name` can read what `producer`'s `struct_name` sends.
    pub fn check_contract(
        &self,
        producer: &str,
        consumer: &str,
        struct_name: &str,
    ) -> Result<ContractReport, StoreError> {
        let p = self.fields(producer, struct_name)?;
        let c = self.fields(consumer, struct_name)?;
        let mut r = ContractReport::default();
        for (f, cty) in &c {
            match p.get(f) {
                None if cty.starts_with("Option<") => r.optional_absent.push(f.clone()),
                None => r.missing_required.push(f.clone()),
                // A producer T read as Option<T> is fine; any other difference is a mismatch.
                Some(pty) if pty != cty && *cty != format!("Option<{pty}>") => {
                    r.type_mismatch.push((f.clone(), pty.clone(), cty.clone()));
                }
                _ => {}
            }
        }
        r.ignored_by_consumer = p.keys().filter(|f| !c.contains_key(*f)).cloned().collect();
        r.compatible = r.missing_required.is_empty() && r.type_mismatch.is_empty();
        Ok(r)
    }
}
