// =============================================================================
// File: crates/nexus-store/src/sqlite_nx/cursor.rs
// Purpose: Model-native latent database cursors (fourth mode CAP-241). Instead of a model
//          writing SQL text, its state patch (`H_state_delta`, the `BTreeMap<String, String>`
//          that the runtime's trap decoder emits — nexus-runtime fourth_mode.rs) is bound
//          directly to an operator-registered, parameterized prepared statement:
//            - `db.template`      names the statement, or (when absent) `db.h` carries a
//                                 comma-separated hidden-state vector that picks the template
//                                 whose key vector is nearest by cosine (>= `MIN_BIND_COSINE`);
//            - `db.slot.<name>`   are the typed slot values (int / real / text), parsed and
//                                 type-checked against the template's slot list;
//            - `db.offset`        continues a cursor.
//          The statement runs under the read-only authorizer sandbox (sandbox.rs) and returns a
//          typed row page of at most `slots` rows (bounded working-memory slots), the table
//          Concept Map of that page, and a continuation offset — never a text dump.
// Inputs:  templates (operator), state patches (model output: untrusted).
// Outputs: `LatentCursor` pages.
// Security controls:
//   - CWE-89: models never supply SQL; only values, bound as parameters.
//   - CWE-20: slot names/types are allow-listed per template; unknown or missing slots refuse.
//   - CWE-400: page size capped (64 rows); template count capped; vector length capped.
//   - Read-only: templates must pass the sandbox at registration and at every run (CAP-267).
// Dependencies: rusqlite, serde_json; sandbox::sandboxed_select, cosine_similarity.
// =============================================================================

use super::sandbox::ConceptMap;
use super::{validate_tenant, SqliteNx};
use crate::{cosine_similarity, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::Mutex;

/// Largest page of rows bound into working memory.
pub const MAX_CURSOR_SLOTS: usize = 64;
/// Minimum cosine for vector binding; below it no statement runs.
pub const MIN_BIND_COSINE: f64 = 0.80;
const MAX_TEMPLATES: usize = 256;

/// Slot value types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlotType {
    Int,
    Real,
    Text,
}

/// An operator-registered cursor template.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CursorTemplate {
    pub name: String,
    /// One SELECT over the sandbox views with `?1..?n` bound in slot order.
    pub sql: String,
    pub slots: Vec<(String, SlotType)>,
    /// Key vector for hidden-state binding (may be empty: name binding only).
    pub key: Vec<f32>,
}

/// One page of a latent cursor.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LatentCursor {
    pub template: String,
    /// How the template was chosen: `name` or `vector:<cosine>`.
    pub bound_by: String,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub concept_map: ConceptMap,
    /// Offset for the next page, `None` at the end.
    pub next_offset: Option<usize>,
}

/// In-memory template catalog (templates are code-like operator config, not data).
#[derive(Default)]
pub struct CursorCatalog {
    templates: Mutex<BTreeMap<String, CursorTemplate>>,
}

fn parse_slot(t: SlotType, raw: &str) -> Result<Value, StoreError> {
    let bad = || StoreError::Validation(format!("slot value does not parse as {t:?}"));
    Ok(match t {
        SlotType::Int => Value::from(raw.trim().parse::<i64>().map_err(|_| bad())?),
        SlotType::Real => {
            let f = raw.trim().parse::<f64>().map_err(|_| bad())?;
            serde_json::Number::from_f64(f)
                .map(Value::Number)
                .ok_or_else(bad)?
        }
        SlotType::Text => {
            if raw.len() > 4096 {
                return Err(bad());
            }
            Value::String(raw.to_string())
        }
    })
}

/// Maps a template name onto the telemetry id allow-list `[a-z0-9_.:-]{1,64}`.
fn tel_id(name: &str) -> String {
    let v: String = name
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '-'))
        .take(64)
        .collect();
    if v.is_empty() {
        "template".into()
    } else {
        v
    }
}

fn typed_default(t: SlotType) -> Value {
    match t {
        SlotType::Int => Value::from(0),
        SlotType::Real => Value::from(0.0),
        SlotType::Text => Value::String(String::new()),
    }
}

impl CursorCatalog {
    /// Registers a template after a dry run through the read-only sandbox.
    pub fn register(
        &self,
        db: &SqliteNx,
        tenant: &str,
        t: CursorTemplate,
    ) -> Result<(), StoreError> {
        super::validate_text("template name", &t.name, 64)?;
        if t.slots.len() > 16 || t.key.len() > 8192 || t.key.iter().any(|x| !x.is_finite()) {
            return Err(StoreError::Validation(
                "too many slots or bad key vector".into(),
            ));
        }
        let probe: Vec<Value> = t.slots.iter().map(|s| typed_default(s.1)).collect();
        db.sandboxed_select(tenant, &t.sql, &probe, 1)?; // refuses anything not read-only
        let mut m = self.templates.lock().unwrap_or_else(|e| e.into_inner());
        if m.len() >= MAX_TEMPLATES && !m.contains_key(&t.name) {
            return Err(StoreError::Validation("template catalog full".into()));
        }
        m.insert(t.name.clone(), t);
        Ok(())
    }

    /// Picks the template whose key is nearest to hidden-state vector `h` (cosine), or `None`
    /// when nothing reaches `MIN_BIND_COSINE`.
    pub fn bind_by_vector(&self, h: &[f32]) -> Option<(String, f64)> {
        let m = self.templates.lock().unwrap_or_else(|e| e.into_inner());
        m.values()
            .filter(|t| !t.key.is_empty() && t.key.len() == h.len())
            .map(|t| (t.name.clone(), cosine_similarity(&t.key, h)))
            .filter(|x| x.1 >= MIN_BIND_COSINE)
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }

    /// Binds a state patch to a template and returns one page of at most `slots` typed rows.
    ///
    /// # Errors
    /// `Validation` when no template binds, a slot is missing/unknown/mistyped, or the sandbox
    /// refuses the statement.
    pub fn open_cursor(
        &self,
        db: &SqliteNx,
        tenant: &str,
        delta: &BTreeMap<String, String>,
        slots: usize,
    ) -> Result<LatentCursor, StoreError> {
        validate_tenant(tenant)?;
        let (name, bound_by) = match delta.get("db.template") {
            Some(n) => (n.clone(), "name".to_string()),
            None => {
                let raw = delta.get("db.h").ok_or_else(|| {
                    StoreError::Validation("state patch names no db.template / db.h".into())
                })?;
                let h: Vec<f32> = raw
                    .split(',')
                    .take(8193)
                    .map(|x| x.trim().parse::<f32>())
                    .collect::<Result<_, _>>()
                    .map_err(|_| {
                        StoreError::Validation("db.h must be comma-separated floats".into())
                    })?;
                let (n, c) = self.bind_by_vector(&h).ok_or_else(|| {
                    StoreError::Validation("no template close enough to the hidden state".into())
                })?;
                (n, format!("vector:{c:.3}"))
            }
        };
        let t = {
            let m = self.templates.lock().unwrap_or_else(|e| e.into_inner());
            m.get(&name)
                .cloned()
                .ok_or_else(|| StoreError::NotFound(format!("cursor template {name}")))?
        };
        // SECURITY: only declared slots may appear; every declared slot must be present (CWE-20).
        for k in delta.keys() {
            if let Some(s) = k.strip_prefix("db.slot.") {
                if !t.slots.iter().any(|x| x.0 == s) {
                    return Err(StoreError::Validation(format!("unknown slot {s}")));
                }
            }
        }
        let mut params = Vec::with_capacity(t.slots.len() + 2);
        for (s, ty) in &t.slots {
            let raw = delta
                .get(&format!("db.slot.{s}"))
                .ok_or_else(|| StoreError::Validation(format!("missing slot {s}")))?;
            params.push(parse_slot(*ty, raw)?);
        }
        let offset: usize = match delta.get("db.offset") {
            Some(o) => o
                .trim()
                .parse()
                .map_err(|_| StoreError::Validation("db.offset must be an integer".into()))?,
            None => 0,
        };
        let page = slots.clamp(1, MAX_CURSOR_SLOTS);
        // Page with LIMIT/OFFSET bound as the last two parameters around the operator SQL.
        let n = t.slots.len();
        // SECURITY: t.sql is operator-registered and sandbox-checked; n is a usize; values stay bound (CWE-89).
        let paged = format!(
            "SELECT * FROM ({}) LIMIT ?{} OFFSET ?{}",
            t.sql,
            n + 1,
            n + 2
        );
        params.push(Value::from(page as i64 + 1)); // one extra row tells whether more exist
        params.push(Value::from(offset.min(1 << 40) as i64));
        let res = db.sandboxed_select(tenant, &paged, &params, page + 1)?;
        let mut rows = res.rows;
        let more = rows.len() > page;
        rows.truncate(page);
        let concept_map = super::sandbox::table_concept_map(&res.columns, &rows);
        // Telemetry (off unless enabled): rows delivered so far for this template; done on the last page.
        // SECURITY: the id is the operator's template name mapped to the telemetry allow-list, no row data (CWE-200).
        crate::telemetry::publish(
            "db.cursor",
            &tel_id(&name),
            crate::telemetry::TelemetryKind::Progress,
            (offset + rows.len()) as f64,
            None,
            !more,
        );
        Ok(LatentCursor {
            template: name,
            bound_by,
            columns: res.columns,
            next_offset: more.then_some(offset + page),
            rows,
            concept_map,
        })
    }
}
