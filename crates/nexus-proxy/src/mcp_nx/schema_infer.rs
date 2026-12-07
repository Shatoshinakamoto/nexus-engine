// =============================================================================
// File: crates/nexus-proxy/src/mcp_nx/schema_infer.rs
// Purpose: Tool-output schema inference, versioning and jsonpath key checks
//          (CAP-319). Most MCP tools declare only an input schema. MCP-NX watches
//          real outputs, infers a structural schema (types, properties, which keys are
//          always present, array item shapes), bumps a version whenever the structure
//          changes, and lets the caller pin a version. Before a `$ref ...#jsonpath:`
//          query is sent, `check_path` says whether the keys exist and lists the valid
//          keys at the first wrong step.
// Inputs:  tool outputs (untrusted JSON).
// Outputs: JSON Schema documents, versions, fingerprints, path verdicts.
// Security controls:
//   - CWE-400: depth cap 32, at most 1,024 properties per object, 4,096 tools.
//   - CWE-345: structure fingerprint is SHA-256 of the canonical schema JSON.
//   - Inference never executes or evaluates output content.
// Dependencies: serde_json, sha2 (via super::sha256_hex).
// =============================================================================

use super::pipe::{parse_jsonpath, Step};
use super::{sha256_hex, McpNxError, Result};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DEPTH: usize = 32;
const MAX_PROPS: usize = 1_024;
const MAX_TOOLS: usize = 4_096;

/// Inferred structure of one JSON position.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Shape {
    types: BTreeSet<&'static str>,
    props: BTreeMap<String, Shape>,
    required: Option<BTreeSet<String>>,
    items: Option<Box<Shape>>,
}

impl Shape {
    /// Infers the shape of one value.
    pub fn of(v: &Value) -> Result<Shape> {
        Self::of_depth(v, 0)
    }

    fn of_depth(v: &Value, d: usize) -> Result<Shape> {
        if d > MAX_DEPTH {
            return Err(McpNxError::Limit("output nesting depth".into()));
        }
        let mut s = Shape::default();
        match v {
            Value::Null => {
                s.types.insert("null");
            }
            Value::Bool(_) => {
                s.types.insert("boolean");
            }
            Value::Number(n) => {
                s.types
                    .insert(if n.is_f64() { "number" } else { "integer" });
            }
            Value::String(_) => {
                s.types.insert("string");
            }
            Value::Array(a) => {
                s.types.insert("array");
                let mut it: Option<Shape> = None;
                for x in a {
                    let xs = Self::of_depth(x, d + 1)?;
                    it = Some(match it {
                        None => xs,
                        Some(p) => p.merge(xs),
                    });
                }
                s.items = it.map(Box::new);
            }
            Value::Object(m) => {
                if m.len() > MAX_PROPS {
                    return Err(McpNxError::Limit("object has too many keys".into()));
                }
                s.types.insert("object");
                for (k, x) in m {
                    s.props.insert(k.clone(), Self::of_depth(x, d + 1)?);
                }
                s.required = Some(m.keys().cloned().collect());
            }
        }
        Ok(s)
    }

    /// Union of two shapes: types unite, keys unite, `required` keeps keys present in both.
    pub fn merge(mut self, o: Shape) -> Shape {
        self.types.extend(o.types.iter());
        // integer ⊂ number: once a float is seen the field is a number.
        if self.types.contains("number") {
            self.types.remove("integer");
        }
        for (k, v) in o.props {
            let merged = match self.props.remove(&k) {
                Some(p) => p.merge(v),
                None => v,
            };
            self.props.insert(k, merged);
        }
        self.required = match (self.required.take(), o.required) {
            (Some(a), Some(b)) => Some(a.intersection(&b).cloned().collect()),
            (a, None) => a,
            (None, b) => b,
        };
        self.items = match (self.items.take(), o.items) {
            (Some(a), Some(b)) => Some(Box::new(a.merge(*b))),
            (a, None) => a,
            (None, b) => b,
        };
        self
    }

    /// JSON Schema form (types as a string or a sorted array).
    pub fn to_schema(&self) -> Value {
        let mut m = serde_json::Map::new();
        let t: Vec<&str> = self.types.iter().copied().collect();
        m.insert(
            "type".into(),
            if t.len() == 1 { json!(t[0]) } else { json!(t) },
        );
        if !self.props.is_empty() {
            m.insert(
                "properties".into(),
                Value::Object(
                    self.props
                        .iter()
                        .map(|(k, v)| (k.clone(), v.to_schema()))
                        .collect(),
                ),
            );
        }
        if let Some(r) = &self.required {
            m.insert("required".into(), json!(r.iter().collect::<Vec<_>>()));
        }
        if let Some(i) = &self.items {
            m.insert("items".into(), i.to_schema());
        }
        Value::Object(m)
    }
}

#[derive(Debug, Clone)]
struct Entry {
    shape: Shape,
    version: u32,
    fingerprint: String,
    pinned: Option<(u32, String)>,
}

/// Per-tool inferred output schemas.
#[derive(Debug, Default, Clone)]
pub struct OutputSchemaRegistry {
    tools: BTreeMap<String, Entry>,
}

/// What one observation did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Observation {
    /// Schema version after the observation (starts at 1).
    pub version: u32,
    /// True when the structure changed (new version).
    pub changed: bool,
}

impl OutputSchemaRegistry {
    /// Empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Folds one output into the tool's schema.
    pub fn observe(&mut self, tool: &str, output: &Value) -> Result<Observation> {
        let s = Shape::of(output)?;
        if !self.tools.contains_key(tool) && self.tools.len() >= MAX_TOOLS {
            return Err(McpNxError::Limit("schema registry size".into()));
        }
        match self.tools.get_mut(tool) {
            None => {
                let fp = sha256_hex(s.to_schema().to_string().as_bytes());
                self.tools.insert(
                    tool.into(),
                    Entry {
                        shape: s,
                        version: 1,
                        fingerprint: fp,
                        pinned: None,
                    },
                );
                Ok(Observation {
                    version: 1,
                    changed: true,
                })
            }
            Some(e) => {
                let merged = e.shape.clone().merge(s);
                let fp = sha256_hex(merged.to_schema().to_string().as_bytes());
                let changed = fp != e.fingerprint;
                if changed {
                    e.version += 1;
                    e.fingerprint = fp;
                    e.shape = merged;
                }
                Ok(Observation {
                    version: e.version,
                    changed,
                })
            }
        }
    }

    /// Current inferred schema.
    pub fn schema(&self, tool: &str) -> Option<Value> {
        self.tools.get(tool).map(|e| e.shape.to_schema())
    }

    /// Current version.
    pub fn version(&self, tool: &str) -> Option<u32> {
        self.tools.get(tool).map(|e| e.version)
    }

    /// Pins the current version (the model's concept map uses it).
    pub fn pin(&mut self, tool: &str) -> Result<u32> {
        let e = self
            .tools
            .get_mut(tool)
            .ok_or_else(|| McpNxError::NotFound("tool schema".into()))?;
        e.pinned = Some((e.version, e.fingerprint.clone()));
        Ok(e.version)
    }

    /// True when the structure moved since the pin.
    pub fn drifted(&self, tool: &str) -> bool {
        self.tools.get(tool).is_some_and(|e| {
            e.pinned
                .as_ref()
                .is_some_and(|(_, fp)| *fp != e.fingerprint)
        })
    }

    /// Checks that a jsonpath only uses keys the inferred schema knows.
    ///
    /// # Errors
    /// `NotFound` naming the first unknown key and listing valid keys at that level.
    pub fn check_path(&self, tool: &str, path: &str) -> Result<()> {
        let e = self
            .tools
            .get(tool)
            .ok_or_else(|| McpNxError::NotFound("tool schema".into()))?;
        let mut cur = &e.shape;
        for step in parse_jsonpath(path)? {
            cur = match step {
                Step::Key(k) => match cur.props.get(&k) {
                    Some(n) => n,
                    None => {
                        return Err(McpNxError::NotFound(format!(
                            "key {k:?} is not in the output schema; valid keys: {}",
                            cur.props.keys().cloned().collect::<Vec<_>>().join(", ")
                        )))
                    }
                },
                Step::Index(_) | Step::Wildcard => match (&cur.items, cur.types.contains("object"))
                {
                    (Some(i), _) => i,
                    (None, true) if matches!(step, Step::Wildcard) => return Ok(()),
                    _ => {
                        return Err(McpNxError::NotFound(
                            "output is not an array at this step".into(),
                        ))
                    }
                },
            };
        }
        Ok(())
    }
}
