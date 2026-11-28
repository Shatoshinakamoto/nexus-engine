// =============================================================================
// File: crates/nexus-p2p-profile/src/flow_core.rs
// Security: NIST SP 800-53 SI-10, OWASP ASVS L2, CWE-20, CWE-400, CWE-706, CWE-835.
// Purpose: P2P-AI Phase A Pure Orchestration Primitives (`nexus-p2p-core`
//          port inside workspace-pinned `nexus-p2p-profile`,
//          `docs/architecture/p2p-ai-porting-and-orchestration-plan.md` §4.1 &
//          `docs/architecture/p2p-ai-universal-sandbox-and-flows.md` §8):
//          1. Cross-dialect `GenerationOptions` translator (`OpenAI`, `Ollama`,
//             `Anthropic`, `NEXUS`) with explicit `unsupported_options`
//             reporting (`ADR-011` — zero silent option drops).
//          2. Bounded DAG validation, Kahn topological sort (cycle refusal),
//             `collect` / `first` fan-in join reducers, and `JSONPath`-subset
//             projection (`$.a.b[0]`, `ADR-019`).
//          3. `.p2pg` v1 binary graph wire format (`P2PG\x00\x01\x00\x00` +
//             4-byte BE length `<= 4 MiB` + UTF-8 JSON + 32-byte SHA-256
//             trailer, `ADR-021`).
//          4. Read-only `FlowExecutionTrace` schema for `NX-P9` Desktop P2P
//             Flow Viewer.
// Inputs:  Provider dialect JSON bodies, `FlowSpec` DAGs, `.p2pg` wire bytes.
// Outputs: Translated provider payloads + warnings, topological stage plans,
//          reduced join values, `.p2pg` frames, and `FlowExecutionTrace` records.
// Trust boundary: Untrusted `.p2pg` workflow bundles, untrusted flow JSON, and
//                 cross-provider generation option maps.
// Security controls:
//   - CWE-835 / CWE-400: Rejects cyclic flow graphs, caps nodes (`<= 128`),
//     edges (`<= 512`), JSONPath segments (`<= 16`), and `.p2pg` wire frames
//     (`<= 4 MiB`).
//   - FIPS 180-4 / CWE-353: Verifies trailing SHA-256 digest on `.p2pg` frames.
// Dependencies: `serde`, `serde_json`, `sha2`, `hex`.
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

/// `.p2pg` v1 magic header (`"P2PG\x00\x01\x00\x00"`, `ADR-021`).
pub const P2PG_MAGIC_V1: &[u8; 8] = b"P2PG\x00\x01\x00\x00";
/// Maximum `.p2pg` payload size (`4 MiB`, `CWE-400`).
pub const MAX_P2PG_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;
/// Maximum nodes in a P2P-AI flow DAG (`CWE-400`).
pub const MAX_FLOW_NODES: usize = 128;
/// Maximum edges in a P2P-AI flow DAG (`CWE-400`).
pub const MAX_FLOW_EDGES: usize = 512;

// =============================================================================
// 1. Cross-Dialect GenerationOptions Translator (`ADR-011`)
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderDialect {
    OpenAi,
    Ollama,
    Anthropic,
    Nexus,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CanonicalGenerationOptions {
    pub temperature: Option<f64>,
    pub top_p: Option<f64>,
    pub top_k: Option<u64>,
    pub max_tokens: Option<u64>,
    pub seed: Option<i64>,
    pub stop: Vec<String>,
    pub presence_penalty: Option<f64>,
    pub frequency_penalty: Option<f64>,
    pub repeat_penalty: Option<f64>,
    pub json_mode: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TranslatedDialectOptions {
    pub target_dialect: ProviderDialect,
    pub body_fields: Map<String, Value>,
    /// Options explicitly flagged because `target_dialect` has no native equivalent (`ADR-011`).
    pub unsupported_options: Vec<String>,
}

impl CanonicalGenerationOptions {
    /// Parses generation options from OpenAI or Ollama request fields into the
    /// canonical superset.
    pub fn from_request_json(obj: &Map<String, Value>) -> Self {
        let ollama_opts = obj.get("options").and_then(Value::as_object);
        let stop = obj
            .get("stop")
            .or_else(|| obj.get("stop_sequences"))
            .or_else(|| ollama_opts.and_then(|o| o.get("stop")))
            .map(|v| match v {
                Value::String(s) => vec![s.clone()],
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect(),
                _ => Vec::new(),
            })
            .unwrap_or_default();

        let json_mode = obj
            .get("format")
            .and_then(Value::as_str)
            .is_some_and(|f| f == "json")
            || obj
                .get("response_format")
                .and_then(|r| r.get("type"))
                .and_then(Value::as_str)
                .is_some_and(|t| t == "json_object" || t == "json_schema");

        Self {
            temperature: obj
                .get("temperature")
                .or_else(|| ollama_opts.and_then(|o| o.get("temperature")))
                .and_then(Value::as_f64),
            top_p: obj
                .get("top_p")
                .or_else(|| ollama_opts.and_then(|o| o.get("top_p")))
                .and_then(Value::as_f64),
            top_k: obj
                .get("top_k")
                .or_else(|| ollama_opts.and_then(|o| o.get("top_k")))
                .and_then(Value::as_u64),
            max_tokens: obj
                .get("max_tokens")
                .or_else(|| obj.get("max_completion_tokens"))
                .or_else(|| ollama_opts.and_then(|o| o.get("num_predict")))
                .and_then(Value::as_u64),
            seed: obj
                .get("seed")
                .or_else(|| ollama_opts.and_then(|o| o.get("seed")))
                .and_then(Value::as_i64),
            stop,
            presence_penalty: obj
                .get("presence_penalty")
                .or_else(|| ollama_opts.and_then(|o| o.get("presence_penalty")))
                .and_then(Value::as_f64),
            frequency_penalty: obj
                .get("frequency_penalty")
                .or_else(|| ollama_opts.and_then(|o| o.get("frequency_penalty")))
                .and_then(Value::as_f64),
            repeat_penalty: obj
                .get("repeat_penalty")
                .or_else(|| ollama_opts.and_then(|o| o.get("repeat_penalty")))
                .and_then(Value::as_f64),
            json_mode,
        }
    }

    /// Translates canonical options into `target`, reporting any unsupported
    /// fields explicitly instead of silently dropping them (`ADR-011`).
    pub fn to_dialect(&self, target: ProviderDialect) -> TranslatedDialectOptions {
        let mut out = Map::new();
        let mut unsupported = Vec::new();

        match target {
            ProviderDialect::OpenAi | ProviderDialect::Nexus => {
                if let Some(v) = self.temperature {
                    out.insert("temperature".into(), json!(v));
                }
                if let Some(v) = self.top_p {
                    out.insert("top_p".into(), json!(v));
                }
                if let Some(v) = self.max_tokens {
                    out.insert("max_tokens".into(), json!(v));
                }
                if let Some(v) = self.seed {
                    out.insert("seed".into(), json!(v));
                }
                if !self.stop.is_empty() {
                    out.insert("stop".into(), json!(self.stop));
                }
                if let Some(v) = self.presence_penalty {
                    out.insert("presence_penalty".into(), json!(v));
                }
                if let Some(v) = self.frequency_penalty {
                    out.insert("frequency_penalty".into(), json!(v));
                }
                if self.json_mode {
                    out.insert("response_format".into(), json!({"type": "json_object"}));
                }
                if let Some(v) = self.top_k {
                    if target == ProviderDialect::Nexus {
                        out.insert("top_k".into(), json!(v));
                    } else {
                        unsupported.push("top_k".into());
                    }
                }
                if let Some(v) = self.repeat_penalty {
                    if target == ProviderDialect::Nexus {
                        out.insert("repeat_penalty".into(), json!(v));
                    } else {
                        unsupported.push("repeat_penalty".into());
                    }
                }
            }
            ProviderDialect::Ollama => {
                let mut opts = Map::new();
                if let Some(v) = self.temperature {
                    opts.insert("temperature".into(), json!(v));
                }
                if let Some(v) = self.top_p {
                    opts.insert("top_p".into(), json!(v));
                }
                if let Some(v) = self.top_k {
                    opts.insert("top_k".into(), json!(v));
                }
                if let Some(v) = self.max_tokens {
                    opts.insert("num_predict".into(), json!(v));
                }
                if let Some(v) = self.seed {
                    opts.insert("seed".into(), json!(v));
                }
                if !self.stop.is_empty() {
                    opts.insert("stop".into(), json!(self.stop));
                }
                if let Some(v) = self.presence_penalty {
                    opts.insert("presence_penalty".into(), json!(v));
                }
                if let Some(v) = self.frequency_penalty {
                    opts.insert("frequency_penalty".into(), json!(v));
                }
                if let Some(v) = self.repeat_penalty {
                    opts.insert("repeat_penalty".into(), json!(v));
                }
                out.insert("options".into(), Value::Object(opts));
                if self.json_mode {
                    out.insert("format".into(), json!("json"));
                }
            }
            ProviderDialect::Anthropic => {
                if let Some(v) = self.temperature {
                    out.insert("temperature".into(), json!(v));
                }
                if let Some(v) = self.top_p {
                    out.insert("top_p".into(), json!(v));
                }
                if let Some(v) = self.top_k {
                    out.insert("top_k".into(), json!(v));
                }
                out.insert("max_tokens".into(), json!(self.max_tokens.unwrap_or(1024)));
                if !self.stop.is_empty() {
                    out.insert("stop_sequences".into(), json!(self.stop));
                }
                if self.seed.is_some() {
                    unsupported.push("seed".into());
                }
                if self.presence_penalty.is_some() {
                    unsupported.push("presence_penalty".into());
                }
                if self.frequency_penalty.is_some() {
                    unsupported.push("frequency_penalty".into());
                }
                if self.repeat_penalty.is_some() {
                    unsupported.push("repeat_penalty".into());
                }
                if self.json_mode {
                    unsupported.push("json_mode".into());
                }
            }
        }

        TranslatedDialectOptions {
            target_dialect: target,
            body_fields: out,
            unsupported_options: unsupported,
        }
    }
}

// =============================================================================
// 2. Flow DAG, Kahn Topological Sort, Join Reducers & JSONPath Projection
// =============================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum JoinMode {
    /// Wait for all upstream edges and merge their projected values into an array/map.
    Collect,
    /// Continue as soon as the first non-null upstream value arrives.
    First,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowNodeSpec {
    pub id: String,
    pub role: String,
    /// Workspace copies exposed at this stage (`["universal"]`, `["linux", "windows"]`, etc.).
    #[serde(default)]
    pub copies: Vec<String>,
    #[serde(default)]
    pub model_hint: Option<String>,
    #[serde(default)]
    pub join_mode: Option<JoinMode>,
    #[serde(default)]
    pub project_jsonpath: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowEdgeSpec {
    pub from: String,
    pub to: String,
    #[serde(default)]
    pub condition: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSpec {
    pub flow_id: String,
    pub title: String,
    pub nodes: Vec<FlowNodeSpec>,
    pub edges: Vec<FlowEdgeSpec>,
}

/// Validates `flow` bounds and returns a deterministic Kahn topological order,
/// refusing cyclic graphs or dangling edge endpoints (`CWE-835`, `ADR-019`).
pub fn toposort_flow_dag(flow: &FlowSpec) -> Result<Vec<String>, String> {
    if flow.nodes.is_empty() || flow.nodes.len() > MAX_FLOW_NODES {
        return Err(format!(
            "flow nodes count {} outside 1..={MAX_FLOW_NODES}",
            flow.nodes.len()
        ));
    }
    if flow.edges.len() > MAX_FLOW_EDGES {
        return Err(format!(
            "flow edges count {} exceeds {MAX_FLOW_EDGES}",
            flow.edges.len()
        ));
    }
    let mut indegree: BTreeMap<String, usize> = BTreeMap::new();
    let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for n in &flow.nodes {
        if indegree.insert(n.id.clone(), 0).is_some() {
            return Err(format!("duplicate flow node id '{}'", n.id));
        }
        adj.insert(n.id.clone(), Vec::new());
    }
    for e in &flow.edges {
        if !indegree.contains_key(&e.from) || !indegree.contains_key(&e.to) {
            return Err(format!(
                "edge '{} -> {}' references unknown node",
                e.from, e.to
            ));
        }
        if e.from == e.to {
            return Err(format!("self-loop on node '{}' refused", e.from));
        }
        adj.get_mut(&e.from).unwrap().push(e.to.clone());
        *indegree.get_mut(&e.to).unwrap() += 1;
    }

    let mut ready: VecDeque<String> = indegree
        .iter()
        .filter(|(_, &deg)| deg == 0)
        .map(|(id, _)| id.clone())
        .collect();
    let mut order = Vec::with_capacity(flow.nodes.len());

    while let Some(u) = ready.pop_front() {
        order.push(u.clone());
        if let Some(neighbors) = adj.get(&u) {
            let mut sorted_next = neighbors.clone();
            sorted_next.sort();
            for v in sorted_next {
                let deg = indegree.get_mut(&v).unwrap();
                *deg -= 1;
                if *deg == 0 {
                    ready.push_back(v);
                }
            }
        }
    }

    if order.len() != flow.nodes.len() {
        return Err(
            "cyclic flow graph refused (toposort visited fewer nodes than declared)".to_string(),
        );
    }
    Ok(order)
}

/// Evaluates a bounded `JSONPath` subset (`$`, `$.a.b`, `$.items[0].text`, `<= 16` hops)
/// without regexes or arbitrary script evaluation (`ADR-019`).
pub fn project_jsonpath_subset<'a>(
    root: &'a Value,
    expr: &str,
) -> Result<Option<&'a Value>, String> {
    let trimmed = expr.trim();
    if trimmed == "$" || trimmed.is_empty() {
        return Ok(Some(root));
    }
    let Some(rest) = trimmed.strip_prefix("$.") else {
        return Err(format!("JSONPath '{expr}' must start with '$' or '$.'"));
    };
    let segments: Vec<&str> = rest.split('.').collect();
    if segments.len() > 16 {
        return Err("JSONPath exceeds 16-segment depth limit".to_string());
    }

    let mut cur = root;
    for seg in segments {
        if let Some((field, idx_part)) = seg.split_once('[') {
            if !field.is_empty() {
                let Some(next) = cur.get(field) else {
                    return Ok(None);
                };
                cur = next;
            }
            let idx_str = idx_part
                .strip_suffix(']')
                .ok_or_else(|| format!("unclosed '[' in JSONPath segment '{seg}'"))?;
            let idx: usize = idx_str
                .parse()
                .map_err(|_| format!("invalid array index '{idx_str}' in JSONPath"))?;
            let Some(next) = cur.get(idx) else {
                return Ok(None);
            };
            cur = next;
        } else {
            let Some(next) = cur.get(seg) else {
                return Ok(None);
            };
            cur = next;
        }
    }
    Ok(Some(cur))
}

/// Applies `JoinMode::Collect` or `JoinMode::First` over upstream node outputs (`ADR-019`).
pub fn reduce_join_inputs(
    mode: JoinMode,
    upstream_outputs: &[(String, Value)],
    projection: Option<&str>,
) -> Result<Value, String> {
    match mode {
        JoinMode::Collect => {
            let mut map = Map::new();
            for (node_id, val) in upstream_outputs {
                let projected = match projection {
                    Some(p) => project_jsonpath_subset(val, p)?
                        .cloned()
                        .unwrap_or(Value::Null),
                    None => val.clone(),
                };
                map.insert(node_id.clone(), projected);
            }
            Ok(Value::Object(map))
        }
        JoinMode::First => {
            for (_node_id, val) in upstream_outputs {
                let projected = match projection {
                    Some(p) => project_jsonpath_subset(val, p)?
                        .cloned()
                        .unwrap_or(Value::Null),
                    None => val.clone(),
                };
                if !projected.is_null() {
                    return Ok(projected);
                }
            }
            Ok(Value::Null)
        }
    }
}

// =============================================================================
// 3. `.p2pg` v1 Binary Wire Envelope (`ADR-021`)
// =============================================================================

/// Encodes a validated `FlowSpec` into a `.p2pg` v1 binary wire frame:
/// `P2PG\x00\x01\x00\x00` (8B) || `payload_len_be_u32` (4B) || `utf8_json` || `sha256` (32B).
pub fn encode_p2pg_v1(flow: &FlowSpec) -> Result<Vec<u8>, String> {
    let _ = toposort_flow_dag(flow)?;
    let json_bytes = serde_json::to_vec(flow).map_err(|e| e.to_string())?;
    if json_bytes.len() > MAX_P2PG_PAYLOAD_BYTES {
        return Err("FlowSpec exceeds 4 MiB .p2pg wire ceiling".to_string());
    }
    let mut frame = Vec::with_capacity(12 + json_bytes.len() + 32);
    frame.extend_from_slice(P2PG_MAGIC_V1);
    frame.extend_from_slice(&(json_bytes.len() as u32).to_be_bytes());
    frame.extend_from_slice(&json_bytes);
    let digest = Sha256::digest(&frame);
    frame.extend_from_slice(&digest);
    Ok(frame)
}

/// Decodes and integrity-checks a `.p2pg` v1 binary wire frame, verifying both
/// the SHA-256 trailer and topological DAG acyclicity (`ADR-021`).
pub fn decode_p2pg_v1(bytes: &[u8]) -> Result<FlowSpec, String> {
    if bytes.len() < 12 + 2 + 32 {
        return Err("truncated .p2pg v1 wire frame".to_string());
    }
    if &bytes[0..8] != P2PG_MAGIC_V1 {
        return Err("missing P2PG v1 magic header".to_string());
    }
    let payload_len = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
    if payload_len == 0 || payload_len > MAX_P2PG_PAYLOAD_BYTES {
        return Err(format!("invalid .p2pg payload_len {payload_len}"));
    }
    if bytes.len() != 12 + payload_len + 32 {
        return Err(".p2pg frame length mismatch".to_string());
    }
    let expected_sha = Sha256::digest(&bytes[..12 + payload_len]);
    if expected_sha.as_slice() != &bytes[12 + payload_len..] {
        return Err(".p2pg SHA-256 trailer mismatch".to_string());
    }
    let flow: FlowSpec = serde_json::from_slice(&bytes[12..12 + payload_len])
        .map_err(|e| format!("invalid FlowSpec JSON in .p2pg: {e}"))?;
    let _ = toposort_flow_dag(&flow)?;
    Ok(flow)
}

// =============================================================================
// 4. Read-Only P2P Flow Execution Trace (`NX-P9` Desktop Viewer Contract)
// =============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowStageTraceEvent {
    pub stage_id: String,
    pub role: String,
    pub copies: Vec<String>,
    pub peer_node_id: String,
    pub model: String,
    pub status: String,
    pub duration_ms: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub tool_calls_emitted: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowExecutionTrace {
    pub trace_id: String,
    pub flow_id: String,
    pub title: String,
    pub topological_order: Vec<String>,
    pub active_copies_union: Vec<String>,
    pub stages: Vec<FlowStageTraceEvent>,
}

impl FlowExecutionTrace {
    /// Builds a read-only execution trace summary over a validated `FlowSpec` (`NX-P9`).
    pub fn summarize(
        trace_id: &str,
        flow: &FlowSpec,
        stages: Vec<FlowStageTraceEvent>,
    ) -> Result<Self, String> {
        let topological_order = toposort_flow_dag(flow)?;
        let mut copies_set = BTreeSet::new();
        for n in &flow.nodes {
            for c in &n.copies {
                copies_set.insert(c.clone());
            }
        }
        Ok(Self {
            trace_id: trace_id.to_string(),
            flow_id: flow.flow_id.clone(),
            title: flow.title.clone(),
            topological_order,
            active_copies_union: copies_set.into_iter().collect(),
            stages,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dialect_translator_flags_unsupported_options_honestly() {
        let raw: Map<String, Value> = serde_json::from_value(json!({
            "temperature": 0.2,
            "seed": 42,
            "repeat_penalty": 1.1,
            "max_tokens": 256
        }))
        .unwrap();
        let canon = CanonicalGenerationOptions::from_request_json(&raw);

        let oai = canon.to_dialect(ProviderDialect::OpenAi);
        assert_eq!(oai.unsupported_options, vec!["repeat_penalty"]);

        let anth = canon.to_dialect(ProviderDialect::Anthropic);
        assert!(anth.unsupported_options.contains(&"seed".to_string()));
        assert!(anth
            .unsupported_options
            .contains(&"repeat_penalty".to_string()));

        let ollama = canon.to_dialect(ProviderDialect::Ollama);
        assert!(ollama.unsupported_options.is_empty());
        assert_eq!(ollama.body_fields["options"]["num_predict"], 256);
    }

    #[test]
    fn dag_toposort_join_projection_and_p2pg_wire_roundtrip() {
        let flow = FlowSpec {
            flow_id: "cross-platform-fix".to_string(),
            title: "Edit Universal -> Test Linux/Windows -> Merge".to_string(),
            nodes: vec![
                FlowNodeSpec {
                    id: "edit".into(),
                    role: "editor".into(),
                    copies: vec!["universal".into()],
                    model_hint: None,
                    join_mode: None,
                    project_jsonpath: None,
                },
                FlowNodeSpec {
                    id: "test_linux".into(),
                    role: "tester".into(),
                    copies: vec!["linux".into()],
                    model_hint: None,
                    join_mode: None,
                    project_jsonpath: None,
                },
                FlowNodeSpec {
                    id: "test_win".into(),
                    role: "tester".into(),
                    copies: vec!["windows".into()],
                    model_hint: None,
                    join_mode: None,
                    project_jsonpath: None,
                },
                FlowNodeSpec {
                    id: "verdict".into(),
                    role: "arbiter".into(),
                    copies: vec!["universal".into()],
                    model_hint: None,
                    join_mode: Some(JoinMode::Collect),
                    project_jsonpath: Some("$.result.passed".into()),
                },
            ],
            edges: vec![
                FlowEdgeSpec {
                    from: "edit".into(),
                    to: "test_linux".into(),
                    condition: None,
                },
                FlowEdgeSpec {
                    from: "edit".into(),
                    to: "test_win".into(),
                    condition: None,
                },
                FlowEdgeSpec {
                    from: "test_linux".into(),
                    to: "verdict".into(),
                    condition: None,
                },
                FlowEdgeSpec {
                    from: "test_win".into(),
                    to: "verdict".into(),
                    condition: None,
                },
            ],
        };
        let order = toposort_flow_dag(&flow).unwrap();
        assert_eq!(order[0], "edit");
        assert_eq!(order[3], "verdict");

        let wire = encode_p2pg_v1(&flow).unwrap();
        let decoded = decode_p2pg_v1(&wire).unwrap();
        assert_eq!(decoded, flow);

        let joined = reduce_join_inputs(
            JoinMode::Collect,
            &[
                ("test_linux".into(), json!({"result": {"passed": true}})),
                ("test_win".into(), json!({"result": {"passed": false}})),
            ],
            Some("$.result.passed"),
        )
        .unwrap();
        assert_eq!(joined, json!({"test_linux": true, "test_win": false}));

        // Cycle refusal check!
        let mut cyclic = flow.clone();
        cyclic.edges.push(FlowEdgeSpec {
            from: "verdict".into(),
            to: "edit".into(),
            condition: None,
        });
        assert!(toposort_flow_dag(&cyclic).is_err());
    }
}
