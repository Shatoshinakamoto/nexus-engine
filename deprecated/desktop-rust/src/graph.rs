// =============================================================================
// File: deprecated/desktop-rust/src/graph.rs
// Purpose: Pure-Rust swarm topology DAG state, validation, and atomic JSON
//          session persistence matching deprecated/desktop-electron/src/lib/graph.js.
// Security: Bounded clamping on node parameters, cycle prevention via Kahn's
//           algorithm, and monotonic node/edge identifiers.
// =============================================================================

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum NodeType {
    Source,
    Router,
    Cluster,
    Convert,
    Runtime,
    Sink,
}

impl NodeType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Router => "router",
            Self::Cluster => "cluster",
            Self::Convert => "convert",
            Self::Runtime => "runtime",
            Self::Sink => "sink",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Source => "Model source",
            Self::Router => "MoE router",
            Self::Cluster => "Cluster shard",
            Self::Convert => "Convert to NEXUS",
            Self::Runtime => "Runtime",
            Self::Sink => "OpenAI-compatible endpoint",
        }
    }

    pub fn inputs(self) -> usize {
        match self {
            Self::Source => 0,
            _ => 1,
        }
    }

    pub fn outputs(self) -> usize {
        match self {
            Self::Sink => 0,
            _ => 1,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Position {
    pub x: f64,
    pub y: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphNode {
    pub id: String,
    #[serde(rename = "type")]
    pub node_type: NodeType,
    pub label: String,
    pub params: Map<String, Value>,
    pub position: Position,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphEdge {
    pub id: String,
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SwarmGraph {
    pub version: u32,
    pub name: String,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    #[serde(rename = "nextId", default = "default_one")]
    pub next_id: usize,
    #[serde(rename = "nextEdgeId", default = "default_one")]
    pub next_edge_id: usize,
}

fn default_one() -> usize {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GraphIssue {
    pub level: String,
    pub code: String,
    #[serde(rename = "nodeId", skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ValidationResult {
    pub ok: bool,
    pub issues: Vec<GraphIssue>,
    pub order: Vec<String>,
    pub stats: Value,
}

pub fn create_graph(name: &str) -> SwarmGraph {
    SwarmGraph {
        version: SCHEMA_VERSION,
        name: if name.trim().is_empty() {
            "untitled-swarm".to_string()
        } else {
            name.trim().to_string()
        },
        nodes: Vec::new(),
        edges: Vec::new(),
        next_id: 1,
        next_edge_id: 1,
    }
}

pub fn defaults_for(node_type: NodeType) -> Map<String, Value> {
    let mut m = Map::new();
    match node_type {
        NodeType::Source => {
            m.insert("model".into(), json!(""));
            m.insert("format".into(), json!("gguf"));
        }
        NodeType::Router => {
            m.insert("experts".into(), json!(8));
            m.insert("topK".into(), json!(2));
            m.insert("temperature".into(), json!(1.0));
            m.insert("capacityFactor".into(), json!(1.25));
            m.insert("balanceLoss".into(), json!(true));
        }
        NodeType::Cluster => {
            m.insert("nodes".into(), json!(1));
            m.insert("strategy".into(), json!("tensor"));
            m.insert("vramBudget".into(), json!(8));
            m.insert("offload".into(), json!(true));
        }
        NodeType::Convert => {
            m.insert("target".into(), json!("nexus-ternary"));
            // UNX-GAP-21 / UNX-DOC-12: this default is stored on the node but no
            // code consumes it — the converter has no calibration-data path. The
            // label must be wired or removed in the desktop redesign (UNX-DSK-08).
            m.insert("calibration".into(), json!("absmean+svd"));
            m.insert("keepOriginal".into(), json!(true));
        }
        NodeType::Runtime => {
            m.insert("backend".into(), json!("auto"));
            m.insert("contextTokens".into(), json!(8192));
            m.insert("kvCache".into(), json!("q8"));
            m.insert("speculative".into(), json!(false));
        }
        NodeType::Sink => {
            m.insert("port".into(), json!(11435));
            m.insert("stream".into(), json!(true));
        }
    }
    m
}

pub fn sanitize_params(node_type: NodeType, raw: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for (key, value) in raw {
        match (node_type, key.as_str()) {
            (NodeType::Source, "model") => {
                if let Some(s) = value.as_str() {
                    out.insert(key.clone(), json!(s));
                }
            }
            (NodeType::Source, "format") => {
                if let Some(s) = value.as_str() {
                    if matches!(
                        s,
                        "gguf" | "safetensors" | "pytorch" | "onnx" | "numpy" | "raw" | "nexus-ternary" | "nxm-v2"
                    ) {
                        out.insert(key.clone(), json!(s));
                    }
                }
            }
            (NodeType::Router, "experts") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(2.0, 64.0).round() as i64));
                }
            }
            (NodeType::Router, "topK") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(1.0, 16.0).round() as i64));
                }
            }
            (NodeType::Router, "temperature") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(0.0, 2.0)));
                }
            }
            (NodeType::Router, "capacityFactor") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(0.5, 4.0)));
                }
            }
            (NodeType::Router, "balanceLoss")
            | (NodeType::Cluster, "offload")
            | (NodeType::Convert, "keepOriginal")
            | (NodeType::Runtime, "speculative")
            | (NodeType::Sink, "stream") => {
                if let Some(b) = value.as_bool() {
                    out.insert(key.clone(), json!(b));
                }
            }
            (NodeType::Cluster, "nodes") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(1.0, 64.0).round() as i64));
                }
            }
            (NodeType::Cluster, "vramBudget") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(1.0, 128.0).round() as i64));
                }
            }
            (NodeType::Cluster, "strategy") => {
                if let Some(s) = value.as_str() {
                    if matches!(s, "tensor" | "pipeline" | "data") {
                        out.insert(key.clone(), json!(s));
                    }
                }
            }
            (NodeType::Convert, "target") => {
                if let Some(s) = value.as_str() {
                    if matches!(s, "nexus-ternary" | "nexus-gguf") {
                        out.insert(key.clone(), json!(s));
                    }
                }
            }
            (NodeType::Convert, "calibration") => {
                if let Some(s) = value.as_str() {
                    if matches!(s, "none" | "svd" | "absmean" | "absmean+svd") {
                        out.insert(key.clone(), json!(s));
                    }
                }
            }
            (NodeType::Runtime, "backend") => {
                if let Some(s) = value.as_str() {
                    if matches!(s, "auto" | "cpu" | "simd" | "wgpu") {
                        out.insert(key.clone(), json!(s));
                    }
                }
            }
            (NodeType::Runtime, "contextTokens") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(512.0, 131072.0).round() as i64));
                }
            }
            (NodeType::Runtime, "kvCache") => {
                if let Some(s) = value.as_str() {
                    if matches!(s, "f16" | "q8" | "q4") {
                        out.insert(key.clone(), json!(s));
                    }
                }
            }
            (NodeType::Sink, "port") => {
                if let Some(n) = value.as_f64().filter(|n| n.is_finite()) {
                    out.insert(key.clone(), json!(n.clamp(1.0, 65535.0).round() as u16));
                }
            }
            _ => {}
        }
    }
    out
}

pub fn add_node(
    graph: &SwarmGraph,
    node_type: NodeType,
    patch: Option<&Map<String, Value>>,
    position: Option<Position>,
) -> SwarmGraph {
    let mut next = graph.clone();
    let slot = next.next_id.saturating_sub(1);
    let id = format!("n{}", next.next_id);
    next.next_id += 1;

    let mut params = defaults_for(node_type);
    if let Some(raw) = patch {
        for (k, v) in sanitize_params(node_type, raw) {
            params.insert(k, v);
        }
    }

    let pos = position.unwrap_or(Position {
        x: 40.0 + ((slot % 4) as f64) * 220.0,
        y: 40.0 + ((slot / 4) as f64) * 150.0,
    });

    next.nodes.push(GraphNode {
        id,
        node_type,
        label: node_type.label().to_string(),
        params,
        position: pos,
    });
    next
}

pub fn update_node(
    graph: &SwarmGraph,
    id: &str,
    patch: &Map<String, Value>,
) -> Result<SwarmGraph, String> {
    let mut next = graph.clone();
    let node = next
        .nodes
        .iter_mut()
        .find(|n| n.id == id)
        .ok_or_else(|| format!("Unknown node: {id}"))?;
    for (k, v) in sanitize_params(node.node_type, patch) {
        node.params.insert(k, v);
    }
    if let Some(label) = patch.get("label").and_then(Value::as_str) {
        let trimmed = label.trim();
        if !trimmed.is_empty() {
            node.label = trimmed.to_string();
        }
    }
    Ok(next)
}

pub fn remove_node(graph: &SwarmGraph, id: &str) -> Result<SwarmGraph, String> {
    if !graph.nodes.iter().any(|n| n.id == id) {
        return Err(format!("Unknown node: {id}"));
    }
    let mut next = graph.clone();
    next.nodes.retain(|n| n.id != id);
    next.edges.retain(|e| e.from != id && e.to != id);
    Ok(next)
}

pub fn topological_order(graph: &SwarmGraph) -> (Vec<String>, bool) {
    let mut indegree: HashMap<String, usize> =
        graph.nodes.iter().map(|n| (n.id.clone(), 0usize)).collect();
    let mut adj: HashMap<String, Vec<String>> = graph
        .nodes
        .iter()
        .map(|n| (n.id.clone(), Vec::new()))
        .collect();

    for edge in &graph.edges {
        if indegree.contains_key(&edge.from) && indegree.contains_key(&edge.to) {
            if let Some(list) = adj.get_mut(&edge.from) {
                list.push(edge.to.clone());
            }
            if let Some(deg) = indegree.get_mut(&edge.to) {
                *deg += 1;
            }
        }
    }

    let mut queue: VecDeque<String> = graph
        .nodes
        .iter()
        .filter(|n| indegree.get(&n.id).copied().unwrap_or(0) == 0)
        .map(|n| n.id.clone())
        .collect();
    let mut order = Vec::with_capacity(graph.nodes.len());

    while let Some(id) = queue.pop_front() {
        order.push(id.clone());
        if let Some(neighbors) = adj.get(&id) {
            for next in neighbors {
                if let Some(deg) = indegree.get_mut(next) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(next.clone());
                    }
                }
            }
        }
    }
    let cyclic = order.len() != graph.nodes.len();
    (order, cyclic)
}

pub fn connect(graph: &SwarmGraph, from: &str, to: &str) -> Result<SwarmGraph, String> {
    let src = graph
        .nodes
        .iter()
        .find(|n| n.id == from)
        .ok_or_else(|| format!("Unknown node: {from}"))?;
    let dst = graph
        .nodes
        .iter()
        .find(|n| n.id == to)
        .ok_or_else(|| format!("Unknown node: {to}"))?;
    if from == to {
        return Err("A node cannot connect to itself".to_string());
    }
    if src.node_type.outputs() == 0 {
        return Err(format!("{} has no output port", src.node_type.as_str()));
    }
    if dst.node_type.inputs() == 0 {
        return Err(format!("{} has no input port", dst.node_type.as_str()));
    }
    if graph.edges.iter().any(|e| e.from == from && e.to == to) {
        return Err("That edge already exists".to_string());
    }
    let mut next = graph.clone();
    let eid = format!("e{}", next.next_edge_id);
    next.next_edge_id += 1;
    next.edges.push(GraphEdge {
        id: eid,
        from: from.to_string(),
        to: to.to_string(),
    });
    if topological_order(&next).1 {
        return Err("That edge would create a cycle".to_string());
    }
    Ok(next)
}

pub fn disconnect(graph: &SwarmGraph, edge_id: &str) -> Result<SwarmGraph, String> {
    if !graph.edges.iter().any(|e| e.id == edge_id) {
        return Err(format!("Unknown edge: {edge_id}"));
    }
    let mut next = graph.clone();
    next.edges.retain(|e| e.id != edge_id);
    Ok(next)
}

pub fn unlink_node(graph: &SwarmGraph, node_id: &str) -> Result<SwarmGraph, String> {
    if !graph.nodes.iter().any(|n| n.id == node_id) {
        return Err(format!("Unknown node: {node_id}"));
    }
    let mut next = graph.clone();
    next.edges
        .retain(|e| e.from != node_id && e.to != node_id);
    Ok(next)
}

pub fn validate(graph: &SwarmGraph) -> ValidationResult {
    let mut issues = Vec::new();
    let (order, cyclic) = topological_order(graph);
    if cyclic {
        issues.push(GraphIssue {
            level: "error".into(),
            code: "cycle".into(),
            node_id: None,
            message: "The graph contains a cycle".into(),
        });
    }

    let sources = graph.nodes.iter().filter(|n| n.node_type == NodeType::Source).count();
    let sinks = graph.nodes.iter().filter(|n| n.node_type == NodeType::Sink).count();
    let runtimes = graph.nodes.iter().filter(|n| n.node_type == NodeType::Runtime).count();

    if sources == 0 {
        issues.push(GraphIssue {
            level: "error".into(),
            code: "no-source".into(),
            node_id: None,
            message: "Add at least one model source".into(),
        });
    }
    if sinks == 0 {
        issues.push(GraphIssue {
            level: "error".into(),
            code: "no-sink".into(),
            node_id: None,
            message: "Add an OpenAI-compatible endpoint so clients can connect".into(),
        });
    }
    if runtimes == 0 {
        issues.push(GraphIssue {
            level: "warn".into(),
            code: "no-runtime".into(),
            node_id: None,
            message: "No runtime stage: the graph cannot execute".into(),
        });
    }

    let mut ports = Vec::new();
    for node in &graph.nodes {
        let incoming = graph.edges.iter().filter(|e| e.to == node.id).count();
        let outgoing = graph.edges.iter().filter(|e| e.from == node.id).count();
        if incoming < node.node_type.inputs() {
            issues.push(GraphIssue {
                level: "error".into(),
                code: "unconnected-input".into(),
                node_id: Some(node.id.clone()),
                message: format!("{} has no input", node.label),
            });
        }
        if outgoing < node.node_type.outputs() {
            issues.push(GraphIssue {
                level: "error".into(),
                code: "unconnected-output".into(),
                node_id: Some(node.id.clone()),
                message: format!("{} has no output", node.label),
            });
        }
        if node.node_type == NodeType::Source
            && node
                .params
                .get("model")
                .and_then(Value::as_str)
                .unwrap_or("")
                .trim()
                .is_empty()
        {
            issues.push(GraphIssue {
                level: "error".into(),
                code: "missing-model".into(),
                node_id: Some(node.id.clone()),
                message: "Source has no model reference".into(),
            });
        }
        if node.node_type == NodeType::Router {
            let experts = node.params.get("experts").and_then(Value::as_i64).unwrap_or(8);
            let top_k = node.params.get("topK").and_then(Value::as_i64).unwrap_or(2);
            if top_k > experts {
                issues.push(GraphIssue {
                    level: "error".into(),
                    code: "topk-exceeds-experts".into(),
                    node_id: Some(node.id.clone()),
                    message: "top-k cannot exceed the expert count".into(),
                });
            }
        }
        if node.node_type == NodeType::Sink {
            let port = node.params.get("port").and_then(Value::as_u64).unwrap_or(11435);
            if port < 1024 {
                issues.push(GraphIssue {
                    level: "warn".into(),
                    code: "privileged-port".into(),
                    node_id: Some(node.id.clone()),
                    message: "Ports below 1024 need elevated privileges".into(),
                });
            }
            ports.push(port);
        }
    }

    let unique_ports: HashSet<u64> = ports.iter().copied().collect();
    if unique_ports.len() != ports.len() {
        issues.push(GraphIssue {
            level: "error".into(),
            code: "duplicate-port".into(),
            node_id: None,
            message: "Two endpoints share the same port".into(),
        });
    }

    let ok = !issues.iter().any(|i| i.level == "error");
    ValidationResult {
        ok,
        issues,
        order,
        stats: json!({
            "nodes": graph.nodes.len(),
            "edges": graph.edges.len(),
        }),
    }
}

pub struct GraphSession {
    current: SwarmGraph,
    file_path: Option<PathBuf>,
}

impl GraphSession {
    pub fn new(file_path: Option<PathBuf>) -> Self {
        let mut session = Self {
            current: create_graph("untitled-swarm"),
            file_path,
        };
        let _ = session.reload();
        session
    }

    pub fn snapshot(&self) -> Value {
        json!({
            "ok": true,
            "graph": self.current,
            "validation": validate(&self.current),
        })
    }

    pub fn persist(&self) {
        let Some(path) = &self.file_path else {
            return;
        };
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json_text) = serde_json::to_string_pretty(&self.current) {
            let _ = fs::write(path, json_text);
        }
    }

    pub fn reload(&mut self) -> Value {
        if let Some(path) = &self.file_path {
            if let Ok(text) = fs::read_to_string(path) {
                if let Ok(parsed) = serde_json::from_str::<SwarmGraph>(&text) {
                    self.current = parsed;
                }
            }
        }
        self.snapshot()
    }

    pub fn apply(&mut self, op: &Value) -> Value {
        let kind = op.get("kind").and_then(Value::as_str).unwrap_or("");
        let result: Result<SwarmGraph, String> = match kind {
            "add" => {
                let raw_type = op.get("type").cloned().unwrap_or(Value::Null);
                serde_json::from_value::<NodeType>(raw_type)
                    .map_err(|_| "Unknown node type".to_string())
                    .map(|nt| {
                        let patch = op.get("params").and_then(Value::as_object);
                        add_node(&self.current, nt, patch, None)
                    })
            }
            "update" => {
                let id = op.get("id").and_then(Value::as_str).unwrap_or("");
                let empty = Map::new();
                let patch = op.get("patch").and_then(Value::as_object).unwrap_or(&empty);
                update_node(&self.current, id, patch)
            }
            "remove" => {
                let id = op.get("id").and_then(Value::as_str).unwrap_or("");
                remove_node(&self.current, id)
            }
            "connect" => {
                let from = op.get("from").and_then(Value::as_str).unwrap_or("");
                let to = op.get("to").and_then(Value::as_str).unwrap_or("");
                connect(&self.current, from, to)
            }
            "disconnect" => {
                let id = op.get("id").and_then(Value::as_str).unwrap_or("");
                disconnect(&self.current, id)
            }
            "unlinkNode" => {
                let id = op.get("id").and_then(Value::as_str).unwrap_or("");
                unlink_node(&self.current, id)
            }
            "rename" => {
                let name = op.get("name").and_then(Value::as_str).unwrap_or("").trim();
                if name.is_empty() {
                    Err("A graph needs a name".to_string())
                } else {
                    let mut next = self.current.clone();
                    next.name = name.to_string();
                    Ok(next)
                }
            }
            "reset" => {
                let name = op.get("name").and_then(Value::as_str).unwrap_or("untitled-swarm");
                Ok(create_graph(name))
            }
            other => Err(format!("Unknown graph operation: {other}")),
        };

        match result {
            Ok(next) => {
                self.current = next;
                self.persist();
                self.snapshot()
            }
            Err(error) => json!({
                "ok": false,
                "error": error,
                "graph": self.current,
                "validation": validate(&self.current),
            }),
        }
    }
}

pub fn temp_session_file(name: &str) -> PathBuf {
    std::env::temp_dir().join(name)
}

#[allow(dead_code)]
fn _path_exists(path: &Path) -> bool {
    path.exists()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_cycle_detection_integer_ports_and_unlink() {
        let mut g = create_graph("rust-swarm");
        let mut src_patch = Map::new();
        src_patch.insert("model".into(), json!("llama3.2:3b"));
        src_patch.insert("format".into(), json!("nxm-v2"));
        g = add_node(&g, NodeType::Source, Some(&src_patch), None);
        g = add_node(&g, NodeType::Runtime, None, None);
        let mut sink_patch = Map::new();
        sink_patch.insert("port".into(), json!(11435.6));
        g = add_node(&g, NodeType::Sink, Some(&sink_patch), None);

        assert_eq!(g.nodes[0].params.get("format").unwrap(), "nxm-v2");
        assert_eq!(g.nodes[2].params.get("port").unwrap(), 11436);

        g = connect(&g, "n1", "n2").unwrap();
        g = connect(&g, "n2", "n3").unwrap();
        let val = validate(&g);
        assert!(val.ok);
        assert_eq!(val.order, vec!["n1", "n2", "n3"]);

        // Reject cycles
        assert!(connect(&g, "n2", "n1").is_err());

        // Monotonic edge IDs across disconnect & connect + unlinkNode
        g = disconnect(&g, "e1").unwrap();
        g = connect(&g, "n1", "n2").unwrap();
        assert_eq!(g.edges.last().unwrap().id, "e3");
        g = unlink_node(&g, "n2").unwrap();
        assert!(g.edges.is_empty());
    }

    #[test]
    fn graph_session_persists_and_reloads() {
        let file = temp_session_file(&format!("nexus-rust-graph-{}.json", std::process::id()));
        let _ = fs::remove_file(&file);
        {
            let mut s = GraphSession::new(Some(file.clone()));
            let res = s.apply(&json!({ "kind": "add", "type": "source", "params": { "model": "qwen" } }));
            assert_eq!(res["ok"], true);
        }
        {
            let s2 = GraphSession::new(Some(file.clone()));
            let snap = s2.snapshot();
            assert_eq!(snap["graph"]["nodes"].as_array().unwrap().len(), 1);
        }
        let _ = fs::remove_file(&file);
    }
}
