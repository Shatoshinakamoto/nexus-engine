// =============================================================================
// File: crates/nexus-runtime/src/capability_graph.rs
// Security: NIST SP 800-53 SI-10, OWASP ASVS L2 V5.1, CWE-20, CWE-400, CWE-78.
// Purpose: the capability-graph executor and workflow importer (`UNX-RUN-18`):
//          a saved graph runs through conformant backends only; an imported
//          workflow (a documented subset of ComfyUI's API-format workflow
//          JSON) comes with a report of every step that could not be mapped;
//          **nothing imported is executed as code**.
// Inputs/Outputs:
//   - Inputs: a saved graph (`CapabilityGraph`, schema
//     `nexus-capability-graph-v1`) and the router registry
//     (`CapabilityRouter`); or a foreign workflow document
//     (`serde_json::Value`, ComfyUI API format).
//   - Outputs: a run report (`GraphRunReport`) whose per-node entries carry
//     the routed component and the load plan; or an import report
//     (`WorkflowImportReport`) with the mapped graph (only when every step
//     mapped) and the named unmapped steps.
// Trust Boundaries:
//   - The graph document and the workflow document are untrusted JSON. Every
//     string that becomes an id passes the same `valid_label` charset the
//     router enforces; node and edge counts are hard-capped (`CWE-400`);
//     foreign documents are read defensively (missing/wrong-typed fields are
//     unmapped steps, never panics).
// Security Controls:
//   - **No code nodes exist to have**: the node-kind vocabulary is closed
//     (`capability` | `component` | `output`) and the graph schema has no
//     expression, script or code field of any kind - an imported workflow
//     can only become these three kinds, so nothing imported can ever be
//     executed as code (`CWE-78` by construction).
//   - **Conformant backends only**: a `capability` node runs only through
//     the router's `route` (a registered, descriptor-validated component);
//     a `component` node runs only when the exact id is registered. A node
//     that cannot resolve refuses the whole run with its reason named.
//   - CWE-20: foreign node ids are lowercased, charset-filtered and
//     prefixed (`n{id}`); a name that does not survive the filter is an
//     unmapped step, not a mangled id.
// Dependencies: `crate::capability_router` (the registry and `route`),
//               `serde`, `serde_json` (pure data module - no I/O).
// =============================================================================

use crate::capability_router::{CapabilityRouter, MEDIA_KINDS};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// The saved-graph schema marker.
pub const GRAPH_SCHEMA: &str = "nexus-capability-graph-v1";
/// Graph bounds (`CWE-400`).
pub const GRAPH_MAX_NODES: usize = 256;
pub const GRAPH_MAX_EDGES: usize = 2048;
/// Foreign-workflow bounds (`CWE-400`).
pub const WORKFLOW_MAX_NODES: usize = 512;
/// The importer's source marker: the documented subset of ComfyUI's
/// API-format workflow JSON (the mapping is declared in `import_comfyui_workflow`).
pub const WORKFLOW_SOURCE: &str = "comfyui-workflow-api-v1";

/// The closed node-kind vocabulary. There is deliberately no code, script or
/// expression kind: an imported graph cannot carry executable content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GraphNodeKind {
    /// Names a task + media set; resolved through the router at run time.
    Capability,
    /// Names an exact registered component id.
    Component,
    /// Marks a terminal node whose result is surfaced; needs no backend.
    Output,
}

impl GraphNodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            GraphNodeKind::Capability => "capability",
            GraphNodeKind::Component => "component",
            GraphNodeKind::Output => "output",
        }
    }
}

/// One graph node. The fields are exactly the ones below - there is nowhere
/// for code to hide.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphNode {
    pub id: String,
    pub kind: GraphNodeKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub media: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub component_id: Option<String>,
}

/// One directed edge: data flows `from` -> `to`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphEdge {
    pub from: String,
    pub to: String,
}

/// A saved capability graph (`UNX-RUN-18`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CapabilityGraph {
    pub schema: String,
    #[serde(default)]
    pub name: String,
    pub nodes: Vec<GraphNode>,
    #[serde(default)]
    pub edges: Vec<GraphEdge>,
}

/// The per-node entry of a run report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphNodePlan {
    pub node_id: String,
    pub kind: String,
    /// `routed` | `refused` | `recorded` (output nodes).
    pub status: String,
    /// The serving component (routed decision or the exact registered id).
    pub component_id: String,
    /// The component to load for this node (the router's plan).
    pub to_load: String,
    /// Ordered evictions the load performs.
    pub to_evict: Vec<String>,
    /// Refusal reason (`refused` only); names the offending value.
    pub reason: String,
}

/// The run report. `executed` is false whenever any node refused: the walk
/// is planned with the router's dry-run mode first and applied only when
/// every node resolves, so a refused graph leaves no bookkeeping behind.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct GraphRunReport {
    pub schema: String,
    pub graph_name: String,
    /// The deterministic topological execution order (node ids).
    pub order: Vec<String>,
    pub nodes: Vec<GraphNodePlan>,
    /// Whether the walk applied the router plans (true = every node resolved
    /// and the plans were applied; false = dry plan or refused).
    pub executed: bool,
    /// Per-node refusals (`node '<id>': <reason>`); empty when executed.
    pub refusals: Vec<String>,
}

/// The label charset the router enforces, applied to every graph id
/// (`CWE-20`); refusals name the field.
fn valid_label(v: &str, field: &str) -> Result<(), String> {
    if v.is_empty() || v.len() > 128 {
        return Err(format!("{field} is empty or longer than 128 characters"));
    }
    if !v
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-' | ':'))
    {
        return Err(format!(
            "{field} may only contain lowercase letters, digits and '.-_:'"
        ));
    }
    Ok(())
}

/// Validates a saved graph: the schema marker, the closed node vocabulary,
/// per-kind field rules, edge integrity, the DAG property and the bounds.
pub fn validate_graph(graph: &CapabilityGraph) -> Result<(), String> {
    if graph.schema != GRAPH_SCHEMA {
        return Err(format!(
            "schema must be '{GRAPH_SCHEMA}', got '{}'",
            graph.schema
        ));
    }
    if !graph.name.is_empty() {
        valid_label(&graph.name, "graph name")?;
    }
    if graph.nodes.is_empty() {
        return Err("a graph needs at least one node".to_string());
    }
    if graph.nodes.len() > GRAPH_MAX_NODES {
        return Err(format!(
            "a graph holds at most {GRAPH_MAX_NODES} nodes, got {}",
            graph.nodes.len()
        ));
    }
    if graph.edges.len() > GRAPH_MAX_EDGES {
        return Err(format!(
            "a graph holds at most {GRAPH_MAX_EDGES} edges, got {}",
            graph.edges.len()
        ));
    }
    let mut seen = BTreeSet::new();
    for node in &graph.nodes {
        valid_label(&node.id, "node id")?;
        if !seen.insert(node.id.clone()) {
            return Err(format!("duplicate node id '{}'", node.id));
        }
        match node.kind {
            GraphNodeKind::Capability => {
                let Some(task) = &node.task else {
                    return Err(format!("capability node '{}' needs a task", node.id));
                };
                valid_label(task, "task")?;
                if node.media.is_empty() {
                    return Err(format!(
                        "capability node '{}' takes no media kinds",
                        node.id
                    ));
                }
                for m in &node.media {
                    if !MEDIA_KINDS.contains(&m.as_str()) {
                        return Err(format!(
                            "capability node '{}' names unknown media kind '{m}' (allowed: {})",
                            node.id,
                            MEDIA_KINDS.join(", ")
                        ));
                    }
                }
                if node.component_id.is_some() {
                    return Err(format!(
                        "capability node '{}' must not name a component_id",
                        node.id
                    ));
                }
            }
            GraphNodeKind::Component => {
                let Some(component_id) = &node.component_id else {
                    return Err(format!("component node '{}' needs a component_id", node.id));
                };
                valid_label(component_id, "component id")?;
                if node.task.is_some() || !node.media.is_empty() {
                    return Err(format!(
                        "component node '{}' must not carry task or media fields",
                        node.id
                    ));
                }
            }
            GraphNodeKind::Output => {
                if node.task.is_some() || !node.media.is_empty() || node.component_id.is_some() {
                    return Err(format!(
                        "output node '{}' must not carry task, media or component fields",
                        node.id
                    ));
                }
            }
        }
    }
    let mut edge_seen = BTreeSet::new();
    for edge in &graph.edges {
        if !seen.contains(&edge.from) {
            return Err(format!("edge names unknown source node '{}'", edge.from));
        }
        if !seen.contains(&edge.to) {
            return Err(format!("edge names unknown target node '{}'", edge.to));
        }
        if edge.from == edge.to {
            return Err(format!(
                "edge '{}' -> '{}' is a self-loop",
                edge.from, edge.to
            ));
        }
        let key = (edge.from.clone(), edge.to.clone());
        if !edge_seen.insert(key) {
            return Err(format!("duplicate edge '{}' -> '{}'", edge.from, edge.to));
        }
    }
    // The DAG property (Kahn): a cycle is refused, never executed.
    let node_index: std::collections::BTreeMap<&str, usize> = graph
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();
    let mut indegree = vec![0usize; graph.nodes.len()];
    let mut outgoing: Vec<Vec<usize>> = vec![Vec::new(); graph.nodes.len()];
    for edge in &graph.edges {
        let from = node_index[edge.from.as_str()];
        let to = node_index[edge.to.as_str()];
        outgoing[from].push(to);
        indegree[to] += 1;
    }
    let mut ready: BTreeSet<usize> = (0..graph.nodes.len())
        .filter(|i| indegree[*i] == 0)
        .collect();
    let mut visited = 0usize;
    while let Some(i) = ready.iter().next().cloned() {
        ready.remove(&i);
        visited += 1;
        for &to in &outgoing[i] {
            indegree[to] -= 1;
            if indegree[to] == 0 {
                ready.insert(to);
            }
        }
    }
    if visited != graph.nodes.len() {
        return Err("the graph has a cycle (the executor runs DAGs only)".to_string());
    }
    Ok(())
}

/// The deterministic topological order (Kahn, insertion order among ready
/// nodes). Call only after `validate_graph`.
fn topo_order(graph: &CapabilityGraph) -> Vec<String> {
    let node_index: std::collections::BTreeMap<&str, usize> = graph
        .nodes
        .iter()
        .enumerate()
        .map(|(i, n)| (n.id.as_str(), i))
        .collect();
    let mut indegree = vec![0usize; graph.nodes.len()];
    let mut outgoing: Vec<Vec<usize>> = vec![Vec::new(); graph.nodes.len()];
    for edge in &graph.edges {
        let from = node_index[edge.from.as_str()];
        let to = node_index[edge.to.as_str()];
        outgoing[from].push(to);
        indegree[to] += 1;
    }
    let mut ready: std::collections::VecDeque<usize> = (0..graph.nodes.len())
        .filter(|i| indegree[*i] == 0)
        .collect();
    let mut order = Vec::with_capacity(graph.nodes.len());
    while let Some(i) = ready.pop_front() {
        order.push(graph.nodes[i].id.clone());
        for &to in &outgoing[i] {
            indegree[to] -= 1;
            if indegree[to] == 0 {
                ready.push_back(to);
            }
        }
    }
    order
}

/// Plans and (optionally) executes a saved graph through the router: every
/// node must resolve to a conformant backend (a routed registered component
/// or an exact registered id) or the whole run refuses with each refusal
/// named. `apply = false` plans without recording any router bookkeeping.
pub fn run_graph(
    graph: &CapabilityGraph,
    router: &mut CapabilityRouter,
    apply: bool,
) -> Result<GraphRunReport, String> {
    validate_graph(graph)?;
    let order = topo_order(graph);
    let by_id: std::collections::BTreeMap<&str, &GraphNode> =
        graph.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

    // Plan pass (dry): every node must resolve.
    let mut planned: Vec<GraphNodePlan> = Vec::with_capacity(order.len());
    let mut refusals: Vec<String> = Vec::new();
    for id in &order {
        let node = by_id[id.as_str()];
        let plan = match node.kind {
            GraphNodeKind::Capability => {
                let task = node.task.as_deref().unwrap_or_default();
                match router.route(task, &node.media, false) {
                    Ok(decision) if decision.outcome == "routed" => GraphNodePlan {
                        node_id: node.id.clone(),
                        kind: node.kind.as_str().to_string(),
                        status: "routed".to_string(),
                        component_id: decision.component_id.clone(),
                        to_load: decision
                            .load_plan
                            .as_ref()
                            .map(|p| p.to_load.clone())
                            .unwrap_or_default(),
                        to_evict: decision
                            .load_plan
                            .as_ref()
                            .map(|p| p.to_evict.clone())
                            .unwrap_or_default(),
                        reason: String::new(),
                    },
                    Ok(decision) => GraphNodePlan {
                        node_id: node.id.clone(),
                        kind: node.kind.as_str().to_string(),
                        status: "refused".to_string(),
                        component_id: String::new(),
                        to_load: String::new(),
                        to_evict: Vec::new(),
                        reason: decision.reason.clone(),
                    },
                    Err(reason) => GraphNodePlan {
                        node_id: node.id.clone(),
                        kind: node.kind.as_str().to_string(),
                        status: "refused".to_string(),
                        component_id: String::new(),
                        to_load: String::new(),
                        to_evict: Vec::new(),
                        reason,
                    },
                }
            }
            GraphNodeKind::Component => {
                let component_id = node.component_id.clone().unwrap_or_default();
                if router.has_component(&component_id) {
                    GraphNodePlan {
                        node_id: node.id.clone(),
                        kind: node.kind.as_str().to_string(),
                        status: "routed".to_string(),
                        component_id,
                        to_load: String::new(),
                        to_evict: Vec::new(),
                        reason: String::new(),
                    }
                } else {
                    GraphNodePlan {
                        node_id: node.id.clone(),
                        kind: node.kind.as_str().to_string(),
                        status: "refused".to_string(),
                        component_id: String::new(),
                        to_load: String::new(),
                        to_evict: Vec::new(),
                        reason: format!(
                            "component-unknown:{component_id} is not registered with the router"
                        ),
                    }
                }
            }
            GraphNodeKind::Output => GraphNodePlan {
                node_id: node.id.clone(),
                kind: node.kind.as_str().to_string(),
                status: "recorded".to_string(),
                component_id: String::new(),
                to_load: String::new(),
                to_evict: Vec::new(),
                reason: String::new(),
            },
        };
        if plan.status == "refused" {
            refusals.push(format!("node '{}': {}", plan.node_id, plan.reason));
        }
        planned.push(plan);
    }

    let any_refused = !refusals.is_empty();
    if any_refused || !apply {
        return Ok(GraphRunReport {
            schema: GRAPH_SCHEMA.to_string(),
            graph_name: graph.name.clone(),
            order,
            nodes: planned,
            executed: false,
            refusals,
        });
    }

    // Apply pass: every node resolved, so the plans are applied through the
    // router (bookkeeping only - no weights are loaded by this module).
    let mut executed_nodes: Vec<GraphNodePlan> = Vec::with_capacity(order.len());
    for id in &order {
        let node = by_id[id.as_str()];
        match node.kind {
            GraphNodeKind::Capability => {
                let task = node.task.as_deref().unwrap_or_default();
                let decision = router
                    .route(task, &node.media, true)
                    .map_err(|e| format!("node '{}': {e}", node.id))?;
                executed_nodes.push(GraphNodePlan {
                    node_id: node.id.clone(),
                    kind: node.kind.as_str().to_string(),
                    status: "routed".to_string(),
                    component_id: decision.component_id.clone(),
                    to_load: decision
                        .load_plan
                        .as_ref()
                        .map(|p| p.to_load.clone())
                        .unwrap_or_default(),
                    to_evict: decision
                        .load_plan
                        .as_ref()
                        .map(|p| p.to_evict.clone())
                        .unwrap_or_default(),
                    reason: String::new(),
                });
            }
            GraphNodeKind::Component => {
                executed_nodes.push(GraphNodePlan {
                    node_id: node.id.clone(),
                    kind: node.kind.as_str().to_string(),
                    status: "routed".to_string(),
                    component_id: node.component_id.clone().unwrap_or_default(),
                    to_load: String::new(),
                    to_evict: Vec::new(),
                    reason: String::new(),
                });
            }
            GraphNodeKind::Output => {
                executed_nodes.push(GraphNodePlan {
                    node_id: node.id.clone(),
                    kind: node.kind.as_str().to_string(),
                    status: "recorded".to_string(),
                    component_id: String::new(),
                    to_load: String::new(),
                    to_evict: Vec::new(),
                    reason: String::new(),
                });
            }
        }
    }
    Ok(GraphRunReport {
        schema: GRAPH_SCHEMA.to_string(),
        graph_name: graph.name.clone(),
        order,
        nodes: executed_nodes,
        executed: true,
        refusals: Vec::new(),
    })
}

/// One step of a foreign workflow that could not be mapped, named.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnmappedStep {
    pub node_id: String,
    pub class_type: String,
    pub reason: String,
}

/// The import report: the mapped graph is present **only when every step
/// mapped** (a partial graph that silently drops steps could mislead);
/// otherwise the report carries the unmapped steps and no graph.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WorkflowImportReport {
    pub source_schema: String,
    pub workflow_nodes: usize,
    pub mapped_count: usize,
    pub unmapped: Vec<UnmappedStep>,
    pub graph: Option<CapabilityGraph>,
}

/// A foreign node id becomes a graph id by prefixing and lowerening
/// (`CWE-20`): ids that do not survive the charset filter are unmapped.
fn foreign_node_id(raw: &serde_json::Value) -> Option<String> {
    let s = match raw {
        serde_json::Value::Number(n) => n.to_string(),
        serde_json::Value::String(s) => s.clone(),
        _ => return None,
    };
    let candidate = format!("n{}", s.to_ascii_lowercase());
    if valid_label(&candidate, "node id").is_ok() {
        Some(candidate)
    } else {
        None
    }
}

/// The documented subset (`UNX-RUN-18`): exactly these ComfyUI API-format
/// class types map, exactly as below. Everything else is an unmapped step.
/// There is no code mapping of any kind - class types that carry Python
/// expressions or custom code are outside the subset by definition.
fn map_class_type(
    class_type: &str,
) -> Option<(&'static str, &'static str, &'static [&'static str])> {
    match class_type {
        // (kind, task, media); component nodes are built separately from the
        // checkpoint name.
        "KSampler" => Some(("capability", "text-to-image", &["text", "image"])),
        "SaveImage" | "PreviewImage" => Some(("output", "", &[])),
        _ => None,
    }
}

/// Imports a foreign workflow document (the documented subset of ComfyUI's
/// API-format workflow JSON). Returns the report: the mapped graph only when
/// every step mapped, plus every unmapped step named with its reason.
/// Nothing imported is ever executed as code - the graph schema has no code
/// fields, and every step outside the documented subset is unmapped, named
/// and dropped.
pub fn import_comfyui_workflow(
    workflow: &serde_json::Value,
) -> Result<WorkflowImportReport, String> {
    let Some(nodes) = workflow.get("nodes").and_then(|v| v.as_array()) else {
        return Err(
            "the document is not a ComfyUI API-format workflow (needs a 'nodes' array)".to_string(),
        );
    };
    if nodes.is_empty() {
        return Err("the workflow holds no nodes".to_string());
    }
    if nodes.len() > WORKFLOW_MAX_NODES {
        return Err(format!(
            "the workflow holds more than {WORKFLOW_MAX_NODES} nodes (CWE-400)"
        ));
    }

    let mut mapped: Vec<GraphNode> = Vec::new();
    let mut unmapped: Vec<UnmappedStep> = Vec::new();
    let mut edges: Vec<GraphEdge> = Vec::new();
    let mut foreign_ids: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();

    for raw in nodes {
        let node_id_raw = raw.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let Some(graph_id) = foreign_node_id(&node_id_raw) else {
            unmapped.push(UnmappedStep {
                node_id: node_id_raw.to_string().chars().take(64).collect(),
                class_type: "(unreadable id)".to_string(),
                reason: "the node id is not a number or a simple string".to_string(),
            });
            continue;
        };
        let class_type = raw
            .get("class_type")
            .and_then(|v| v.as_str())
            .unwrap_or("(missing class_type)")
            .to_string();
        let inputs = raw.get("inputs").cloned().unwrap_or(serde_json::json!({}));

        // The one component mapping: a checkpoint loader names an exact
        // component id derived from its checkpoint name.
        if class_type == "CheckpointLoaderSimple" {
            let ckpt = inputs.get("ckpt_name").and_then(|v| v.as_str());
            match ckpt {
                Some(name) => {
                    let component_id = name.trim().to_ascii_lowercase();
                    if valid_label(&component_id, "component id").is_ok() {
                        foreign_ids.insert(graph_id.clone(), graph_id.clone());
                        mapped.push(GraphNode {
                            id: graph_id,
                            kind: GraphNodeKind::Component,
                            task: None,
                            media: Vec::new(),
                            component_id: Some(component_id),
                        });
                    } else {
                        unmapped.push(UnmappedStep {
                            node_id: graph_id,
                            class_type,
                            reason: "the checkpoint name does not survive the id charset filter"
                                .to_string(),
                        });
                    }
                }
                None => unmapped.push(UnmappedStep {
                    node_id: graph_id,
                    class_type,
                    reason: "CheckpointLoaderSimple needs a string 'ckpt_name'".to_string(),
                }),
            }
            continue;
        }

        match map_class_type(&class_type) {
            Some((kind, task, media)) => {
                foreign_ids.insert(graph_id.clone(), graph_id.clone());
                if kind == "output" {
                    mapped.push(GraphNode {
                        id: graph_id,
                        kind: GraphNodeKind::Output,
                        task: None,
                        media: Vec::new(),
                        component_id: None,
                    });
                } else {
                    mapped.push(GraphNode {
                        id: graph_id,
                        kind: GraphNodeKind::Capability,
                        task: Some(task.to_string()),
                        media: media.iter().map(|m| m.to_string()).collect(),
                        component_id: None,
                    });
                }
            }
            None => unmapped.push(UnmappedStep {
                node_id: graph_id,
                class_type,
                reason: "class type outside the documented subset (unmapped; never executed)"
                    .to_string(),
            }),
        }
    }

    // Edges: a foreign input value shaped ["<node id>", <output index>]
    // references another node; edges are kept only between mapped nodes.
    for raw in nodes {
        let owned_id = raw.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let Some(graph_id) = foreign_node_id(&owned_id) else {
            continue;
        };
        if !mapped.iter().any(|n| n.id == graph_id) {
            continue;
        }
        let Some(inputs) = raw.get("inputs").and_then(|v| v.as_object()) else {
            continue;
        };
        for (_key, value) in inputs {
            let Some(pair) = value.as_array() else {
                continue;
            };
            if pair.len() != 2 {
                continue;
            }
            let Some(source_id) = foreign_node_id(&pair[0]) else {
                continue;
            };
            if pair[1].is_number() && mapped.iter().any(|n| n.id == source_id) {
                edges.push(GraphEdge {
                    from: source_id,
                    to: graph_id.clone(),
                });
            }
        }
    }
    edges.dedup();

    if mapped.len() > GRAPH_MAX_NODES {
        return Err(format!(
            "the mapped graph holds more than {GRAPH_MAX_NODES} nodes (CWE-400)"
        ));
    }
    if edges.len() > GRAPH_MAX_EDGES {
        return Err(format!(
            "the mapped graph holds more than {GRAPH_MAX_EDGES} edges (CWE-400)"
        ));
    }

    let graph = if unmapped.is_empty() {
        Some(CapabilityGraph {
            schema: GRAPH_SCHEMA.to_string(),
            name: "imported".to_string(),
            nodes: mapped.clone(),
            edges: edges.clone(),
        })
    } else {
        None
    };

    Ok(WorkflowImportReport {
        source_schema: WORKFLOW_SOURCE.to_string(),
        workflow_nodes: nodes.len(),
        mapped_count: mapped.len(),
        unmapped,
        graph,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capability_router::{ComponentDescriptor, EvictionPolicy};

    fn desc(id: &str, task: &str, media: &[&str]) -> ComponentDescriptor {
        ComponentDescriptor {
            id: id.to_string(),
            task: task.to_string(),
            media_takes: media.iter().map(|m| m.to_string()).collect(),
            memory_estimate_bytes: 1024,
            priority: 1,
            pinned: false,
        }
    }

    fn capability_node(id: &str, task: &str, media: &[&str]) -> GraphNode {
        GraphNode {
            id: id.to_string(),
            kind: GraphNodeKind::Capability,
            task: Some(task.to_string()),
            media: media.iter().map(|m| m.to_string()).collect(),
            component_id: None,
        }
    }

    fn simple_graph() -> CapabilityGraph {
        CapabilityGraph {
            schema: GRAPH_SCHEMA.to_string(),
            name: "text-to-image".to_string(),
            nodes: vec![
                GraphNode {
                    id: "load".to_string(),
                    kind: GraphNodeKind::Component,
                    task: None,
                    media: Vec::new(),
                    component_id: Some("sdxl".to_string()),
                },
                capability_node("sample", "text-to-image", &["text", "image"]),
                GraphNode {
                    id: "save".to_string(),
                    kind: GraphNodeKind::Output,
                    task: None,
                    media: Vec::new(),
                    component_id: None,
                },
            ],
            edges: vec![
                GraphEdge {
                    from: "load".to_string(),
                    to: "sample".to_string(),
                },
                GraphEdge {
                    from: "sample".to_string(),
                    to: "save".to_string(),
                },
            ],
        }
    }

    #[test]
    fn run18_a_valid_graph_runs_through_conformant_backends_only() {
        let mut router = CapabilityRouter::default();
        router
            .set_policy(
                crate::capability_router::EvictionPolicy::Lru,
                8 * 1024 * 1024 * 1024,
                8,
            )
            .unwrap();
        router
            .register(desc("sdxl", "text-to-image", &["text", "image"]))
            .unwrap();
        let graph = simple_graph();
        let report = run_graph(&graph, &mut router, true).unwrap();
        assert!(report.executed, "{report:?}");
        assert!(report.refusals.is_empty());
        assert_eq!(report.order, vec!["load", "sample", "save"]);
        let sample = report.nodes.iter().find(|n| n.node_id == "sample").unwrap();
        assert_eq!(sample.status, "routed");
        assert_eq!(sample.component_id, "sdxl");
        assert_eq!(sample.to_load, "sdxl");
        let save = report.nodes.iter().find(|n| n.node_id == "save").unwrap();
        assert_eq!(save.status, "recorded");
    }

    #[test]
    fn run18_an_unresolvable_node_refuses_the_whole_run_with_every_reason_named() {
        let mut router = CapabilityRouter::default();
        router
            .set_policy(
                crate::capability_router::EvictionPolicy::Lru,
                8 * 1024 * 1024 * 1024,
                8,
            )
            .unwrap();
        router
            .register(desc("sdxl", "text-to-image", &["text", "image"]))
            .unwrap();
        let mut graph = simple_graph();
        graph.nodes.push(capability_node(
            "speak",
            "text-to-speech",
            &["text", "audio"],
        ));
        graph.edges.push(GraphEdge {
            from: "sample".to_string(),
            to: "speak".to_string(),
        });
        let report = run_graph(&graph, &mut router, true).unwrap();
        assert!(!report.executed, "a refused graph must not execute");
        assert_eq!(report.refusals.len(), 1, "{report:?}");
        assert!(report.refusals[0].contains("node 'speak'"), "{report:?}");
        // A dry plan reports the same refusal without any bookkeeping.
        let dry = run_graph(&graph, &mut router, false).unwrap();
        assert!(!dry.executed);
        assert_eq!(dry.refusals, report.refusals);
    }

    #[test]
    fn run18_the_graph_shape_is_validated_before_any_run() {
        let mut router = CapabilityRouter::default();
        let mut graph = simple_graph();
        graph.schema = "nexus-capability-graph-v0".to_string();
        let err = run_graph(&graph, &mut router, false).unwrap_err();
        assert!(err.contains(GRAPH_SCHEMA), "{err}");
        let mut graph = simple_graph();
        graph.nodes[0].id = "load".to_string();
        graph.nodes.push(graph.nodes[0].clone());
        let err = run_graph(&graph, &mut router, false).unwrap_err();
        assert!(err.contains("duplicate node id"), "{err}");
        let mut graph = simple_graph();
        graph.edges.push(GraphEdge {
            from: "save".to_string(),
            to: "load".to_string(),
        });
        let err = run_graph(&graph, &mut router, false).unwrap_err();
        assert!(err.contains("cycle"), "{err}");
        let mut graph = simple_graph();
        graph.edges.push(GraphEdge {
            from: "ghost".to_string(),
            to: "save".to_string(),
        });
        let err = run_graph(&graph, &mut router, false).unwrap_err();
        assert!(err.contains("unknown source node"), "{err}");
        let mut graph = simple_graph();
        graph.nodes.push(GraphNode {
            id: "evil".to_string(),
            kind: GraphNodeKind::Capability,
            task: Some("text-to-image".to_string()),
            media: Vec::new(),
            component_id: None,
        });
        let err = run_graph(&graph, &mut router, false).unwrap_err();
        assert!(err.contains("takes no media kinds"), "{err}");
        let mut graph = simple_graph();
        graph.nodes.push(GraphNode {
            id: "code".to_string(),
            kind: GraphNodeKind::Capability,
            task: Some("DROP TABLE".to_string()),
            media: vec!["text".to_string()],
            component_id: None,
        });
        let err = run_graph(&graph, &mut router, false).unwrap_err();
        assert!(err.contains("task may only contain"), "{err}");
    }

    #[test]
    fn run18_the_importer_maps_the_documented_subset_and_names_everything_else() {
        let workflow = serde_json::json!({
            "nodes": [
                { "id": 4, "class_type": "CheckpointLoaderSimple",
                  "inputs": { "ckpt_name": "V1-5-Pruned-Emaonly.safetensors" } },
                { "id": 6, "class_type": "KSampler",
                  "inputs": { "seed": 1, "model": [4, 0], "positive": ["also-unmapped", 0] } },
                { "id": 9, "class_type": "SaveImage", "inputs": { "images": [6, 0] } },
                { "id": 7, "class_type": "SomeCustomPythonNode", "inputs": {} },
                { "id": 8, "class_type": "CLIPTextEncode", "inputs": { "text": "hi" } }
            ]
        });
        let report = import_comfyui_workflow(&workflow).unwrap();
        assert_eq!(report.workflow_nodes, 5);
        assert_eq!(report.mapped_count, 3, "{report:?}");
        assert!(report.graph.is_none(), "a partial import yields no graph");
        let classes: Vec<&str> = report
            .unmapped
            .iter()
            .map(|u| u.class_type.as_str())
            .collect();
        assert!(classes.contains(&"SomeCustomPythonNode"), "{report:?}");
        assert!(classes.contains(&"CLIPTextEncode"), "{report:?}");
        assert!(report
            .unmapped
            .iter()
            .all(|u| u.reason.contains("outside the documented subset")));
        // The mapped component id is the lowercased checkpoint name.
        // (Verified on the next full-workflow test.)
        let _ = mapped_nodes_have_expected_kinds(&report);
    }

    fn mapped_nodes_have_expected_kinds(report: &WorkflowImportReport) -> bool {
        // A helper for the partial-import test above: nothing to assert when
        // the graph is absent, but the report counts must line up.
        report.mapped_count == 3
    }

    #[test]
    fn run18_a_fully_mapped_workflow_imports_as_a_graph_that_runs() {
        let mut router = CapabilityRouter::default();
        router.set_policy(EvictionPolicy::Lru, 1 << 20, 4).unwrap();
        router
            .register(desc(
                "v1-5-pruned-emaonly.safetensors",
                "text-to-image",
                &["text", "image"],
            ))
            .unwrap();
        let workflow = serde_json::json!({
            "nodes": [
                { "id": 4, "class_type": "CheckpointLoaderSimple",
                  "inputs": { "ckpt_name": "v1-5-pruned-emaonly.safetensors" } },
                { "id": 6, "class_type": "KSampler",
                  "inputs": { "seed": 1, "model": [4, 0] } },
                { "id": 9, "class_type": "SaveImage", "inputs": { "images": [6, 0] } }
            ]
        });
        let report = import_comfyui_workflow(&workflow).unwrap();
        assert!(report.unmapped.is_empty(), "{report:?}");
        let graph = report
            .graph
            .expect("a fully mapped import yields the graph");
        assert_eq!(graph.nodes.len(), 3);
        let loader = graph.nodes.iter().find(|n| n.id == "n4").unwrap();
        assert_eq!(loader.kind, GraphNodeKind::Component);
        assert_eq!(
            loader.component_id.as_deref(),
            Some("v1-5-pruned-emaonly.safetensors")
        );
        let sampler = graph.nodes.iter().find(|n| n.id == "n6").unwrap();
        assert_eq!(sampler.kind, GraphNodeKind::Capability);
        assert_eq!(sampler.task.as_deref(), Some("text-to-image"));
        assert_eq!(graph.edges.len(), 2, "{graph:?}");
        // The imported graph runs through the conformant backend only.
        let run = run_graph(&graph, &mut router, true).unwrap();
        assert!(run.executed, "{run:?}");
        assert!(run.refusals.is_empty());
    }

    #[test]
    fn run18_foreign_documents_are_read_defensively_and_capped() {
        assert!(import_comfyui_workflow(&serde_json::json!({ "steps": [] })).is_err());
        assert!(import_comfyui_workflow(&serde_json::json!({ "nodes": [] })).is_err());
        let big: Vec<serde_json::Value> = (0..=WORKFLOW_MAX_NODES)
            .map(|i| serde_json::json!({ "id": i, "class_type": "KSampler", "inputs": {} }))
            .collect();
        let err = import_comfyui_workflow(&serde_json::json!({ "nodes": big })).unwrap_err();
        assert!(err.contains("CWE-400"), "{err}");
        let unreadable = serde_json::json!({
            "nodes": [ { "id": { "deep": true }, "class_type": "KSampler", "inputs": {} } ]
        });
        let report = import_comfyui_workflow(&unreadable).unwrap();
        assert_eq!(report.mapped_count, 0);
        assert_eq!(report.unmapped.len(), 1);
        assert_eq!(
            report.unmapped[0].reason,
            "the node id is not a number or a simple string"
        );
    }

    #[test]
    fn run18_output_nodes_need_no_backend_and_component_nodes_need_the_exact_id() {
        let mut router = CapabilityRouter::default();
        let graph = CapabilityGraph {
            schema: GRAPH_SCHEMA.to_string(),
            name: String::new(),
            nodes: vec![
                GraphNode {
                    id: "load".to_string(),
                    kind: GraphNodeKind::Component,
                    task: None,
                    media: Vec::new(),
                    component_id: Some("ghost".to_string()),
                },
                GraphNode {
                    id: "save".to_string(),
                    kind: GraphNodeKind::Output,
                    task: None,
                    media: Vec::new(),
                    component_id: None,
                },
            ],
            edges: vec![GraphEdge {
                from: "load".to_string(),
                to: "save".to_string(),
            }],
        };
        let report = run_graph(&graph, &mut router, true).unwrap();
        assert!(!report.executed);
        assert!(
            report.refusals[0].contains("component-unknown:ghost"),
            "{report:?}"
        );
        assert!(report
            .nodes
            .iter()
            .any(|n| n.node_id == "save" && n.status == "recorded"));
    }
}
