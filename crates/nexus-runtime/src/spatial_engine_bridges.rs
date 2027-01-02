// =============================================================================
// File: crates/nexus-runtime/src/spatial_engine_bridges.rs
// Purpose: SPATIAL-05 (U39) — fail-closed preflight validator and argv-only
//          command planner for Unreal Engine 5+ Blueprint/PCG/Nanite JSON,
//          Unity 6+ prefabs, Godot 4+ headless scenes, and Blender GPLv3
//          arm's-length CLI (`--background --factory-startup`).
// Inputs/Outputs: Untrusted AI-generated Blueprint graphs, asset paths, and
//                 engine invocation requests -> validated preflight plan or
//                 fail-closed refusal (performs NO process spawning).
// Trust Boundaries: AI-generated graphs, file paths, external editor CLIs,
//                   and GPLv3 Blender isolation boundary.
// Security Controls:
//   - NIST SP 800-53 AC-3, CM-7, SI-10 / OWASP ASVS V5.1 (allow-listed node
//     classes, strict path checks, argv-only planning with no shell).
//   - CWE-22 (path traversal rejection), CWE-78 (no shell metacharacters or
//     `--python-expr`), CWE-94 (blocks unisolated host execution and arbitrary
//     OS/process nodes in generated Blueprint graphs), CWE-400 (node/edge/poly
//     caps).
//   - License isolation: Blender is strictly `ArmsLengthSubprocessOnly`;
//     `link_in_process = true` is denied.
// Dependencies: `serde`, `thiserror`, `crate::cad_3d_interchange::SandboxBoundary`
//               (zero new crates).
// =============================================================================

//! Game engine and headless Blender bridge validators (`SPATIAL-05`, `U39`).

use crate::cad_3d_interchange::SandboxBoundary;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

/// Maximum Blueprint nodes allowed per generated graph (`CWE-400`).
pub const MAX_BP_NODES: usize = 512;
/// Maximum Blueprint edges allowed per generated graph (`CWE-400`).
pub const MAX_BP_EDGES: usize = 1024;
/// Maximum relative asset path length (`CWE-400`).
pub const MAX_BRIDGE_PATH_CHARS: usize = 256;

/// Safe allow-listed Unreal Engine 5 Blueprint node categories (no OS/shell exec nodes).
const ALLOWED_UE_NODE_CLASSES: &[&str] = &[
    "EventBeginPlay",
    "EventTick",
    "InputAction",
    "Branch",
    "Sequence",
    "ForEachLoop",
    "SetActorLocation",
    "SetActorRotation",
    "SpawnActorFromClass",
    "SetStaticMesh",
    "SetMaterial",
    "PcgSamplePoints",
    "PrintString",
    "MathAdd",
    "MathMultiply",
];

/// Directed node inside a generated UE5 Blueprint graph.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UeBlueprintNode {
    pub id: String,
    pub class_name: String,
}

/// Directed edge between two Blueprint nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UeBlueprintEdge {
    pub from: String,
    pub to: String,
}

/// Preflight specification for a UE5 Blueprint graph and Nanite/Lumen/LOD asset budget.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ue5BlueprintPreflight {
    pub graph_name: String,
    pub nanite_enabled: bool,
    pub lumen_compatible: bool,
    pub lod_count: u8,
    pub triangle_count: u64,
    pub max_triangles: u64,
    pub nodes: Vec<UeBlueprintNode>,
    pub edges: Vec<UeBlueprintEdge>,
    pub sandbox: SandboxBoundary,
}

/// Supported external DCC / game-engine CLI bridge kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineBridgeKind {
    BlenderHeadlessCli,
    GodotHeadlessCli,
    UnityBatchCli,
}

/// Request to construct an argv-only headless command plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeLaunchRequest {
    pub engine: EngineBridgeKind,
    pub project_rel_path: String,
    pub output_rel_path: String,
    pub sandbox: SandboxBoundary,
    #[serde(default)]
    pub link_in_process: bool,
    #[serde(default)]
    pub allow_python_expr: bool,
}

/// Validated argv-only launch plan (never invokes a shell).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BridgeLaunchPlan {
    pub engine: EngineBridgeKind,
    pub argv: Vec<String>,
    pub sandbox: SandboxBoundary,
    pub arms_length_only: bool,
}

/// Fail-closed validation errors for `SPATIAL-05`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpatialBridgeError {
    #[error("unisolated host execution is rejected (CCR-6, CWE-94)")]
    SandboxRequired,
    #[error("copyleft engine cannot be linked in-process; use arm's-length CLI subprocess")]
    CopyleftInProcessDenied,
    #[error("inline --python-expr is disallowed; stage verified scripts inside the sandbox")]
    InlineScriptDenied,
    #[error("unsafe or traversal path `{0}` rejected (CWE-22)")]
    UnsafePath(String),
    #[error("graph name invalid")]
    InvalidGraphName,
    #[error("Blueprint graph exceeds hard node/edge cap (CWE-400)")]
    GraphTooLarge,
    #[error("duplicate Blueprint node id `{0}`")]
    DuplicateNode(String),
    #[error("Blueprint node class `{0}` is not on the safe allow-list")]
    DisallowedNodeClass(String),
    #[error("Blueprint edge references unknown node `{0}`")]
    UnknownEdgeNode(String),
    #[error("cycle detected in Blueprint graph at `{0}`")]
    CycleDetected(String),
    #[error("asset budget check failed: {0}")]
    BudgetFailed(&'static str),
}

fn validate_rel_path(raw: &str) -> Result<(), SpatialBridgeError> {
    if raw.is_empty()
        || raw.len() > MAX_BRIDGE_PATH_CHARS
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains(':')
        || raw.contains("..")
        || raw.contains('\0')
        || raw
            .chars()
            .any(|c| c.is_control() || matches!(c, '|' | ';' | '&' | '$' | '`' | '>' | '<'))
    {
        return Err(SpatialBridgeError::UnsafePath(raw.to_string()));
    }
    Ok(())
}

/// Validates a UE5 Blueprint graph and Nanite/LOD budget fail-closed.
pub fn validate_ue5_blueprint(spec: &Ue5BlueprintPreflight) -> Result<(), SpatialBridgeError> {
    if !spec.sandbox.is_isolated() {
        return Err(SpatialBridgeError::SandboxRequired);
    }
    if spec.graph_name.trim().is_empty()
        || spec.graph_name.len() > 128
        || spec.graph_name.chars().any(|c| c.is_control())
    {
        return Err(SpatialBridgeError::InvalidGraphName);
    }
    if spec.nodes.len() > MAX_BP_NODES || spec.edges.len() > MAX_BP_EDGES {
        return Err(SpatialBridgeError::GraphTooLarge);
    }
    if spec.max_triangles == 0 || spec.triangle_count > spec.max_triangles {
        return Err(SpatialBridgeError::BudgetFailed(
            "triangle_count > max_triangles",
        ));
    }
    if !spec.nanite_enabled && spec.lod_count == 0 {
        return Err(SpatialBridgeError::BudgetFailed(
            "non-Nanite mesh requires lod_count >= 1",
        ));
    }

    let mut ids = BTreeSet::new();
    for node in &spec.nodes {
        if !ALLOWED_UE_NODE_CLASSES.contains(&node.class_name.as_str()) {
            // SECURITY: reject arbitrary OS, exec, or Python Blueprint nodes (`CWE-94`).
            return Err(SpatialBridgeError::DisallowedNodeClass(
                node.class_name.clone(),
            ));
        }
        if !ids.insert(node.id.as_str()) {
            return Err(SpatialBridgeError::DuplicateNode(node.id.clone()));
        }
    }

    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for edge in &spec.edges {
        if !ids.contains(edge.from.as_str()) {
            return Err(SpatialBridgeError::UnknownEdgeNode(edge.from.clone()));
        }
        if !ids.contains(edge.to.as_str()) {
            return Err(SpatialBridgeError::UnknownEdgeNode(edge.to.clone()));
        }
        adj.entry(edge.from.as_str())
            .or_default()
            .push(edge.to.as_str());
    }

    // 3-color cycle detection (0=unvisited, 1=visiting, 2=done).
    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    for id in &ids {
        if dfs_has_cycle(id, &adj, &mut state) {
            return Err(SpatialBridgeError::CycleDetected((*id).to_string()));
        }
    }
    Ok(())
}

fn dfs_has_cycle<'a>(
    node: &'a str,
    adj: &BTreeMap<&'a str, Vec<&'a str>>,
    state: &mut BTreeMap<&'a str, u8>,
) -> bool {
    match state.get(node).copied().unwrap_or(0) {
        1 => return true,
        2 => return false,
        _ => {}
    }
    state.insert(node, 1);
    if let Some(nexts) = adj.get(node) {
        for &n in nexts {
            if dfs_has_cycle(n, adj, state) {
                return true;
            }
        }
    }
    state.insert(node, 2);
    false
}

/// Builds a validated argv-only launch plan for Blender, Godot, or Unity without spawning.
pub fn plan_engine_bridge(
    req: &BridgeLaunchRequest,
) -> Result<BridgeLaunchPlan, SpatialBridgeError> {
    if !req.sandbox.is_isolated() {
        return Err(SpatialBridgeError::SandboxRequired);
    }
    if req.allow_python_expr {
        // SECURITY: refuse inline code flags (`CWE-78`, `CWE-94`).
        return Err(SpatialBridgeError::InlineScriptDenied);
    }
    // SECURITY: Blender is GPLv3 — strictly arm's-length CLI subprocess only.
    if req.link_in_process && matches!(req.engine, EngineBridgeKind::BlenderHeadlessCli) {
        return Err(SpatialBridgeError::CopyleftInProcessDenied);
    }
    validate_rel_path(&req.project_rel_path)?;
    validate_rel_path(&req.output_rel_path)?;

    let (argv, arms_length_only) = match req.engine {
        EngineBridgeKind::BlenderHeadlessCli => (
            vec![
                "blender".to_string(),
                "--background".to_string(),
                "--factory-startup".to_string(),
                "--disable-autoexec".to_string(),
                req.project_rel_path.clone(),
                "--render-output".to_string(),
                req.output_rel_path.clone(),
            ],
            true,
        ),
        EngineBridgeKind::GodotHeadlessCli => (
            vec![
                "godot4".to_string(),
                "--headless".to_string(),
                "--path".to_string(),
                req.project_rel_path.clone(),
                "--export-release".to_string(),
                req.output_rel_path.clone(),
            ],
            false,
        ),
        EngineBridgeKind::UnityBatchCli => (
            vec![
                "unity".to_string(),
                "-batchmode".to_string(),
                "-nographics".to_string(),
                "-quit".to_string(),
                "-projectPath".to_string(),
                req.project_rel_path.clone(),
                "-buildTarget".to_string(),
                req.output_rel_path.clone(),
            ],
            false,
        ),
    };

    Ok(BridgeLaunchPlan {
        engine: req.engine,
        argv,
        sandbox: req.sandbox,
        arms_length_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ue5_blueprint_accepts_safe_dag_and_rejects_exec_cycle_or_budget() {
        let ok = Ue5BlueprintPreflight {
            graph_name: "BP_Door".to_string(),
            nanite_enabled: true,
            lumen_compatible: true,
            lod_count: 0,
            triangle_count: 12_000,
            max_triangles: 50_000,
            nodes: vec![
                UeBlueprintNode {
                    id: "n1".to_string(),
                    class_name: "EventBeginPlay".to_string(),
                },
                UeBlueprintNode {
                    id: "n2".to_string(),
                    class_name: "SetActorLocation".to_string(),
                },
            ],
            edges: vec![UeBlueprintEdge {
                from: "n1".to_string(),
                to: "n2".to_string(),
            }],
            sandbox: SandboxBoundary::RootlessContainer,
        };
        assert!(validate_ue5_blueprint(&ok).is_ok());

        let mut evil = ok.clone();
        evil.nodes[1].class_name = "SystemShellExec".to_string();
        assert!(matches!(
            validate_ue5_blueprint(&evil),
            Err(SpatialBridgeError::DisallowedNodeClass(_))
        ));

        let mut cyc = ok.clone();
        cyc.edges.push(UeBlueprintEdge {
            from: "n2".to_string(),
            to: "n1".to_string(),
        });
        assert!(matches!(
            validate_ue5_blueprint(&cyc),
            Err(SpatialBridgeError::CycleDetected(_))
        ));

        let mut no_lod = ok;
        no_lod.nanite_enabled = false;
        no_lod.lod_count = 0;
        assert!(matches!(
            validate_ue5_blueprint(&no_lod),
            Err(SpatialBridgeError::BudgetFailed(_))
        ));
    }

    #[test]
    fn bridge_planner_isolates_blender_and_blocks_traversal_and_inline_scripts() {
        let req = BridgeLaunchRequest {
            engine: EngineBridgeKind::BlenderHeadlessCli,
            project_rel_path: "scenes/room.blend".to_string(),
            output_rel_path: "out/render_".to_string(),
            sandbox: SandboxBoundary::Bubblewrap,
            link_in_process: false,
            allow_python_expr: false,
        };
        let plan = plan_engine_bridge(&req).unwrap();
        assert!(plan.arms_length_only);
        assert!(plan.argv.contains(&"--background".to_string()));
        assert!(plan.argv.contains(&"--disable-autoexec".to_string()));

        let mut link = req.clone();
        link.link_in_process = true;
        assert_eq!(
            plan_engine_bridge(&link),
            Err(SpatialBridgeError::CopyleftInProcessDenied)
        );

        let mut py = req.clone();
        py.allow_python_expr = true;
        assert_eq!(
            plan_engine_bridge(&py),
            Err(SpatialBridgeError::InlineScriptDenied)
        );

        let mut trav = req.clone();
        trav.project_rel_path = "../secret.blend".to_string();
        assert!(matches!(
            plan_engine_bridge(&trav),
            Err(SpatialBridgeError::UnsafePath(_))
        ));

        let mut host = req;
        host.sandbox = SandboxBoundary::HostUnisolated;
        assert_eq!(
            plan_engine_bridge(&host),
            Err(SpatialBridgeError::SandboxRequired)
        );
    }
}
