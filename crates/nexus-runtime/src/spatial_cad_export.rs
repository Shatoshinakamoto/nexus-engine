// =============================================================================
// File: crates/nexus-runtime/src/spatial_cad_export.rs
// Purpose: SPATIAL-04 (U39 / 3DCAD-04) — deterministic pure-Rust watertight
//          ASCII STL, Wavefront OBJ, and XML-escaped URDF robotics exporter
//          from `SpatialDagV1`, plus sandboxed argv-only parametric CAD/OpenSCAD
//          CLI planner. Feeds exact emitted `MeshStats` straight back into
//          `spatial_core::verify_spatial_artifact` for round-trip verification.
// Inputs/Outputs: Validated `SpatialDagV1` -> watertight STL/OBJ/URDF text +
//                 verified `MeshStats`, or argv-only sandboxed CAD CLI plans.
// Trust Boundaries: Untrusted `SpatialDagV1` inputs, node labels, generated
//                   CAD scripts, and GPLv2 `openscad` subprocess boundary.
// Security Controls:
//   - NIST SP 800-53 AC-3, CM-7, SI-10 / OWASP ASVS V5.1.
//   - CWE-22 (path traversal rejection), CWE-78 (argv-only, no shell),
//     CWE-79 (strict XML escaping in URDF), CWE-94 (no host execution of
//     AI-generated CAD scripts; `SandboxBoundary::HostUnisolated` denied),
//     CWE-400 (capped output & solid count).
//   - License isolation: OpenSCAD (GPLv2) is strictly arm's-length CLI only.
// Dependencies: `serde`, `thiserror`, `crate::cad_3d_interchange::SandboxBoundary`,
//               `crate::spatial_core` (zero new crates).
// =============================================================================

//! Pure-Rust watertight STL/OBJ/URDF exporters & sandboxed CAD CLI planner (`SPATIAL-04`).

use crate::cad_3d_interchange::SandboxBoundary;
use crate::spatial_core::{
    validate_spatial_dag, ExactRationalMm, MeshStats, SpatialDagV1, SpatialError,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;
use thiserror::Error;

/// Maximum solid boxes emitted into a single ASCII STL/OBJ/URDF export (`CWE-400`).
pub const MAX_EXPORT_SOLIDS: usize = 512;

/// Exported mesh text paired with exact topology counts for the critic (`SPATIAL-03`).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ExportedMesh {
    pub format: &'static str,
    pub content: String,
    pub stats: MeshStats,
}

/// Parametric CAD CLI tool supported via sandboxed arm's-length invocation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParametricCadTool {
    Build123dPython,
    OpenScadCli,
}

/// Request to build an isolated argv-only CAD CLI invocation (`SPATIAL-04`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParametricCadCliRequest {
    pub tool: ParametricCadTool,
    pub script_rel_path: String,
    pub output_rel_path: String,
    pub sandbox: SandboxBoundary,
    #[serde(default)]
    pub link_in_process: bool,
}

/// Validated argv-only CAD CLI plan (never spawns a process).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ParametricCadCliPlan {
    pub tool: ParametricCadTool,
    pub argv: Vec<String>,
    pub sandbox: SandboxBoundary,
    pub arms_length_only: bool,
}

/// Errors emitted by `SPATIAL-04`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpatialCadExportError {
    #[error(transparent)]
    Spatial(#[from] SpatialError),
    #[error("too many solid nodes for export (max {MAX_EXPORT_SOLIDS})")]
    TooManySolids,
    #[error("unisolated host execution denied for CAD scripts (CCR-6, CWE-94)")]
    SandboxRequired,
    #[error("copyleft OpenSCAD cannot be linked in-process")]
    CopyleftInProcessDenied,
    #[error("unsafe relative path `{0}` (CWE-22)")]
    UnsafePath(String),
}

/// Generates 12 watertight CCW outward-facing triangles for an axis-aligned box.
fn box_triangles(
    ox: f64,
    oy: f64,
    oz: f64,
    sx: f64,
    sy: f64,
    sz: f64,
) -> [([f64; 3], [[f64; 3]; 3]); 12] {
    let x1 = ox + sx;
    let y1 = oy + sy;
    let z1 = oz + sz;
    let v000 = [ox, oy, oz];
    let v100 = [x1, oy, oz];
    let v110 = [x1, y1, oz];
    let v010 = [ox, y1, oz];
    let v001 = [ox, oy, z1];
    let v101 = [x1, oy, z1];
    let v111 = [x1, y1, z1];
    let v011 = [ox, y1, z1];
    [
        ([0.0, 0.0, -1.0], [v000, v010, v110]),
        ([0.0, 0.0, -1.0], [v000, v110, v100]),
        ([0.0, 0.0, 1.0], [v001, v101, v111]),
        ([0.0, 0.0, 1.0], [v001, v111, v011]),
        ([0.0, -1.0, 0.0], [v000, v100, v101]),
        ([0.0, -1.0, 0.0], [v000, v101, v001]),
        ([0.0, 1.0, 0.0], [v010, v011, v111]),
        ([0.0, 1.0, 0.0], [v010, v111, v110]),
        ([-1.0, 0.0, 0.0], [v000, v001, v011]),
        ([-1.0, 0.0, 0.0], [v000, v011, v010]),
        ([1.0, 0.0, 0.0], [v100, v110, v111]),
        ([1.0, 0.0, 0.0], [v100, v111, v101]),
    ]
}

fn solid_stats(solid_count: u64, min_wall: Option<ExactRationalMm>) -> MeshStats {
    // Each closed triangulated box has V=8, E=18, F=12 => V - E + F = 2, 0 boundary/non-manifold edges.
    MeshStats {
        vertices: solid_count * 8,
        edges: solid_count * 18,
        faces: solid_count * 12,
        boundary_edges: 0,
        non_manifold_edges: 0,
        degenerate_triangles: 0,
        inverted_normals: 0,
        estimated_vram_mib: ((solid_count * 12 * 48) / (1024 * 1024)).max(1) as u32,
        draw_calls: solid_count.min(u32::MAX as u64) as u32,
        observed_min_wall_mm: min_wall,
    }
}

fn sanitize_xml_attr(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_control() {
            continue;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

/// Emits a deterministic watertight ASCII STL from all solid nodes in `SpatialDagV1`.
pub fn emit_watertight_stl(dag: &SpatialDagV1) -> Result<ExportedMesh, SpatialCadExportError> {
    validate_spatial_dag(dag)?;
    let solids: Vec<_> = dag.nodes.iter().filter(|n| n.is_solid).collect();
    if solids.len() > MAX_EXPORT_SOLIDS {
        return Err(SpatialCadExportError::TooManySolids);
    }
    let mut stl = String::with_capacity(solids.len() * 1600 + 64);
    let name: String = dag
        .project_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .collect();
    let _ = writeln!(stl, "solid {name}");
    let mut min_wall: Option<ExactRationalMm> = None;

    for node in &solids {
        if let Some(w) = node.min_wall_thickness_mm {
            min_wall = match min_wall {
                None => Some(w),
                Some(prev) if w.cmp_exact(prev)? == std::cmp::Ordering::Less => Some(w),
                Some(prev) => Some(prev),
            };
        }
        let tris = box_triangles(
            node.bounds.origin[0].to_f64(),
            node.bounds.origin[1].to_f64(),
            node.bounds.origin[2].to_f64(),
            node.bounds.size[0].to_f64(),
            node.bounds.size[1].to_f64(),
            node.bounds.size[2].to_f64(),
        );
        for (n, [a, b, c]) in tris {
            let _ = writeln!(
                stl,
                "  facet normal {:.4} {:.4} {:.4}\n    outer loop\n      vertex {:.4} {:.4} {:.4}\n      vertex {:.4} {:.4} {:.4}\n      vertex {:.4} {:.4} {:.4}\n    endloop\n  endfacet",
                n[0], n[1], n[2], a[0], a[1], a[2], b[0], b[1], b[2], c[0], c[1], c[2]
            );
        }
    }
    let _ = writeln!(stl, "endsolid {name}");

    Ok(ExportedMesh {
        format: "stl_ascii",
        content: stl,
        stats: solid_stats(solids.len() as u64, min_wall),
    })
}

/// Emits a deterministic watertight Wavefront OBJ with named object groups per node.
pub fn emit_watertight_obj(dag: &SpatialDagV1) -> Result<ExportedMesh, SpatialCadExportError> {
    validate_spatial_dag(dag)?;
    let solids: Vec<_> = dag.nodes.iter().filter(|n| n.is_solid).collect();
    if solids.len() > MAX_EXPORT_SOLIDS {
        return Err(SpatialCadExportError::TooManySolids);
    }
    let mut obj = String::with_capacity(solids.len() * 512 + 64);
    obj.push_str("# NEXUS Spatial-Core draft OBJ (units: mm)\n");
    let mut v_offset = 1u64;
    let mut min_wall: Option<ExactRationalMm> = None;

    for node in &solids {
        if let Some(w) = node.min_wall_thickness_mm {
            min_wall = match min_wall {
                None => Some(w),
                Some(prev) if w.cmp_exact(prev)? == std::cmp::Ordering::Less => Some(w),
                Some(prev) => Some(prev),
            };
        }
        let oid: String = node
            .id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .collect();
        let _ = writeln!(obj, "o {oid}");
        let ox = node.bounds.origin[0].to_f64();
        let oy = node.bounds.origin[1].to_f64();
        let oz = node.bounds.origin[2].to_f64();
        let x1 = ox + node.bounds.size[0].to_f64();
        let y1 = oy + node.bounds.size[1].to_f64();
        let z1 = oz + node.bounds.size[2].to_f64();
        for [vx, vy, vz] in [
            [ox, oy, oz],
            [x1, oy, oz],
            [x1, y1, oz],
            [ox, y1, oz],
            [ox, oy, z1],
            [x1, oy, z1],
            [x1, y1, z1],
            [ox, y1, z1],
        ] {
            let _ = writeln!(obj, "v {vx:.4} {vy:.4} {vz:.4}");
        }
        let o = v_offset;
        for [a, b, c] in [
            [0, 3, 2],
            [0, 2, 1],
            [4, 5, 6],
            [4, 6, 7],
            [0, 1, 5],
            [0, 5, 4],
            [3, 7, 6],
            [3, 6, 2],
            [0, 4, 7],
            [0, 7, 3],
            [1, 2, 6],
            [1, 6, 5],
        ] {
            let _ = writeln!(obj, "f {} {} {}", o + a, o + b, o + c);
        }
        v_offset += 8;
    }

    Ok(ExportedMesh {
        format: "obj",
        content: obj,
        stats: solid_stats(solids.len() as u64, min_wall),
    })
}

/// Emits a minimal XML-safe URDF robotics description (converted from mm to meters).
pub fn emit_urdf(dag: &SpatialDagV1) -> Result<String, SpatialCadExportError> {
    validate_spatial_dag(dag)?;
    let solids: Vec<_> = dag.nodes.iter().filter(|n| n.is_solid).collect();
    if solids.len() > MAX_EXPORT_SOLIDS {
        return Err(SpatialCadExportError::TooManySolids);
    }
    let mut xml = String::with_capacity(solids.len() * 320 + 128);
    let _ = writeln!(
        xml,
        r#"<?xml version="1.0"?>
<robot name="{}">"#,
        sanitize_xml_attr(&dag.project_id)
    );
    for node in &solids {
        let sx = node.bounds.size[0].to_f64() / 1000.0;
        let sy = node.bounds.size[1].to_f64() / 1000.0;
        let sz = node.bounds.size[2].to_f64() / 1000.0;
        let cx = (node.bounds.origin[0].to_f64() + node.bounds.size[0].to_f64() * 0.5) / 1000.0;
        let cy = (node.bounds.origin[1].to_f64() + node.bounds.size[1].to_f64() * 0.5) / 1000.0;
        let cz = (node.bounds.origin[2].to_f64() + node.bounds.size[2].to_f64() * 0.5) / 1000.0;
        // SECURITY: escape attribute values to prevent XML/XSS injection (`CWE-79`).
        let _ = writeln!(
            xml,
            r#"  <link name="{}">
    <visual><origin xyz="{cx:.4} {cy:.4} {cz:.4}"/><geometry><box size="{sx:.4} {sy:.4} {sz:.4}"/></geometry></visual>
    <collision><origin xyz="{cx:.4} {cy:.4} {cz:.4}"/><geometry><box size="{sx:.4} {sy:.4} {sz:.4}"/></geometry></collision>
  </link>"#,
            sanitize_xml_attr(&node.id)
        );
    }
    xml.push_str("</robot>\n");
    Ok(xml)
}

fn check_cad_path(raw: &str) -> Result<(), SpatialCadExportError> {
    if raw.is_empty()
        || raw.len() > 256
        || raw.starts_with('/')
        || raw.starts_with('\\')
        || raw.contains(':')
        || raw.contains("..")
        || raw.contains('\0')
        || raw
            .chars()
            .any(|c| c.is_control() || matches!(c, '|' | ';' | '&' | '$' | '`' | '>' | '<'))
    {
        return Err(SpatialCadExportError::UnsafePath(raw.to_string()));
    }
    Ok(())
}

/// Builds a sandboxed argv-only command plan for `build123d` or GPLv2 `openscad` CLI (`SPATIAL-04`).
pub fn plan_parametric_cad_cli(
    req: &ParametricCadCliRequest,
) -> Result<ParametricCadCliPlan, SpatialCadExportError> {
    if !req.sandbox.is_isolated() {
        // SECURITY: refuse unisolated host execution of AI-generated CAD scripts (`CCR-6`, `CWE-94`).
        return Err(SpatialCadExportError::SandboxRequired);
    }
    if req.link_in_process && matches!(req.tool, ParametricCadTool::OpenScadCli) {
        return Err(SpatialCadExportError::CopyleftInProcessDenied);
    }
    check_cad_path(&req.script_rel_path)?;
    check_cad_path(&req.output_rel_path)?;

    let (argv, arms_length_only) = match req.tool {
        ParametricCadTool::Build123dPython => (
            vec![
                "python3".to_string(),
                "-I".to_string(),
                req.script_rel_path.clone(),
                "--output".to_string(),
                req.output_rel_path.clone(),
            ],
            false,
        ),
        ParametricCadTool::OpenScadCli => (
            vec![
                "openscad".to_string(),
                "-o".to_string(),
                req.output_rel_path.clone(),
                req.script_rel_path.clone(),
            ],
            true,
        ),
    };

    Ok(ParametricCadCliPlan {
        tool: req.tool,
        argv,
        sandbox: req.sandbox,
        arms_length_only,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spatial_core::{
        verify_spatial_artifact, BoxMm, LodBudget, SpatialDiscipline, SpatialNode,
        DRAFT_ONLY_DISCLAIMER, SPATIAL_SCHEMA_V1,
    };
    use std::collections::BTreeMap;

    fn sample_dag() -> SpatialDagV1 {
        SpatialDagV1 {
            schema_version: SPATIAL_SCHEMA_V1.to_string(),
            project_id: "bracket-v1".to_string(),
            title: "Mounting Bracket".to_string(),
            author_disclaimer: DRAFT_ONLY_DISCLAIMER.to_string(),
            unit: "mm".to_string(),
            scale_ratio: 2,
            lod_budget: LodBudget {
                max_triangles: 1_000,
                max_vram_mib: 64,
                max_draw_calls: 16,
            },
            sandbox: SandboxBoundary::Bubblewrap,
            nodes: vec![SpatialNode {
                id: "base-plate".to_string(),
                name: "Base Plate".to_string(),
                parent_id: None,
                discipline: SpatialDiscipline::Mechanical,
                layer: "M-BASE".to_string(),
                bounds: BoxMm {
                    origin: [
                        ExactRationalMm::mm(0),
                        ExactRationalMm::mm(0),
                        ExactRationalMm::mm(0),
                    ],
                    size: [
                        ExactRationalMm::mm(100),
                        ExactRationalMm::mm(60),
                        ExactRationalMm::mm(10),
                    ],
                },
                min_wall_thickness_mm: Some(ExactRationalMm::mm(10)),
                is_solid: true,
                metadata: BTreeMap::new(),
            }],
        }
    }

    #[test]
    fn stl_obj_urdf_round_trip_passes_critic() {
        let dag = sample_dag();
        let stl = emit_watertight_stl(&dag).unwrap();
        assert!(stl.content.starts_with("solid bracket-v1"));
        assert_eq!(stl.content.matches("facet normal").count(), 12);
        assert_eq!(stl.stats.faces, 12);
        let verdict =
            verify_spatial_artifact(&dag, &stl.stats, Some(ExactRationalMm::mm(5))).unwrap();
        assert!(verdict.passed);
        assert!(verdict.watertight_manifold);
        assert_eq!(verdict.euler_characteristic, 2);

        let obj = emit_watertight_obj(&dag).unwrap();
        assert_eq!(
            obj.content.lines().filter(|l| l.starts_with("v ")).count(),
            8
        );
        assert_eq!(
            obj.content.lines().filter(|l| l.starts_with("f ")).count(),
            12
        );

        let mut evil = dag;
        evil.nodes[0].id = r#"x"><script>alert(1)</script>"#.to_string();
        let urdf = emit_urdf(&evil).unwrap();
        assert!(!urdf.contains("<script>"));
        assert!(urdf.contains("&lt;script&gt;"));
    }

    #[test]
    fn parametric_cad_cli_enforces_sandbox_copyleft_and_path_guards() {
        let req = ParametricCadCliRequest {
            tool: ParametricCadTool::OpenScadCli,
            script_rel_path: "cad/part.scad".to_string(),
            output_rel_path: "out/part.stl".to_string(),
            sandbox: SandboxBoundary::RootlessContainer,
            link_in_process: false,
        };
        let plan = plan_parametric_cad_cli(&req).unwrap();
        assert!(plan.arms_length_only);
        assert_eq!(plan.argv[0], "openscad");

        let mut link = req.clone();
        link.link_in_process = true;
        assert_eq!(
            plan_parametric_cad_cli(&link),
            Err(SpatialCadExportError::CopyleftInProcessDenied)
        );
        let mut host = req.clone();
        host.sandbox = SandboxBoundary::HostUnisolated;
        assert_eq!(
            plan_parametric_cad_cli(&host),
            Err(SpatialCadExportError::SandboxRequired)
        );
        let mut trav = req;
        trav.script_rel_path = "../evil.scad".to_string();
        assert!(matches!(
            plan_parametric_cad_cli(&trav),
            Err(SpatialCadExportError::UnsafePath(_))
        ));
    }
}
