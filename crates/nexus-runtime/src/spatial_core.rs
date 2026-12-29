// =============================================================================
// File: crates/nexus-runtime/src/spatial_core.rs
// Purpose: SPATIAL-01..03 (U39) — `Nexus-Spatial-Core` hierarchical scene &
//          blueprint IR (`SpatialDagV1`), deterministic 2D SVG/DXF blueprint
//          vector emitter, and verifier-in-the-loop critic contract returning
//          exact structured repair residuals.
// Inputs/Outputs: Pure deterministic validation, projection, and verification
//                 over typed millimeter rational geometry; performs NO file
//                 I/O, NO subprocess execution, and NO GPU probing (`CCR-1/5`).
// Trust Boundaries: Untrusted AI-generated scene DAGs, node names/layers,
//                   mesh summary stats, and requested sandbox modes.
// Security Controls:
//   - PE / Architect disclaimer required on every validated DAG and embedded
//     in every SVG/DXF blueprint output.
//   - CCR-6 / CWE-94: rejects `SandboxBoundary::HostUnisolated`.
//   - CWE-79: strict XML escaping + control-char stripping on SVG output.
//   - DXF injection guard: strips CR/LF/control chars and caps text length.
//   - CWE-400: hard caps on node count, DAG depth, coordinates, and SVG bytes.
//   - Exact `i128` rational arithmetic avoids float drift in clash detection.
// Composition: Reuses `nexus_bench::hyperbolic_3d::morton_encode_3d` (63-bit
//              Z-order Morton index) and `crate::cad_3d_interchange::SandboxBoundary`.
// Dependencies: `nexus-bench`, `serde`, `thiserror` (zero new crates).
// =============================================================================

//! Hierarchical spatial IR, deterministic 2D blueprint emitter, and critic (`SPATIAL-01..03`).

use crate::cad_3d_interchange::SandboxBoundary;
use nexus_bench::hyperbolic_3d::morton_encode_3d;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use thiserror::Error;

/// Current schema version tag for `SpatialDagV1`.
pub const SPATIAL_SCHEMA_V1: &str = "spatial-dag/v1";
/// Mandatory draft-only engineering disclaimer stamped on DAGs and blueprints.
pub const DRAFT_ONLY_DISCLAIMER: &str =
    "DRAFT DESIGN AID ONLY — NOT FOR CONSTRUCTION OR FABRICATION. REQUIRES LICENSED ARCHITECT / PE SIGN-OFF.";
/// Hard cap on DAG nodes (`CWE-400`).
pub const MAX_SPATIAL_NODES: usize = 10_000;
/// Hard cap on hierarchy nesting depth (`CWE-400`).
pub const MAX_DAG_DEPTH: usize = 64;
/// Maximum absolute coordinate magnitude in millimeters (1 km per axis).
pub const MAX_COORD_MM: i64 = 1_000_000;
/// Maximum SVG output bytes (`CWE-400`).
pub const MAX_SVG_BYTES: usize = 2 * 1024 * 1024;
/// Maximum string length for IDs, layers, and labels (`CWE-400`).
pub const MAX_LABEL_CHARS: usize = 160;
/// Maximum triangle count allowed in any single LOD budget (`CWE-400`).
pub const MAX_BUDGET_TRIANGLES: u64 = 50_000_000;

/// Exact rational millimeter value (`num / den`), eliminating float rounding drift (`.nxs` style).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExactRationalMm {
    pub num: i64,
    pub den: u64,
}

impl ExactRationalMm {
    /// Constructs a normalized rational millimeter value (fails closed on `den == 0`).
    pub fn new(num: i64, den: u64) -> Result<Self, SpatialError> {
        if den == 0 {
            return Err(SpatialError::ZeroDenominator);
        }
        if num == 0 {
            return Ok(Self { num: 0, den: 1 });
        }
        let g = gcd_u64(num.unsigned_abs(), den);
        Ok(Self {
            num: num / (g as i64),
            den: den / g,
        })
    }

    /// Shorthand for an exact integer millimeter value.
    pub fn mm(value: i64) -> Self {
        Self { num: value, den: 1 }
    }

    /// Adds two rationals with exact `i128` intermediate math, rejecting overflow.
    pub fn checked_add(self, rhs: Self) -> Result<Self, SpatialError> {
        let lhs_n = i128::from(self.num);
        let lhs_d = i128::from(self.den);
        let rhs_n = i128::from(rhs.num);
        let rhs_d = i128::from(rhs.den);
        let num = lhs_n
            .checked_mul(rhs_d)
            .and_then(|a| rhs_n.checked_mul(lhs_d).and_then(|b| a.checked_add(b)))
            .ok_or(SpatialError::ArithmeticOverflow)?;
        let den = lhs_d
            .checked_mul(rhs_d)
            .ok_or(SpatialError::ArithmeticOverflow)?;
        normalize_i128(num, den)
    }

    /// Exact comparison using `i128` cross multiplication (zero float error).
    pub fn cmp_exact(self, rhs: Self) -> Result<std::cmp::Ordering, SpatialError> {
        let a = i128::from(self.num)
            .checked_mul(i128::from(rhs.den))
            .ok_or(SpatialError::ArithmeticOverflow)?;
        let b = i128::from(rhs.num)
            .checked_mul(i128::from(self.den))
            .ok_or(SpatialError::ArithmeticOverflow)?;
        Ok(a.cmp(&b))
    }

    /// Converts to `f64` strictly for final display/vector rendering.
    pub fn to_f64(self) -> f64 {
        (self.num as f64) / (self.den as f64)
    }
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

fn normalize_i128(num: i128, den: i128) -> Result<ExactRationalMm, SpatialError> {
    if den <= 0 {
        return Err(SpatialError::ZeroDenominator);
    }
    if num == 0 {
        return Ok(ExactRationalMm { num: 0, den: 1 });
    }
    let g = gcd_u128(num.unsigned_abs(), den as u128);
    let n = num / (g as i128);
    let d = (den as u128) / g;
    let n_i64 = i64::try_from(n).map_err(|_| SpatialError::ArithmeticOverflow)?;
    let d_u64 = u64::try_from(d).map_err(|_| SpatialError::ArithmeticOverflow)?;
    Ok(ExactRationalMm {
        num: n_i64,
        den: d_u64,
    })
}

/// Axis-aligned bounding box in exact rational millimeters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxMm {
    pub origin: [ExactRationalMm; 3],
    pub size: [ExactRationalMm; 3],
}

impl BoxMm {
    /// Returns exact `[max_x, max_y, max_z]` corner.
    pub fn max_corner(self) -> Result<[ExactRationalMm; 3], SpatialError> {
        Ok([
            self.origin[0].checked_add(self.size[0])?,
            self.origin[1].checked_add(self.size[1])?,
            self.origin[2].checked_add(self.size[2])?,
        ])
    }

    /// Strict interior overlap check using exact `i128` comparisons (touching faces do not clash).
    pub fn strictly_overlaps(self, other: Self) -> Result<bool, SpatialError> {
        let a_max = self.max_corner()?;
        let b_max = other.max_corner()?;
        for axis in 0..3 {
            if a_max[axis].cmp_exact(other.origin[axis])? != std::cmp::Ordering::Greater {
                return Ok(false);
            }
            if b_max[axis].cmp_exact(self.origin[axis])? != std::cmp::Ordering::Greater {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Approximate midpoint of overlap volume (for structured repair residuals only).
    pub fn overlap_midpoint(self, other: Self) -> Result<[f64; 3], SpatialError> {
        let a_max = self.max_corner()?;
        let b_max = other.max_corner()?;
        let mut mid = [0.0f64; 3];
        for axis in 0..3 {
            let lo = self.origin[axis].to_f64().max(other.origin[axis].to_f64());
            let hi = a_max[axis].to_f64().min(b_max[axis].to_f64());
            mid[axis] = (lo + hi) * 0.5;
        }
        Ok(mid)
    }
}

/// Engineering/creative discipline mapped to blueprint layers & clash rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SpatialDiscipline {
    Architecture,
    Structure,
    Mechanical,
    Electrical,
    Plumbing,
    GameLevel,
    RiggedAsset,
}

impl SpatialDiscipline {
    fn color_hex(self) -> &'static str {
        match self {
            Self::Architecture => "#2563eb",
            Self::Structure => "#334155",
            Self::Mechanical => "#0f766e",
            Self::Electrical => "#d97706",
            Self::Plumbing => "#0284c7",
            Self::GameLevel => "#7c3aed",
            Self::RiggedAsset => "#be185d",
        }
    }
}

/// Resource and geometry budget checked by the critic (`SPATIAL-03`, `CCR-5`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LodBudget {
    pub max_triangles: u64,
    pub max_vram_mib: u32,
    pub max_draw_calls: u32,
}

/// Single node in the hierarchical scene/blueprint DAG (`SPATIAL-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpatialNode {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    pub discipline: SpatialDiscipline,
    pub layer: String,
    pub bounds: BoxMm,
    #[serde(default)]
    pub min_wall_thickness_mm: Option<ExactRationalMm>,
    #[serde(default = "default_true")]
    pub is_solid: bool,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

fn default_true() -> bool {
    true
}

/// Top-level versioned spatial scene and blueprint IR (`SPATIAL-01`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpatialDagV1 {
    pub schema_version: String,
    pub project_id: String,
    pub title: String,
    pub author_disclaimer: String,
    pub unit: String,
    /// Drawing scale denominator (e.g. `50` means `1:50`).
    pub scale_ratio: u32,
    pub lod_budget: LodBudget,
    pub sandbox: SandboxBoundary,
    pub nodes: Vec<SpatialNode>,
}

/// Certified in-memory view of a validated DAG with precomputed Morton Z-order codes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidatedSpatialDag {
    pub project_id: String,
    pub node_count: usize,
    pub max_depth: usize,
    /// `(morton_code, node_id)` sorted by 63-bit Z-order Morton code (`MATH-3D-04`).
    pub morton_index: Vec<(u64, String)>,
}

/// Standard orthographic blueprint views emitted by `SPATIAL-02`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlueprintProjection {
    PlanTop,
    FrontElevation,
    SideElevation,
    CrossSection,
}

impl BlueprintProjection {
    fn label(self) -> &'static str {
        match self {
            Self::PlanTop => "PLAN TOP (X-Y)",
            Self::FrontElevation => "FRONT ELEVATION (X-Z)",
            Self::SideElevation => "SIDE ELEVATION (Y-Z)",
            Self::CrossSection => "CROSS SECTION (X-Z)",
        }
    }

    fn axes(self) -> (usize, usize) {
        match self {
            Self::PlanTop => (0, 1),
            Self::FrontElevation | Self::CrossSection => (0, 2),
            Self::SideElevation => (1, 2),
        }
    }
}

/// Deterministic mesh/geometry metrics submitted to the verifier-in-the-loop critic (`SPATIAL-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshStats {
    pub vertices: u64,
    pub edges: u64,
    pub faces: u64,
    pub boundary_edges: u64,
    pub non_manifold_edges: u64,
    pub degenerate_triangles: u64,
    pub inverted_normals: u64,
    pub estimated_vram_mib: u32,
    pub draw_calls: u32,
    #[serde(default)]
    pub observed_min_wall_mm: Option<ExactRationalMm>,
}

/// Severity of one structured critic finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairSeverity {
    Blocker,
    Warning,
}

/// Actionable repair instruction fed back to the model or user (`SPATIAL-03`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RepairResidual {
    pub code: String,
    pub severity: RepairSeverity,
    pub node_id: Option<String>,
    pub location_mm: Option<[f64; 3]>,
    pub message: String,
}

/// Output of `verify_spatial_artifact`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriticVerdict {
    pub passed: bool,
    pub watertight_manifold: bool,
    pub euler_characteristic: i64,
    pub residuals: Vec<RepairResidual>,
}

/// Fail-closed validation errors for `SPATIAL-01..03`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum SpatialError {
    #[error("unsupported schema_version `{0}`; expected `{SPATIAL_SCHEMA_V1}`")]
    UnsupportedSchema(String),
    #[error("unsupported unit `{0}`; expected `mm`")]
    UnsupportedUnit(String),
    #[error("missing or altered draft-only engineering disclaimer")]
    MissingDisclaimer,
    #[error("unisolated host execution is rejected for spatial builds (CCR-6)")]
    SandboxRequired,
    #[error("zero denominator in exact rational dimension")]
    ZeroDenominator,
    #[error("rational arithmetic overflow")]
    ArithmeticOverflow,
    #[error("invalid label or id `{0}`")]
    InvalidLabel(String),
    #[error("scale_ratio must be >= 1")]
    InvalidScale,
    #[error("lod_budget exceeds hard safety cap")]
    BudgetOutOfRange,
    #[error("node count exceeds {MAX_SPATIAL_NODES}")]
    TooManyNodes,
    #[error("duplicate node id `{0}`")]
    DuplicateNodeId(String),
    #[error("node `{node_id}` references missing parent `{parent_id}`")]
    MissingParent { node_id: String, parent_id: String },
    #[error("cycle detected involving node `{0}`")]
    CycleDetected(String),
    #[error("DAG depth exceeds {MAX_DAG_DEPTH}")]
    MaxDepthExceeded,
    #[error("node `{0}` has non-positive dimension size")]
    NonPositiveSize(String),
    #[error("node `{0}` coordinate exceeds +/-{MAX_COORD_MM} mm")]
    OutOfBounds(String),
    #[error("rendered SVG exceeds {MAX_SVG_BYTES} bytes")]
    OutputTooLarge,
}

fn check_label(raw: &str) -> Result<(), SpatialError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_LABEL_CHARS {
        return Err(SpatialError::InvalidLabel(raw.to_string()));
    }
    if raw.chars().any(|c| c.is_control()) {
        return Err(SpatialError::InvalidLabel(raw.to_string()));
    }
    Ok(())
}

/// Maps millimeter coordinate in `[-MAX_COORD_MM, MAX_COORD_MM]` to a 21-bit Morton axis integer.
fn quantize_to_morton_axis(mm: f64) -> u32 {
    let clamped = mm.clamp(-(MAX_COORD_MM as f64), MAX_COORD_MM as f64);
    let norm = (clamped + MAX_COORD_MM as f64) / (2.0 * MAX_COORD_MM as f64);
    (norm * ((1u32 << 21) - 1) as f64).round() as u32
}

/// Validates `SpatialDagV1` fail-closed and builds its sorted 63-bit Z-order Morton index.
pub fn validate_spatial_dag(dag: &SpatialDagV1) -> Result<ValidatedSpatialDag, SpatialError> {
    if dag.schema_version != SPATIAL_SCHEMA_V1 {
        return Err(SpatialError::UnsupportedSchema(dag.schema_version.clone()));
    }
    if dag.unit != "mm" {
        return Err(SpatialError::UnsupportedUnit(dag.unit.clone()));
    }
    if !dag.author_disclaimer.contains("DRAFT DESIGN AID ONLY")
        || !dag.author_disclaimer.contains("PE")
    {
        return Err(SpatialError::MissingDisclaimer);
    }
    if !dag.sandbox.is_isolated() {
        // SECURITY: reject unisolated host execution for untrusted spatial builds (CCR-6, CWE-94).
        return Err(SpatialError::SandboxRequired);
    }
    check_label(&dag.project_id)?;
    check_label(&dag.title)?;
    if dag.scale_ratio == 0 {
        return Err(SpatialError::InvalidScale);
    }
    if dag.lod_budget.max_triangles == 0 || dag.lod_budget.max_triangles > MAX_BUDGET_TRIANGLES {
        return Err(SpatialError::BudgetOutOfRange);
    }
    if dag.nodes.len() > MAX_SPATIAL_NODES {
        return Err(SpatialError::TooManyNodes);
    }

    let zero = ExactRationalMm::mm(0);
    let lo = ExactRationalMm::mm(-MAX_COORD_MM);
    let hi = ExactRationalMm::mm(MAX_COORD_MM);
    let mut index_by_id: BTreeMap<&str, usize> = BTreeMap::new();
    let mut morton_index: Vec<(u64, String)> = Vec::with_capacity(dag.nodes.len());

    for (idx, node) in dag.nodes.iter().enumerate() {
        check_label(&node.id)?;
        check_label(&node.name)?;
        check_label(&node.layer)?;
        if index_by_id.insert(node.id.as_str(), idx).is_some() {
            return Err(SpatialError::DuplicateNodeId(node.id.clone()));
        }
        let max_c = node.bounds.max_corner()?;
        for axis in 0..3 {
            // Ensure denominators are nonzero even if deserialized directly.
            if node.bounds.origin[axis].den == 0 || node.bounds.size[axis].den == 0 {
                return Err(SpatialError::ZeroDenominator);
            }
            if node.bounds.size[axis].cmp_exact(zero)? != std::cmp::Ordering::Greater {
                return Err(SpatialError::NonPositiveSize(node.id.clone()));
            }
            if node.bounds.origin[axis].cmp_exact(lo)? == std::cmp::Ordering::Less
                || max_c[axis].cmp_exact(hi)? == std::cmp::Ordering::Greater
            {
                return Err(SpatialError::OutOfBounds(node.id.clone()));
            }
        }
        if let Some(wall) = node.min_wall_thickness_mm {
            if wall.den == 0 {
                return Err(SpatialError::ZeroDenominator);
            }
        }
        let mx = quantize_to_morton_axis(node.bounds.origin[0].to_f64());
        let my = quantize_to_morton_axis(node.bounds.origin[1].to_f64());
        let mz = quantize_to_morton_axis(node.bounds.origin[2].to_f64());
        morton_index.push((morton_encode_3d(mx, my, mz), node.id.clone()));
    }

    // Verify parent links exist, no cycles, and depth <= MAX_DAG_DEPTH.
    let mut max_depth = 0usize;
    for node in &dag.nodes {
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        seen.insert(node.id.as_str());
        let mut cur_parent = node.parent_id.as_deref();
        let mut depth = 0usize;
        while let Some(pid) = cur_parent {
            depth += 1;
            if depth > MAX_DAG_DEPTH {
                return Err(SpatialError::MaxDepthExceeded);
            }
            if !seen.insert(pid) {
                return Err(SpatialError::CycleDetected(pid.to_string()));
            }
            let &p_idx = index_by_id
                .get(pid)
                .ok_or_else(|| SpatialError::MissingParent {
                    node_id: node.id.clone(),
                    parent_id: pid.to_string(),
                })?;
            cur_parent = dag.nodes[p_idx].parent_id.as_deref();
        }
        max_depth = max_depth.max(depth);
    }

    morton_index.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    Ok(ValidatedSpatialDag {
        project_id: dag.project_id.clone(),
        node_count: dag.nodes.len(),
        max_depth,
        morton_index,
    })
}

/// Strict XML escaping stripping ASCII control characters (`CWE-79`).
fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        if ch.is_control() {
            continue;
        }
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Strips CR/LF/control chars and limits length so DXF group codes cannot be forged.
fn sanitize_dxf_text(input: &str) -> String {
    input
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_LABEL_CHARS)
        .collect()
}

fn sanitize_layer_id(input: &str) -> String {
    let s: String = input
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    if s.is_empty() {
        "default".to_string()
    } else {
        s
    }
}

/// Computes `(min_u, min_v, max_u, max_v)` across all nodes for orthographic projection.
fn projection_bounds(
    dag: &SpatialDagV1,
    ax_u: usize,
    ax_v: usize,
) -> Result<(f64, f64, f64, f64), SpatialError> {
    if dag.nodes.is_empty() {
        return Ok((0.0, 0.0, 1000.0, 1000.0));
    }
    let mut min_u = f64::INFINITY;
    let mut min_v = f64::INFINITY;
    let mut max_u = f64::NEG_INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    for node in &dag.nodes {
        let mc = node.bounds.max_corner()?;
        min_u = min_u.min(node.bounds.origin[ax_u].to_f64());
        min_v = min_v.min(node.bounds.origin[ax_v].to_f64());
        max_u = max_u.max(mc[ax_u].to_f64());
        max_v = max_v.max(mc[ax_v].to_f64());
    }
    Ok((min_u, min_v, max_u.max(min_u + 1.0), max_v.max(min_v + 1.0)))
}

/// Deterministic 2D SVG blueprint emitter with separated layers, title block, dims, and disclaimer (`SPATIAL-02`).
pub fn emit_blueprint_svg(
    dag: &SpatialDagV1,
    projection: BlueprintProjection,
) -> Result<String, SpatialError> {
    validate_spatial_dag(dag)?;
    let (ax_u, ax_v) = projection.axes();
    let (min_u, min_v, max_u, max_v) = projection_bounds(dag, ax_u, ax_v)?;
    let span_u = max_u - min_u;
    let span_v = max_v - min_v;
    let pad = 64.0;
    let draw_w = 720.0;
    let draw_h = 420.0;
    let scale = (draw_w / span_u).min(draw_h / span_v);

    let mut layers: BTreeMap<String, Vec<&SpatialNode>> = BTreeMap::new();
    for node in &dag.nodes {
        layers
            .entry(sanitize_layer_id(&node.layer))
            .or_default()
            .push(node);
    }

    let mut svg = String::with_capacity(2048);
    let _ = writeln!(
        svg,
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 848 596" role="img" aria-label="{}">"#,
        escape_xml(&dag.title)
    );
    svg.push_str(
        r##"<rect x="0" y="0" width="848" height="596" fill="#f8fafc" stroke="#0f172a" stroke-width="2"/>"##,
    );
    svg.push('\n');

    for (layer, nodes) in &layers {
        let _ = writeln!(svg, r#"<g id="layer-{layer}">"#);
        for node in nodes {
            let x = pad + (node.bounds.origin[ax_u].to_f64() - min_u) * scale;
            let w = node.bounds.size[ax_u].to_f64() * scale;
            let h = node.bounds.size[ax_v].to_f64() * scale;
            let y = pad + draw_h - (node.bounds.origin[ax_v].to_f64() - min_v) * scale - h;
            let _ = writeln!(
                svg,
                r#"  <rect data-node-id="{}" x="{x:.2}" y="{y:.2}" width="{w:.2}" height="{h:.2}" fill="{}" fill-opacity="0.14" stroke="{}" stroke-width="1.5"/>"#,
                escape_xml(&node.id),
                node.discipline.color_hex(),
                node.discipline.color_hex(),
            );
            let _ = writeln!(
                svg,
                r##"  <text x="{:.2}" y="{:.2}" font-family="monospace" font-size="10" fill="#0f172a">{} ({:.0}x{:.0} mm)</text>"##,
                x + 4.0,
                y + 14.0,
                escape_xml(&node.name),
                node.bounds.size[ax_u].to_f64(),
                node.bounds.size[ax_v].to_f64(),
            );
        }
        svg.push_str("</g>\n");
    }

    // Overall dimension bar + title block + mandatory draft-only watermark.
    let _ = writeln!(
        svg,
        r##"<g id="layer-title-block">
  <rect x="24" y="504" width="800" height="72" fill="#e2e8f0" stroke="#0f172a" stroke-width="1.2"/>
  <text x="36" y="526" font-family="monospace" font-size="12" font-weight="bold" fill="#0f172a">{} | {} | SCALE 1:{}</text>
  <text x="36" y="544" font-family="monospace" font-size="10" fill="#334155">EXTENTS: {:.0} mm x {:.0} mm | NODES: {} | UNITS: mm</text>
  <text x="36" y="564" font-family="monospace" font-size="10" font-weight="bold" fill="#b91c1c">{}</text>
</g>"##,
        escape_xml(&dag.title),
        projection.label(),
        dag.scale_ratio,
        span_u,
        span_v,
        dag.nodes.len(),
        escape_xml(DRAFT_ONLY_DISCLAIMER),
    );
    svg.push_str("</svg>\n");

    if svg.len() > MAX_SVG_BYTES {
        return Err(SpatialError::OutputTooLarge);
    }
    Ok(svg)
}

/// Deterministic ASCII DXF blueprint emitter with sanitized layers and entities (`SPATIAL-02`).
pub fn emit_blueprint_dxf(
    dag: &SpatialDagV1,
    projection: BlueprintProjection,
) -> Result<String, SpatialError> {
    validate_spatial_dag(dag)?;
    let (ax_u, ax_v) = projection.axes();
    let mut dxf = String::with_capacity(1024);
    dxf.push_str("0\nSECTION\n2\nHEADER\n9\n$INSUNITS\n70\n4\n0\nENDSEC\n");
    dxf.push_str("0\nSECTION\n2\nENTITIES\n");

    for node in &dag.nodes {
        let layer = sanitize_layer_id(&node.layer);
        let x0 = node.bounds.origin[ax_u].to_f64();
        let y0 = node.bounds.origin[ax_v].to_f64();
        let x1 = x0 + node.bounds.size[ax_u].to_f64();
        let y1 = y0 + node.bounds.size[ax_v].to_f64();
        let corners = [
            (x0, y0, x1, y0),
            (x1, y0, x1, y1),
            (x1, y1, x0, y1),
            (x0, y1, x0, y0),
        ];
        for (ax, ay, bx, by) in corners {
            let _ = write!(
                dxf,
                "0\nLINE\n8\n{layer}\n10\n{ax:.4}\n20\n{ay:.4}\n11\n{bx:.4}\n21\n{by:.4}\n"
            );
        }
        let _ = write!(
            dxf,
            "0\nTEXT\n8\n{layer}\n10\n{x0:.4}\n20\n{y0:.4}\n40\n25.0\n1\n{}\n",
            sanitize_dxf_text(&node.name)
        );
    }

    let _ = write!(
        dxf,
        "0\nTEXT\n8\nTITLE_BLOCK\n10\n0.0\n20\n-100.0\n40\n30.0\n1\n{} | {}\n",
        sanitize_dxf_text(&dag.title),
        sanitize_dxf_text(DRAFT_ONLY_DISCLAIMER)
    );
    dxf.push_str("0\nENDSEC\n0\nEOF\n");
    Ok(dxf)
}

fn is_ancestor(
    dag: &SpatialDagV1,
    parent_map: &BTreeMap<&str, &str>,
    candidate: &str,
    child: &str,
) -> bool {
    let mut cur = parent_map.get(child).copied();
    let mut steps = 0usize;
    while let Some(p) = cur {
        if p == candidate {
            return true;
        }
        steps += 1;
        if steps > dag.nodes.len() {
            break;
        }
        cur = parent_map.get(p).copied();
    }
    false
}

/// Verifier-in-the-loop critic contract returning fail-closed residuals (`SPATIAL-03`).
pub fn verify_spatial_artifact(
    dag: &SpatialDagV1,
    mesh: &MeshStats,
    min_required_wall_mm: Option<ExactRationalMm>,
) -> Result<CriticVerdict, SpatialError> {
    validate_spatial_dag(dag)?;
    let mut residuals: Vec<RepairResidual> = Vec::new();
    let watertight_manifold = mesh.boundary_edges == 0 && mesh.non_manifold_edges == 0;
    let euler_characteristic =
        (mesh.vertices as i128 - mesh.edges as i128 + mesh.faces as i128) as i64;

    if mesh.non_manifold_edges > 0 {
        residuals.push(RepairResidual {
            code: "NON_MANIFOLD_EDGE".to_string(),
            severity: RepairSeverity::Blocker,
            node_id: None,
            location_mm: None,
            message: format!("Mesh has {} non-manifold edges.", mesh.non_manifold_edges),
        });
    }
    if mesh.boundary_edges > 0 {
        residuals.push(RepairResidual {
            code: "OPEN_BOUNDARY_EDGE".to_string(),
            severity: RepairSeverity::Blocker,
            node_id: None,
            location_mm: None,
            message: format!(
                "Mesh is not watertight ({} open boundary edges).",
                mesh.boundary_edges
            ),
        });
    }
    if mesh.degenerate_triangles > 0 {
        residuals.push(RepairResidual {
            code: "DEGENERATE_TRIANGLE".to_string(),
            severity: RepairSeverity::Blocker,
            node_id: None,
            location_mm: None,
            message: format!(
                "Mesh contains {} zero-area triangles.",
                mesh.degenerate_triangles
            ),
        });
    }
    if mesh.inverted_normals > 0 {
        residuals.push(RepairResidual {
            code: "INVERTED_NORMAL".to_string(),
            severity: RepairSeverity::Blocker,
            node_id: None,
            location_mm: None,
            message: format!("Mesh has {} inverted face normals.", mesh.inverted_normals),
        });
    }
    if mesh.faces > dag.lod_budget.max_triangles {
        residuals.push(RepairResidual {
            code: "TRIANGLE_BUDGET_EXCEEDED".to_string(),
            severity: RepairSeverity::Blocker,
            node_id: None,
            location_mm: None,
            message: format!(
                "Faces ({}) exceed LOD budget ({}).",
                mesh.faces, dag.lod_budget.max_triangles
            ),
        });
    }
    if mesh.estimated_vram_mib > dag.lod_budget.max_vram_mib {
        residuals.push(RepairResidual {
            code: "VRAM_BUDGET_EXCEEDED".to_string(),
            severity: RepairSeverity::Blocker,
            node_id: None,
            location_mm: None,
            message: format!(
                "VRAM ({} MiB) exceeds budget ({} MiB).",
                mesh.estimated_vram_mib, dag.lod_budget.max_vram_mib
            ),
        });
    }
    if mesh.draw_calls > dag.lod_budget.max_draw_calls {
        residuals.push(RepairResidual {
            code: "DRAW_CALL_BUDGET_EXCEEDED".to_string(),
            severity: RepairSeverity::Warning,
            node_id: None,
            location_mm: None,
            message: format!(
                "Draw calls ({}) exceed budget ({}).",
                mesh.draw_calls, dag.lod_budget.max_draw_calls
            ),
        });
    }

    if let Some(req_wall) = min_required_wall_mm {
        if let Some(obs) = mesh.observed_min_wall_mm {
            if obs.cmp_exact(req_wall)? == std::cmp::Ordering::Less {
                residuals.push(RepairResidual {
                    code: "WALL_TOO_THIN".to_string(),
                    severity: RepairSeverity::Blocker,
                    node_id: None,
                    location_mm: None,
                    message: format!(
                        "Observed min wall {:.2} mm is below required {:.2} mm.",
                        obs.to_f64(),
                        req_wall.to_f64()
                    ),
                });
            }
        }
        for node in &dag.nodes {
            if let Some(w) = node.min_wall_thickness_mm {
                if w.cmp_exact(req_wall)? == std::cmp::Ordering::Less {
                    residuals.push(RepairResidual {
                        code: "NODE_WALL_TOO_THIN".to_string(),
                        severity: RepairSeverity::Blocker,
                        node_id: Some(node.id.clone()),
                        location_mm: Some([
                            node.bounds.origin[0].to_f64(),
                            node.bounds.origin[1].to_f64(),
                            node.bounds.origin[2].to_f64(),
                        ]),
                        message: format!(
                            "Node `{}` wall {:.2} mm < required {:.2} mm.",
                            node.id,
                            w.to_f64(),
                            req_wall.to_f64()
                        ),
                    });
                }
            }
        }
    }

    // Exact cross-discipline solid clash detection (skipping parent/child containment).
    let mut parent_map: BTreeMap<&str, &str> = BTreeMap::new();
    for node in &dag.nodes {
        if let Some(pid) = &node.parent_id {
            parent_map.insert(node.id.as_str(), pid.as_str());
        }
    }
    for i in 0..dag.nodes.len() {
        let a = &dag.nodes[i];
        if !a.is_solid {
            continue;
        }
        for j in (i + 1)..dag.nodes.len() {
            let b = &dag.nodes[j];
            if !b.is_solid || a.discipline == b.discipline {
                continue;
            }
            if is_ancestor(dag, &parent_map, &a.id, &b.id)
                || is_ancestor(dag, &parent_map, &b.id, &a.id)
            {
                continue;
            }
            if a.bounds.strictly_overlaps(b.bounds)? {
                residuals.push(RepairResidual {
                    code: "INTER_DISCIPLINE_CLASH".to_string(),
                    severity: RepairSeverity::Blocker,
                    node_id: Some(format!("{}<->{}", a.id, b.id)),
                    location_mm: Some(a.bounds.overlap_midpoint(b.bounds)?),
                    message: format!(
                        "Solid clash between `{}` ({:?}) and `{}` ({:?}).",
                        a.id, a.discipline, b.id, b.discipline
                    ),
                });
            }
        }
    }

    let passed = !residuals
        .iter()
        .any(|r| r.severity == RepairSeverity::Blocker);
    Ok(CriticVerdict {
        passed,
        watertight_manifold,
        euler_characteristic,
        residuals,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexus_bench::hyperbolic_3d::morton_decode_3d;

    fn sample_dag() -> SpatialDagV1 {
        SpatialDagV1 {
            schema_version: SPATIAL_SCHEMA_V1.to_string(),
            project_id: "studio-1".to_string(),
            title: "Single Room Blueprint".to_string(),
            author_disclaimer: DRAFT_ONLY_DISCLAIMER.to_string(),
            unit: "mm".to_string(),
            scale_ratio: 50,
            lod_budget: LodBudget {
                max_triangles: 100_000,
                max_vram_mib: 512,
                max_draw_calls: 64,
            },
            sandbox: SandboxBoundary::Bubblewrap,
            nodes: vec![
                SpatialNode {
                    id: "wall-north".to_string(),
                    name: "North Wall".to_string(),
                    parent_id: None,
                    discipline: SpatialDiscipline::Architecture,
                    layer: "A-WALL".to_string(),
                    bounds: BoxMm {
                        origin: [
                            ExactRationalMm::mm(0),
                            ExactRationalMm::mm(3000),
                            ExactRationalMm::mm(0),
                        ],
                        size: [
                            ExactRationalMm::mm(4000),
                            ExactRationalMm::mm(150),
                            ExactRationalMm::mm(2700),
                        ],
                    },
                    min_wall_thickness_mm: Some(ExactRationalMm::mm(150)),
                    is_solid: true,
                    metadata: BTreeMap::new(),
                },
                SpatialNode {
                    id: "hvac-duct".to_string(),
                    name: "Supply Duct".to_string(),
                    parent_id: None,
                    discipline: SpatialDiscipline::Mechanical,
                    layer: "M-DUCT".to_string(),
                    bounds: BoxMm {
                        origin: [
                            ExactRationalMm::mm(500),
                            ExactRationalMm::mm(1000),
                            ExactRationalMm::mm(2300),
                        ],
                        size: [
                            ExactRationalMm::mm(2000),
                            ExactRationalMm::mm(300),
                            ExactRationalMm::mm(250),
                        ],
                    },
                    min_wall_thickness_mm: None,
                    is_solid: true,
                    metadata: BTreeMap::new(),
                },
            ],
        }
    }

    fn clean_mesh() -> MeshStats {
        MeshStats {
            vertices: 8,
            edges: 12,
            faces: 6,
            boundary_edges: 0,
            non_manifold_edges: 0,
            degenerate_triangles: 0,
            inverted_normals: 0,
            estimated_vram_mib: 4,
            draw_calls: 2,
            observed_min_wall_mm: Some(ExactRationalMm::mm(150)),
        }
    }

    #[test]
    fn exact_rational_arithmetic_normalizes_and_rejects_zero_den() {
        assert_eq!(
            ExactRationalMm::new(5, 0),
            Err(SpatialError::ZeroDenominator)
        );
        let a = ExactRationalMm::new(1, 3).unwrap();
        let b = ExactRationalMm::new(1, 6).unwrap();
        assert_eq!(
            a.checked_add(b).unwrap(),
            ExactRationalMm::new(1, 2).unwrap()
        );
    }

    #[test]
    fn validate_dag_rejects_cycles_missing_disclaimer_unit_and_host_sandbox() {
        let mut dag = sample_dag();
        let v = validate_spatial_dag(&dag).unwrap();
        assert_eq!(v.node_count, 2);
        let (mx, my, mz) = morton_decode_3d(v.morton_index[0].0);
        assert!(mx < (1 << 21) && my < (1 << 21) && mz < (1 << 21));

        dag.unit = "in".to_string();
        assert!(matches!(
            validate_spatial_dag(&dag),
            Err(SpatialError::UnsupportedUnit(_))
        ));

        dag = sample_dag();
        dag.author_disclaimer.clear();
        assert_eq!(
            validate_spatial_dag(&dag),
            Err(SpatialError::MissingDisclaimer)
        );

        dag = sample_dag();
        dag.sandbox = SandboxBoundary::HostUnisolated;
        assert_eq!(
            validate_spatial_dag(&dag),
            Err(SpatialError::SandboxRequired)
        );

        dag = sample_dag();
        dag.nodes[0].parent_id = Some("hvac-duct".to_string());
        dag.nodes[1].parent_id = Some("wall-north".to_string());
        assert!(matches!(
            validate_spatial_dag(&dag),
            Err(SpatialError::CycleDetected(_))
        ));

        dag = sample_dag();
        dag.nodes[0].bounds.origin[0] = ExactRationalMm::mm(MAX_COORD_MM + 1);
        assert!(matches!(
            validate_spatial_dag(&dag),
            Err(SpatialError::OutOfBounds(_))
        ));
    }

    #[test]
    fn svg_and_dxf_emitters_escape_xss_and_dxf_injection() {
        let mut dag = sample_dag();
        dag.nodes[0].name = "<script>alert(1)</script>".to_string();
        let svg = emit_blueprint_svg(&dag, BlueprintProjection::PlanTop).unwrap();
        assert!(svg.contains(r#"<g id="layer-A-WALL">"#));
        assert!(svg.contains(r#"<g id="layer-M-DUCT">"#));
        assert!(svg.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!svg.contains("<script>"));
        assert!(svg.contains("DRAFT DESIGN AID ONLY"));

        // Control chars rejected during validation (prevents forged DXF group codes).
        dag.nodes[0].name = "Line1\n0\nEOF".to_string();
        assert!(matches!(
            validate_spatial_dag(&dag),
            Err(SpatialError::InvalidLabel(_))
        ));

        let clean = sample_dag();
        let dxf = emit_blueprint_dxf(&clean, BlueprintProjection::FrontElevation).unwrap();
        assert!(dxf.starts_with("0\nSECTION\n"));
        assert!(dxf.contains("A-WALL"));
        assert!(dxf.contains("M-DUCT"));
        assert!(dxf.ends_with("0\nEOF\n"));
    }

    #[test]
    fn critic_passes_clean_and_fails_closed_on_defects_and_clashes() {
        let dag = sample_dag();
        let ok =
            verify_spatial_artifact(&dag, &clean_mesh(), Some(ExactRationalMm::mm(100))).unwrap();
        assert!(ok.passed);
        assert!(ok.watertight_manifold);
        assert_eq!(ok.euler_characteristic, 2);
        assert!(ok.residuals.is_empty());

        let mut bad_mesh = clean_mesh();
        bad_mesh.non_manifold_edges = 3;
        bad_mesh.estimated_vram_mib = 900;
        bad_mesh.observed_min_wall_mm = Some(ExactRationalMm::mm(40));
        let fail =
            verify_spatial_artifact(&dag, &bad_mesh, Some(ExactRationalMm::mm(100))).unwrap();
        assert!(!fail.passed);
        assert!(!fail.watertight_manifold);
        assert!(fail.residuals.iter().any(|r| r.code == "NON_MANIFOLD_EDGE"));
        assert!(fail
            .residuals
            .iter()
            .any(|r| r.code == "VRAM_BUDGET_EXCEEDED"));
        assert!(fail.residuals.iter().any(|r| r.code == "WALL_TOO_THIN"));

        // Move HVAC duct so it physically penetrates the north wall -> clash detected with exact midpoint.
        let mut clashing = sample_dag();
        clashing.nodes[1].bounds.origin = [
            ExactRationalMm::mm(1000),
            ExactRationalMm::mm(2900),
            ExactRationalMm::mm(1000),
        ];
        let clash_verdict = verify_spatial_artifact(&clashing, &clean_mesh(), None).unwrap();
        assert!(!clash_verdict.passed);
        let clash = clash_verdict
            .residuals
            .iter()
            .find(|r| r.code == "INTER_DISCIPLINE_CLASH")
            .expect("expected clash residual");
        assert_eq!(clash.location_mm, Some([2000.0, 3075.0, 1125.0]));
    }
}
