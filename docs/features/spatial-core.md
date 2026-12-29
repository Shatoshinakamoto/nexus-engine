# `Nexus-Spatial-Core`: Spatial IR, Blueprint Emitter & Critic (`SPATIAL-01..03`, `U39`)

## 1. Overview

`crates/nexus-runtime/src/spatial_core.rs` implements the deterministic foundation of `Nexus-Spatial-Core`:

- **`SPATIAL-01` (`SpatialDagV1`):** Hierarchical scene/blueprint IR using exact `i128`-checked rational millimeter dimensions (`ExactRationalMm`, eliminating float drift), LOD/VRAM/draw-call budgets, mandatory PE/architect draft-only stamp, and 63-bit Z-order Morton spatial indexing via `nexus_bench::hyperbolic_3d::morton_encode_3d`.
- **`SPATIAL-02` (SVG & DXF emitters):** Deterministic orthographic projections (`plan_top`, `front_elevation`, `side_elevation`, `cross_section`) with separated layers, title block, dimensions, scale ratio, and mandatory draft-only watermark.
- **`SPATIAL-03` (Verifier-in-the-loop critic):** Fail-closed check for watertight/manifold mesh counts, degenerate triangles, inverted normals, minimum wall thickness, triangle/VRAM/draw-call budgets, and exact inter-discipline solid AABB clashes with structured repair coordinates.

## 2. How it works

1. Build or deserialize a `SpatialDagV1` document with unit `"mm"`, scale ratio, LOD budget, isolated sandbox boundary, and nodes.
2. `validate_spatial_dag()` rejects cycles, dangling parents, missing disclaimers/units, out-of-bounds coordinates, zero denominators, and unisolated sandboxes before computing sorted Morton indices.
3. `emit_blueprint_svg()` / `emit_blueprint_dxf()` emit clean layer-separated 2D drawings, and `verify_spatial_artifact()` returns `CriticVerdict { passed, watertight_manifold, euler_characteristic, residuals }`.

## 3. How it is secure

- **Security standards:** Enforces `NIST SP 800-53 AC-3, SI-10` and `OWASP ASVS V5.1` input validation at every DAG, vector export, and critic boundary.
- **Draft-only engineering disclaimer:** Required in every validated DAG and embedded verbatim in SVG and DXF outputs — generated blueprints are never certified construction or fabrication drawings.
- **No host execution (`CCR-6`, `CWE-94`):** Rejects `SandboxBoundary::HostUnisolated`.
- **Injection defense (`CWE-79` & DXF):** `escape_xml()` escapes all XML metacharacters and strips control characters; labels reject control characters during validation so forged DXF group codes cannot pass.
- **Bounds (`CWE-400`):** Caps nodes (10,000), depth (64), coordinates (+/-1 km), label length (160 chars), triangles (50M), and SVG size (2 MiB).

## 4. How to use it

```bash
cargo test --locked -p nexus-runtime --lib spatial_core
```

Open **NEXUS Desktop → Research** to preview orthographic blueprint projections and critic pass/clash states in `SpatialBlueprintCard`.

## 5. Dependencies

Zero new crates or npm packages. Reuses `nexus_bench::hyperbolic_3d::morton_encode_3d` and `crate::cad_3d_interchange::SandboxBoundary`.

## 6. Limitations & known risks

This batch covers the IR, vector SVG/DXF emitters, and critic contract (`SPATIAL-01..03`). Pure-Rust B-Rep CAD (`SPATIAL-04`), Unreal/Unity/Godot/Blender MCP bridges (`SPATIAL-05`), license-gated training corpora (`SPATIAL-06`), and Spatial-LoRA training (`SPATIAL-07`) follow in later batches.

## 7. Troubleshooting

- `MissingDisclaimer`: keep the `DRAFT DESIGN AID ONLY ... PE` disclaimer intact.
- `CycleDetected` / `MissingParent`: ensure `parent_id` links form an acyclic tree under 64 levels.
- `INTER_DISCIPLINE_CLASH`: inspect `location_mm` in the returned `RepairResidual` and offset the conflicting node.
