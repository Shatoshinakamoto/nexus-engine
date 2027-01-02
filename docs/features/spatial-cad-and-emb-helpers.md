# Pure-Rust Watertight CAD Export, Error Clustering, Blackboard & Cliché Library (`SPATIAL-04`, `EMB-9`, `EMB-12`, `LRN-10`)

## 1. Overview

This batch completes deterministic solid-mesh export for `Nexus-Spatial-Core` and three compact runtime helpers from the `nexus-engine` queue:

- **`crates/nexus-runtime/src/spatial_cad_export.rs` (`SPATIAL-04` / `3DCAD-04`):** Emits watertight ASCII STL, Wavefront OBJ, and XML-safe URDF robotics descriptions directly from `SpatialDagV1` (round-tripping cleanly through `spatial_core::verify_spatial_artifact`), plus sandboxed argv-only plans for `build123d` and GPLv2 `openscad` CLI.
- **`crates/nexus-runtime/src/blackboard_cliche.rs` (`LRN-10`, `EMB-9`, `EMB-12`):** Normalized near-duplicate error clustering, confidence-checked blackboard hypothesis table, and test/license-gated code cliché library.

## 2. How it works

1. `emit_watertight_stl()` / `emit_watertight_obj()` triangulate each solid `SpatialNode` into closed 12-triangle CCW boxes (`V=8, E=18, F=12`, Euler `2`) and return exact `MeshStats` ready for the verifier-in-the-loop critic.
2. `emit_urdf()` converts millimeter dimensions to meters with XML-escaped IDs; `plan_parametric_cad_cli()` emits shell-free argv arrays inside an isolated sandbox.
3. `cluster_errors()` scrubs ephemeral paths/hex/numbers and clusters by Jaccard similarity; `BlackboardTable::pick_best()` selects the highest valid hypothesis; `register_cliche()` requires a non-empty test snippet and permissive license tag.

## 3. How it is secure

- **Standards:** Enforces `NIST SP 800-53 AC-3, CM-7, SI-10` and `OWASP ASVS V5.1`.
- **Isolation & copyleft (`CCR-6`, `CWE-78`, `CWE-94`, `CWE-22`):** Rejects `SandboxBoundary::HostUnisolated`, in-process linking of GPLv2 `OpenSCAD`, shell metacharacters, and `..`/absolute paths.
- **Injection, privacy & bounds (`CWE-79`, `CWE-532`, `CWE-400`):** Escapes URDF XML attributes, scrubs paths/hex from error representatives, caps solids (512), clusters (256), hypotheses (128), and clichés (128), and rejects `NaN`/out-of-range confidence values.

## 4. How to use it

```bash
cargo test --locked -p nexus-runtime --lib spatial_cad_export
cargo test --locked -p nexus-runtime --lib blackboard_cliche
```

## 5. Dependencies

Zero new crates. Reuses `crate::cad_3d_interchange::SandboxBoundary` and `crate::spatial_core`.

## 6. Limitations & known risks

- Built-in STL/OBJ/URDF emitters handle axis-aligned solid assemblies; curved NURBS/B-Rep solids require sandboxed `build123d` / `OpenSCAD` execution (planned after container runtime integration).
- Real FreeCAD/Blender/RViz visual inspection of exported `.stl`/`.obj`/`.urdf` files remains a PC smoke check.

## 7. Troubleshooting

- `TooManySolids`: split assemblies over 512 solid boxes into sub-assembly DAGs.
- `CopyleftInProcessDenied`: keep `link_in_process = false` for `OpenScadCli`.
- `MissingTestOrLicense`: supply a non-empty `test_snippet` and permissive license (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `ISC`).
