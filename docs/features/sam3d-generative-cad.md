# Meta SAM 3D (Body & Objects) + Generative 3D / CAD / Blueprint Interchange (`3DCAD-01..03`, `U36`)

## 1. Overview

Provides the clean-room, fail-closed foundation in `nexus-runtime` (`crates/nexus-runtime/src/cad_3d_interchange.rs`) and a picker-first preview/planning card in **NEXUS Desktop** (`Research` view, `Cad3DStudioCard.tsx`) covering:

- **Reconstructive 3D:** Meta SAM 3D Body (`MHR` rig, `.glb`/`.ply`/keypoints) and Meta SAM 3D Objects (two-stage DiT scene/object layout, `.glb`/`.obj`/`.fbx`/`.ply`).
- **Generative 3D meshes:** Microsoft `TRELLIS.2` (MIT, 4B O-Voxel PBR) and opt-in region-gated Tencent `Hunyuan3D`.
- **Generative parametric B-Rep CAD & CSG:** `build123d` / `CadQuery` (Apache-2.0 over Open CASCADE -> `.step`, `.iges`, `.dxf`, `.stl`, `.3mf`, `.glb`, `.urdf`) and `OpenSCAD` (GPLv2 CLI-only subprocess).
- **Architectural BIM:** `IfcOpenShell` (LGPL CLI-only subprocess -> `.ifc`, `.dxf`).
- **DCC conversion:** headless Blender CLI (`--background --factory-startup`).

Target application presets map directly to interchange formats used by **Blender, Cinema 4D, AutoCAD, Autodesk Fusion / SolidWorks / Rhino, Autodesk Revit / BIM, Robotics / URDF, and 3D Printing**.

## 2. How it works

1. User selects a workflow track, registered backend, target DCC/CAD preset, local input file (via native `dialog.pickFile()`), and optional manual prompt/dimensions in `Cad3DStudioCard`.
2. `plan_cad_3d_job()` validates the request fail-closed and produces an argv-only execution preview (`Cad3DJobPlan`) without spawning any subprocess or probing the GPU.
3. Read-only upstream metadata pins live in `third_party/{sam-3d-body,sam-3d-objects,trellis2,build123d,ifcopenshell}.UPSTREAM.json` with zero vendored upstream code and zero bundled heavy weights.

## 3. How it is secure

- **No silent weight bundling (`CCR-5`):** Every catalog entry sets `silent_bundle_allowed = false`. Custom licenses (`SAM-License`) require `license_accepted = true`; community licenses with regional/MAU terms (`Hunyuan3D`) also require `region_terms_acknowledged = true`.
- **License isolation:** GPL/LGPL engines (`OpenSCAD`, `IfcOpenShell`, `Blender`) enforce `IntegrationBoundary::ArmsLengthSubprocessOnly`; `link_in_process = true` is rejected (`CopyleftInProcessDenied`).
- **No host execution of generated scripts (`CCR-6`, `CWE-94`):** Generated Python (`build123d`, `CadQuery`, `bpy`) and `.scad` jobs refuse `SandboxBoundary::HostUnisolated` and require `Bubblewrap`, `RootlessContainer`, or `MicroVm`.
- **GPU safety & budgets:** GPU backends refuse execution without `gpu_consent_granted = true` and verify `available_vram_mib >= estimated_vram_mib`.
- **Input validation (`CWE-22`, `CWE-78`, `CWE-400`, NIST SI-10):** `validate_safe_asset_path()` blocks `..`, NUL/control characters, UNC paths, and shell metacharacters; `validate_asset_magic()` verifies `.glb`, `.gltf`, `.fbx`, `.ply`, `.step`, `.ifc`, `.3mf`, `.usdz`, and `.urdf` headers; byte, prompt, script, and triangle caps are enforced. Commands are strictly argv arrays (no shell).

## 4. How to use it

Run unit tests for the interchange contract:

```bash
cargo test --locked -p nexus-runtime --lib cad_3d_interchange
```

Open **NEXUS Desktop → Research** to configure and inspect a `Cad3DJobPlan` with explicit license, region, GPU consent, and sandbox controls.

## 5. Dependencies

Zero new crates or npm packages added. Metadata pins reference upstream commits inspected via `git ls-remote` on 2026-12-29; `licence_hash_verified` is recorded honestly as `false` until upstream `LICENSE` files are hashed locally.

## 6. Limitations & known risks

- This batch delivers the validated planning contract, pins, and picker-first UI card (`3DCAD-01..03` foundation). Actual weight downloads, sandboxed Python/Blender subprocess execution (`3DCAD-04`), and GPU-backed SAM 3D / TRELLIS.2 runs (`3DCAD-05..06`) remain open and must be verified on the owner's GPU PC under TDR-safe limits.
- Real CAD/BIM round-trip validation requires opening exported `.step`/`.dxf`/`.ifc` files in AutoCAD/Fusion/Revit or FreeCAD/Blender.

## 7. Troubleshooting

- `LicenseNotAccepted` / `RegionTermsNotAcknowledged`: explicitly review and accept the model's license terms.
- `SandboxRequired`: select `bubblewrap`, `rootless_container`, or `micro_vm` instead of host execution.
- `CopyleftInProcessDenied`: keep `link_in_process` false for GPL/LGPL backends.
- `GpuConsentRequired` / `InsufficientVram`: confirm GPU use and ensure VRAM budget covers the model estimate (or select a CPU CAD engine such as `build123d`).
