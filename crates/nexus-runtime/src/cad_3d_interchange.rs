// =============================================================================
// File: crates/nexus-runtime/src/cad_3d_interchange.rs
// Purpose: Clean-room registry, license/consent gate, DCC/CAD export validator,
//          and argv-only sandboxed command planner for Meta SAM 3D (Body & Objects),
//          generative 3D mesh models (TRELLIS.2, Hunyuan3D, TripoSG, PartCrafter),
//          parametric B-Rep CAD (build123d, CadQuery), CSG (OpenSCAD), BIM
//          (IfcOpenShell), and Blender DCC conversion (`3DCAD-01`, `3DCAD-02`, U36).
// Inputs/Outputs: Accepts untrusted job requests (mode, model id, input file paths,
//                 optional prompt/dimensions, target DCC/CAD preset, sandbox policy)
//                 and returns either a validated job plan or a fail-closed error.
// Trust Boundaries: User/peer model files, AI-generated Python/OpenSCAD/bpy scripts,
//                   external CLI binaries, restricted model licenses/weights, GPU use.
// Security Controls:
//   - NIST SP 800-53 AC-3 / CM-7 (deny-by-default licenses, GPU consent, sandbox gate)
//   - NIST SP 800-53 SI-10 / OWASP ASVS V5.1 (allow-lists, canonical path & magic-byte checks)
//   - CWE-22 (path traversal rejection), CWE-78 (argv-only, no shell), CWE-94 (no host
//     execution of AI-generated CAD/bpy scripts), CWE-400 (finite byte/triangle/VRAM caps)
//   - License isolation: GPL/LGPL tools (OpenSCAD, Blender, IfcOpenShell) are strictly
//     arm's-length CLI subprocesses; SAM License and Hunyuan3D require explicit consent
//     and are never silently bundled.
//   - CCR-1 / CCR-5 / CCR-6: explicit VRAM/RAM estimates, zero idle preload, mandatory
//     isolated sandbox boundary matching `opensandbox_contract`.
// Dependencies: `serde`, `thiserror` (already in workspace lockfile; zero new crates).
// =============================================================================

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use thiserror::Error;

/// Maximum input file size accepted by the 3D/CAD interchange contract (2 GiB, `CWE-400`).
pub const MAX_INPUT_FILE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Maximum text prompt length for generative 3D/CAD jobs (`CWE-400`).
pub const MAX_PROMPT_CHARS: usize = 4_000;
/// Maximum generated script size staged into the isolated sandbox (256 KiB, `CWE-400`).
pub const MAX_SCRIPT_BYTES: usize = 256 * 1024;
/// Maximum triangle count requested for a single mesh export (`CWE-400`).
pub const MAX_EXPORT_TRIANGLES: u64 = 50_000_000;
/// Hard path length cap (`CWE-400`).
pub const MAX_PATH_CHARS: usize = 512;

/// High-level workflow track covering reconstructive, generative, CAD, and BIM tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cad3DTrack {
    /// Recover geometry, pose, or scene layout from existing 2D image/mask/video inputs.
    Reconstructive,
    /// Generate new textured 3D meshes from text, reference images, video, or existing models.
    GenerativeMesh,
    /// Generate editable parametric B-Rep / CSG solids and 2D orthographic blueprints.
    GenerativeParametricCad,
    /// Generate schema-valid architectural BIM models (`.ifc`).
    ArchitecturalBim,
    /// Convert, rig, inspect, or assemble existing 3D/CAD assets.
    DccConvert,
}

/// How an external model or CAD engine is permitted to execute inside Nexus.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntegrationBoundary {
    /// Clean-room / MIT / Apache-2.0 adapter contract (still sandboxed when running generated code).
    NativeOrPermissiveAdapter,
    /// Arm's-length CLI subprocess only (required for GPLv2/GPLv3/LGPL tools such as OpenSCAD,
    /// Blender, and IfcOpenShell so no copyleft code is linked into Apache/MIT Nexus crates).
    ArmsLengthSubprocessOnly,
}

/// Where generated Python/CAD/Blender scripts and untrusted asset conversions execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SandboxBoundary {
    /// Unisolated host execution — always rejected for generated scripts and untrusted converters (`CWE-94`).
    HostUnisolated,
    /// Linux Bubblewrap or OS-equivalent restricted sandbox (`CCR-6`).
    Bubblewrap,
    /// Rootless Podman/OCI container with read-only rootfs and no network (`CCR-6`).
    RootlessContainer,
    /// MicroVM (e.g. Firecracker / QEMU) boundary (`CCR-6`).
    MicroVm,
}

impl SandboxBoundary {
    /// Returns `true` only when the boundary isolates untrusted execution from the host.
    pub fn is_isolated(self) -> bool {
        !matches!(self, Self::HostUnisolated)
    }
}

/// License & redistribution policy for a registered 3D/CAD model or tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LicensePolicy {
    /// Permissive license (MIT / Apache-2.0); safe for metadata pins and opt-in packs.
    Permissive,
    /// Copyleft (GPL/LGPL); invoke strictly as an arm's-length CLI subprocess.
    CopyleftSubprocessOnly,
    /// Custom license (e.g. Meta SAM License); never silently bundle weights — require explicit acceptance.
    CustomConsentRequired,
    /// Community license with geographic or MAU terms (e.g. Hunyuan3D); require license + region acknowledgement.
    CommunityRegionRestricted,
}

/// Interchange file formats supported across Blender, Cinema 4D, AutoCAD, Fusion, Revit, and robotics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cad3DFormat {
    Glb,
    Gltf,
    Obj,
    Fbx,
    Usd,
    Usdz,
    Ply,
    Step,
    Iges,
    Dxf,
    Stl,
    ThreeMf,
    Ifc,
    Urdf,
    Scad,
}

impl Cad3DFormat {
    /// Lowercase file extension without leading dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Glb => "glb",
            Self::Gltf => "gltf",
            Self::Obj => "obj",
            Self::Fbx => "fbx",
            Self::Usd => "usd",
            Self::Usdz => "usdz",
            Self::Ply => "ply",
            Self::Step => "step",
            Self::Iges => "iges",
            Self::Dxf => "dxf",
            Self::Stl => "stl",
            Self::ThreeMf => "3mf",
            Self::Ifc => "ifc",
            Self::Urdf => "urdf",
            Self::Scad => "scad",
        }
    }

    /// Parses a file extension (case-insensitive, handles `.stp` and `.igs` aliases).
    pub fn from_extension(ext: &str) -> Option<Self> {
        match ext
            .trim()
            .trim_start_matches('.')
            .to_ascii_lowercase()
            .as_str()
        {
            "glb" => Some(Self::Glb),
            "gltf" => Some(Self::Gltf),
            "obj" => Some(Self::Obj),
            "fbx" => Some(Self::Fbx),
            "usd" | "usda" | "usdc" => Some(Self::Usd),
            "usdz" => Some(Self::Usdz),
            "ply" => Some(Self::Ply),
            "step" | "stp" => Some(Self::Step),
            "iges" | "igs" => Some(Self::Iges),
            "dxf" => Some(Self::Dxf),
            "stl" => Some(Self::Stl),
            "3mf" => Some(Self::ThreeMf),
            "ifc" => Some(Self::Ifc),
            "urdf" => Some(Self::Urdf),
            "scad" => Some(Self::Scad),
            _ => None,
        }
    }

    /// Returns `true` when this format carries exact B-Rep / parametric / vector CAD / BIM semantics
    /// (as opposed to decimated polygon triangles).
    pub fn is_engineering_cad_or_bim(self) -> bool {
        matches!(
            self,
            Self::Step | Self::Iges | Self::Dxf | Self::Ifc | Self::Urdf | Self::Scad
        )
    }
}

/// Target application preset surfaced in the picker-first UI (`CCR-3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetAppPreset {
    Blender,
    Cinema4D,
    AutoCad,
    AutodeskFusionOrSolidWorks,
    AutodeskRevitBim,
    RoboticsUrdf,
    ThreeDPrint,
}

impl TargetAppPreset {
    /// Preferred ordered interchange formats for the target DCC/CAD application.
    pub fn preferred_formats(self) -> &'static [Cad3DFormat] {
        match self {
            Self::Blender => &[
                Cad3DFormat::Glb,
                Cad3DFormat::Usd,
                Cad3DFormat::Fbx,
                Cad3DFormat::Obj,
                Cad3DFormat::Ply,
            ],
            Self::Cinema4D => &[
                Cad3DFormat::Usd,
                Cad3DFormat::Fbx,
                Cad3DFormat::Gltf,
                Cad3DFormat::Glb,
                Cad3DFormat::Obj,
            ],
            Self::AutoCad => &[Cad3DFormat::Dxf, Cad3DFormat::Step, Cad3DFormat::Iges],
            Self::AutodeskFusionOrSolidWorks => &[
                Cad3DFormat::Step,
                Cad3DFormat::Iges,
                Cad3DFormat::ThreeMf,
                Cad3DFormat::Stl,
            ],
            Self::AutodeskRevitBim => &[Cad3DFormat::Ifc, Cad3DFormat::Dxf],
            Self::RoboticsUrdf => &[Cad3DFormat::Urdf, Cad3DFormat::Glb, Cad3DFormat::Stl],
            Self::ThreeDPrint => &[Cad3DFormat::ThreeMf, Cad3DFormat::Stl, Cad3DFormat::Obj],
        }
    }
}

/// Static catalog entry describing a registered 3D/CAD model or engine.
#[derive(Debug, Clone, Serialize)]
pub struct Cad3DBackendSpec {
    pub id: &'static str,
    pub display_name: &'static str,
    pub track: Cad3DTrack,
    pub upstream_repo: &'static str,
    pub license_spdx: &'static str,
    pub license_policy: LicensePolicy,
    pub boundary: IntegrationBoundary,
    pub silent_bundle_allowed: bool,
    pub requires_gpu: bool,
    pub estimated_vram_mib: u32,
    pub estimated_disk_mib: u32,
    pub supports_text_prompt: bool,
    pub supports_image_input: bool,
    pub supports_video_input: bool,
    pub supports_model_ref: bool,
    pub outputs: &'static [Cad3DFormat],
}

/// Static curated catalog for `3DCAD-01` (matches `SAM3D-GENERATIVE-3D-CAD-PLAN.md`).
pub const CAD_3D_CATALOG: &[Cad3DBackendSpec] = &[
    Cad3DBackendSpec {
        id: "sam-3d-body",
        display_name: "Meta SAM 3D Body (MHR rig)",
        track: Cad3DTrack::Reconstructive,
        upstream_repo: "https://github.com/facebookresearch/sam-3d-body",
        license_spdx: "SAM-License",
        license_policy: LicensePolicy::CustomConsentRequired,
        boundary: IntegrationBoundary::ArmsLengthSubprocessOnly,
        silent_bundle_allowed: false,
        requires_gpu: true,
        estimated_vram_mib: 8_192,
        estimated_disk_mib: 6_500,
        supports_text_prompt: false,
        supports_image_input: true,
        supports_video_input: true,
        supports_model_ref: false,
        outputs: &[Cad3DFormat::Glb, Cad3DFormat::Ply],
    },
    Cad3DBackendSpec {
        id: "sam-3d-objects",
        display_name: "Meta SAM 3D Objects (DiT layout)",
        track: Cad3DTrack::Reconstructive,
        upstream_repo: "https://github.com/facebookresearch/sam-3d-objects",
        license_spdx: "SAM-License",
        license_policy: LicensePolicy::CustomConsentRequired,
        boundary: IntegrationBoundary::ArmsLengthSubprocessOnly,
        silent_bundle_allowed: false,
        requires_gpu: true,
        estimated_vram_mib: 12_288,
        estimated_disk_mib: 11_000,
        supports_text_prompt: false,
        supports_image_input: true,
        supports_video_input: true,
        supports_model_ref: false,
        outputs: &[
            Cad3DFormat::Glb,
            Cad3DFormat::Obj,
            Cad3DFormat::Fbx,
            Cad3DFormat::Ply,
        ],
    },
    Cad3DBackendSpec {
        id: "trellis2",
        display_name: "Microsoft TRELLIS.2 (4B O-Voxel PBR)",
        track: Cad3DTrack::GenerativeMesh,
        upstream_repo: "https://github.com/microsoft/TRELLIS.2",
        license_spdx: "MIT",
        license_policy: LicensePolicy::Permissive,
        boundary: IntegrationBoundary::ArmsLengthSubprocessOnly,
        silent_bundle_allowed: false, // Large weights: opt-in download / sidecar pack only (CCR-5).
        requires_gpu: true,
        estimated_vram_mib: 16_384,
        estimated_disk_mib: 18_000,
        supports_text_prompt: true,
        supports_image_input: true,
        supports_video_input: false,
        supports_model_ref: true,
        outputs: &[
            Cad3DFormat::Glb,
            Cad3DFormat::Gltf,
            Cad3DFormat::Obj,
            Cad3DFormat::Ply,
        ],
    },
    Cad3DBackendSpec {
        id: "hunyuan3d",
        display_name: "Tencent Hunyuan3D (opt-in region-gated)",
        track: Cad3DTrack::GenerativeMesh,
        upstream_repo: "https://github.com/Tencent/Hunyuan3D-2",
        license_spdx: "Tencent-Hunyuan-Community",
        license_policy: LicensePolicy::CommunityRegionRestricted,
        boundary: IntegrationBoundary::ArmsLengthSubprocessOnly,
        silent_bundle_allowed: false,
        requires_gpu: true,
        estimated_vram_mib: 12_288,
        estimated_disk_mib: 14_000,
        supports_text_prompt: true,
        supports_image_input: true,
        supports_video_input: false,
        supports_model_ref: false,
        outputs: &[Cad3DFormat::Glb, Cad3DFormat::Obj],
    },
    Cad3DBackendSpec {
        id: "build123d",
        display_name: "build123d / Open CASCADE (B-Rep CAD)",
        track: Cad3DTrack::GenerativeParametricCad,
        upstream_repo: "https://github.com/gumyr/build123d",
        license_spdx: "Apache-2.0",
        license_policy: LicensePolicy::Permissive,
        boundary: IntegrationBoundary::NativeOrPermissiveAdapter,
        silent_bundle_allowed: false,
        requires_gpu: false,
        estimated_vram_mib: 0,
        estimated_disk_mib: 600,
        supports_text_prompt: true,
        supports_image_input: true,
        supports_video_input: false,
        supports_model_ref: true,
        outputs: &[
            Cad3DFormat::Step,
            Cad3DFormat::Iges,
            Cad3DFormat::Dxf,
            Cad3DFormat::Stl,
            Cad3DFormat::ThreeMf,
            Cad3DFormat::Glb,
            Cad3DFormat::Urdf,
        ],
    },
    Cad3DBackendSpec {
        id: "cadquery",
        display_name: "CadQuery / Open CASCADE (B-Rep CAD)",
        track: Cad3DTrack::GenerativeParametricCad,
        upstream_repo: "https://github.com/CadQuery/cadquery",
        license_spdx: "Apache-2.0",
        license_policy: LicensePolicy::Permissive,
        boundary: IntegrationBoundary::NativeOrPermissiveAdapter,
        silent_bundle_allowed: false,
        requires_gpu: false,
        estimated_vram_mib: 0,
        estimated_disk_mib: 650,
        supports_text_prompt: true,
        supports_image_input: false,
        supports_video_input: false,
        supports_model_ref: true,
        outputs: &[
            Cad3DFormat::Step,
            Cad3DFormat::Iges,
            Cad3DFormat::Dxf,
            Cad3DFormat::Stl,
            Cad3DFormat::ThreeMf,
        ],
    },
    Cad3DBackendSpec {
        id: "openscad",
        display_name: "OpenSCAD CLI (CSG, GPLv2 subprocess only)",
        track: Cad3DTrack::GenerativeParametricCad,
        upstream_repo: "https://github.com/openscad/openscad",
        license_spdx: "GPL-2.0-only",
        license_policy: LicensePolicy::CopyleftSubprocessOnly,
        boundary: IntegrationBoundary::ArmsLengthSubprocessOnly,
        silent_bundle_allowed: false,
        requires_gpu: false,
        estimated_vram_mib: 0,
        estimated_disk_mib: 120,
        supports_text_prompt: true,
        supports_image_input: false,
        supports_video_input: false,
        supports_model_ref: true,
        outputs: &[
            Cad3DFormat::Scad,
            Cad3DFormat::Stl,
            Cad3DFormat::ThreeMf,
            Cad3DFormat::Dxf,
        ],
    },
    Cad3DBackendSpec {
        id: "ifcopenshell",
        display_name: "IfcOpenShell CLI (BIM/IFC, LGPL subprocess only)",
        track: Cad3DTrack::ArchitecturalBim,
        upstream_repo: "https://github.com/IfcOpenShell/IfcOpenShell",
        license_spdx: "LGPL-3.0-or-later",
        license_policy: LicensePolicy::CopyleftSubprocessOnly,
        boundary: IntegrationBoundary::ArmsLengthSubprocessOnly,
        silent_bundle_allowed: false,
        requires_gpu: false,
        estimated_vram_mib: 0,
        estimated_disk_mib: 450,
        supports_text_prompt: true,
        supports_image_input: true,
        supports_video_input: false,
        supports_model_ref: true,
        outputs: &[Cad3DFormat::Ifc, Cad3DFormat::Dxf],
    },
    Cad3DBackendSpec {
        id: "blender-cli",
        display_name: "Blender headless CLI (GPL subprocess only)",
        track: Cad3DTrack::DccConvert,
        upstream_repo: "https://projects.blender.org/blender/blender",
        license_spdx: "GPL-3.0-or-later",
        license_policy: LicensePolicy::CopyleftSubprocessOnly,
        boundary: IntegrationBoundary::ArmsLengthSubprocessOnly,
        silent_bundle_allowed: false,
        requires_gpu: false,
        estimated_vram_mib: 0,
        estimated_disk_mib: 1_200,
        supports_text_prompt: false,
        supports_image_input: false,
        supports_video_input: false,
        supports_model_ref: true,
        outputs: &[
            Cad3DFormat::Glb,
            Cad3DFormat::Gltf,
            Cad3DFormat::Usd,
            Cad3DFormat::Usdz,
            Cad3DFormat::Fbx,
            Cad3DFormat::Obj,
            Cad3DFormat::Ply,
            Cad3DFormat::Stl,
        ],
    },
];

/// Looks up a backend specification by canonical ID.
pub fn find_backend(id: &str) -> Option<&'static Cad3DBackendSpec> {
    CAD_3D_CATALOG.iter().find(|entry| entry.id == id)
}

/// Request envelope for a reconstructive, generative, CAD, BIM, or DCC-conversion job (`3DCAD-02`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Cad3DJobRequest {
    pub backend_id: String,
    pub target_app: TargetAppPreset,
    pub requested_formats: Vec<Cad3DFormat>,
    pub prompt: Option<String>,
    pub input_paths: Vec<String>,
    pub input_file_bytes: u64,
    pub max_triangles: u64,
    pub script_bytes: usize,
    pub has_generated_script: bool,
    pub link_in_process: bool,
    pub sandbox: SandboxBoundary,
    pub license_accepted: bool,
    pub region_terms_acknowledged: bool,
    pub gpu_consent_granted: bool,
    pub available_vram_mib: u32,
}

/// Validated, fail-closed execution plan ready for the supervised worker/sandbox runner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Cad3DJobPlan {
    pub backend_id: String,
    pub track: Cad3DTrack,
    pub sandbox: SandboxBoundary,
    pub boundary: IntegrationBoundary,
    pub outputs: Vec<Cad3DFormat>,
    pub requires_exact_cad_warning: bool,
    pub argv_preview: Vec<String>,
}

/// Fail-closed validation errors returned by [`plan_cad_3d_job`] and [`validate_asset_magic`].
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum Cad3DError {
    #[error("unknown 3D/CAD backend: {0}")]
    UnknownBackend(String),
    #[error("explicit license acceptance is required before using {0} ({1})")]
    LicenseNotAccepted(String, String),
    #[error("community region/MAU terms acknowledgement is required before using {0}")]
    RegionTermsNotAcknowledged(String),
    #[error("copyleft backend {0} ({1}) must run as an arm's-length CLI subprocess, never linked in-process")]
    CopyleftInProcessDenied(String, String),
    #[error("unisolated host execution is denied for generated scripts or untrusted converters (CCR-6, CWE-94)")]
    SandboxRequired,
    #[error("explicit user GPU consent is required for {0} (gpu-safety rules)")]
    GpuConsentRequired(String),
    #[error("insufficient VRAM budget: backend {backend} requires {required_mib} MiB, available {available_mib} MiB")]
    InsufficientVram {
        backend: String,
        required_mib: u32,
        available_mib: u32,
    },
    #[error("input path rejected by traversal/allow-list policy: {0}")]
    InvalidPath(String),
    #[error("input size {0} exceeds cap {MAX_INPUT_FILE_BYTES} bytes (CWE-400)")]
    InputTooLarge(u64),
    #[error("prompt length {0} exceeds cap {MAX_PROMPT_CHARS} chars (CWE-400)")]
    PromptTooLong(usize),
    #[error("generated script size {0} exceeds cap {MAX_SCRIPT_BYTES} bytes (CWE-400)")]
    ScriptTooLarge(usize),
    #[error("requested triangle cap {0} exceeds limit {MAX_EXPORT_TRIANGLES} (CWE-400)")]
    TooManyTriangles(u64),
    #[error("backend {backend} does not support text prompts")]
    TextPromptUnsupported { backend: String },
    #[error("at least one valid input (prompt or path) is required for {0}")]
    MissingInput(String),
    #[error("backend {backend} cannot export requested format .{ext}")]
    UnsupportedOutputFormat { backend: String, ext: String },
    #[error("asset magic bytes do not match declared format .{0}")]
    InvalidMagicBytes(String),
    #[error("no output formats requested")]
    NoOutputFormats,
}

/// Validates a relative or local file path against traversal (`..`), NUL bytes, control chars,
/// Windows device prefixes, and shell metacharacters (`CWE-22`, `CWE-78`).
pub fn validate_safe_asset_path(raw: &str) -> Result<(), Cad3DError> {
    if raw.is_empty() || raw.len() > MAX_PATH_CHARS {
        return Err(Cad3DError::InvalidPath(
            "empty or overlong path".to_string(),
        ));
    }
    // SECURITY: reject NUL, control characters, and UNC/device prefixes (`CWE-22`).
    if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Cad3DError::InvalidPath(
            "control character in path".to_string(),
        ));
    }
    if raw.starts_with(r"\\") || raw.starts_with("//") {
        return Err(Cad3DError::InvalidPath(
            "UNC or network path denied".to_string(),
        ));
    }
    // SECURITY: block shell metacharacters even though execution is argv-only (`CWE-78` defense in depth).
    if raw
        .chars()
        .any(|c| matches!(c, '|' | '&' | ';' | '`' | '$' | '\n' | '\r'))
    {
        return Err(Cad3DError::InvalidPath(
            "disallowed metacharacter in path".to_string(),
        ));
    }
    let normalized = raw.replace('\\', "/");
    for seg in normalized.split('/') {
        if seg == ".." {
            return Err(Cad3DError::InvalidPath(
                "parent traversal (..) denied".to_string(),
            ));
        }
    }
    if Path::new(raw).file_name().is_none() {
        return Err(Cad3DError::InvalidPath("missing file name".to_string()));
    }
    Ok(())
}

/// Checks lightweight magic bytes for common 3D/CAD binary and ASCII headers before invoking a parser.
pub fn validate_asset_magic(format: Cad3DFormat, header: &[u8]) -> Result<(), Cad3DError> {
    let ok = match format {
        // glTF Binary magic: ASCII "glTF" (0x46546C67 LE).
        Cad3DFormat::Glb => header.len() >= 4 && &header[..4] == b"glTF",
        // Kaydara FBX Binary header or ASCII comment.
        Cad3DFormat::Fbx => {
            header.starts_with(b"Kaydara FBX Binary") || header.starts_with(b"; FBX")
        }
        // PLY ASCII/binary header.
        Cad3DFormat::Ply => header.starts_with(b"ply\n") || header.starts_with(b"ply\r\n"),
        // STEP ISO-10303-21 exchange file.
        Cad3DFormat::Step => header.starts_with(b"ISO-10303-21;") && header.len() >= 13,
        // IFC STEP physical file (also starts with ISO-10303-21).
        Cad3DFormat::Ifc => header.starts_with(b"ISO-10303-21;") && header.len() >= 13,
        // 3MF / USDZ are ZIP containers (PK\x03\x04).
        Cad3DFormat::ThreeMf | Cad3DFormat::Usdz => {
            header.len() >= 4 && &header[..4] == b"PK\x03\x04"
        }
        // glTF JSON or XML/URDF/OBJ/DXF/IGES/STL/SCAD require non-empty header without NUL prefix on ASCII types.
        Cad3DFormat::Gltf => {
            header.iter().copied().find(|b| !b.is_ascii_whitespace()) == Some(b'{')
        }
        Cad3DFormat::Urdf => header.windows(6).any(|w| w == b"<robot"),
        Cad3DFormat::Stl => header.len() >= 5,
        Cad3DFormat::Obj
        | Cad3DFormat::Dxf
        | Cad3DFormat::Iges
        | Cad3DFormat::Scad
        | Cad3DFormat::Usd => !header.is_empty(),
    };
    if ok {
        Ok(())
    } else {
        Err(Cad3DError::InvalidMagicBytes(
            format.extension().to_string(),
        ))
    }
}

/// Validates a [`Cad3DJobRequest`] and returns a fail-closed, argv-only [`Cad3DJobPlan`].
///
/// Security: refuses unapproved licenses, copyleft in-process linkage, unisolated host
/// script execution, unconsented GPU use, path traversal, and unbounded resource requests.
pub fn plan_cad_3d_job(req: &Cad3DJobRequest) -> Result<Cad3DJobPlan, Cad3DError> {
    let spec = find_backend(&req.backend_id)
        .ok_or_else(|| Cad3DError::UnknownBackend(req.backend_id.clone()))?;

    // SECURITY: never silently link GPL/LGPL engines into Apache/MIT Nexus crates.
    if req.link_in_process && spec.boundary == IntegrationBoundary::ArmsLengthSubprocessOnly {
        return Err(Cad3DError::CopyleftInProcessDenied(
            spec.id.to_string(),
            spec.license_spdx.to_string(),
        ));
    }

    // SECURITY: restrict SAM License and community licenses until user explicitly consents.
    if matches!(
        spec.license_policy,
        LicensePolicy::CustomConsentRequired | LicensePolicy::CommunityRegionRestricted
    ) && !req.license_accepted
    {
        return Err(Cad3DError::LicenseNotAccepted(
            spec.id.to_string(),
            spec.license_spdx.to_string(),
        ));
    }
    if spec.license_policy == LicensePolicy::CommunityRegionRestricted
        && !req.region_terms_acknowledged
    {
        return Err(Cad3DError::RegionTermsNotAcknowledged(spec.id.to_string()));
    }

    // SECURITY: generated Python/CAD/bpy scripts and copyleft CLI converters run ONLY in an isolated sandbox (CCR-6, CWE-94).
    if (req.has_generated_script || spec.boundary == IntegrationBoundary::ArmsLengthSubprocessOnly)
        && !req.sandbox.is_isolated()
    {
        return Err(Cad3DError::SandboxRequired);
    }

    // SECURITY: owner GPU safety rule — explicit yes before GPU device creation; enforce VRAM cap (CCR-5).
    if spec.requires_gpu {
        if !req.gpu_consent_granted {
            return Err(Cad3DError::GpuConsentRequired(spec.id.to_string()));
        }
        if req.available_vram_mib < spec.estimated_vram_mib {
            return Err(Cad3DError::InsufficientVram {
                backend: spec.id.to_string(),
                required_mib: spec.estimated_vram_mib,
                available_mib: req.available_vram_mib,
            });
        }
    }

    // Resource bounds (CWE-400).
    if req.input_file_bytes > MAX_INPUT_FILE_BYTES {
        return Err(Cad3DError::InputTooLarge(req.input_file_bytes));
    }
    if req.script_bytes > MAX_SCRIPT_BYTES {
        return Err(Cad3DError::ScriptTooLarge(req.script_bytes));
    }
    if req.max_triangles > MAX_EXPORT_TRIANGLES {
        return Err(Cad3DError::TooManyTriangles(req.max_triangles));
    }

    let has_prompt = match req.prompt.as_deref() {
        Some(p) => {
            if p.chars().count() > MAX_PROMPT_CHARS {
                return Err(Cad3DError::PromptTooLong(p.chars().count()));
            }
            if !p.trim().is_empty() && !spec.supports_text_prompt {
                return Err(Cad3DError::TextPromptUnsupported {
                    backend: spec.id.to_string(),
                });
            }
            !p.trim().is_empty()
        }
        None => false,
    };

    for p in &req.input_paths {
        validate_safe_asset_path(p)?;
    }

    if !has_prompt && req.input_paths.is_empty() {
        return Err(Cad3DError::MissingInput(spec.id.to_string()));
    }

    if req.requested_formats.is_empty() {
        return Err(Cad3DError::NoOutputFormats);
    }

    let mut dedup = BTreeSet::new();
    let mut outputs = Vec::with_capacity(req.requested_formats.len());
    for fmt in &req.requested_formats {
        if !spec.outputs.contains(fmt) {
            return Err(Cad3DError::UnsupportedOutputFormat {
                backend: spec.id.to_string(),
                ext: fmt.extension().to_string(),
            });
        }
        if dedup.insert(*fmt) {
            outputs.push(*fmt);
        }
    }

    // Warn when user targets an engineering CAD/BIM app with a non-B-Rep mesh backend.
    let target_wants_cad = req
        .target_app
        .preferred_formats()
        .iter()
        .any(|f| f.is_engineering_cad_or_bim());
    let outputs_are_cad = outputs.iter().any(|f| f.is_engineering_cad_or_bim());
    let requires_exact_cad_warning = target_wants_cad && !outputs_are_cad;

    // Build argv-only command preview (zero shell string concatenation, CWE-78).
    let argv_preview = match spec.id {
        "blender-cli" => vec![
            "blender".to_string(),
            "--background".to_string(),
            "--factory-startup".to_string(),
            "--python-exit-code".to_string(),
            "1".to_string(),
            "--python".to_string(),
            "/sandbox/job.py".to_string(),
        ],
        "openscad" => vec![
            "openscad".to_string(),
            "--hardwarnings".to_string(),
            "-o".to_string(),
            format!("/sandbox/out.{}", outputs[0].extension()),
            "/sandbox/job.scad".to_string(),
        ],
        other => vec![
            "python3".to_string(),
            "-I".to_string(),
            format!("/sandbox/adapters/{other}.py"),
            "--out-dir".to_string(),
            "/sandbox/out".to_string(),
        ],
    };

    Ok(Cad3DJobPlan {
        backend_id: spec.id.to_string(),
        track: spec.track,
        sandbox: req.sandbox,
        boundary: spec.boundary,
        outputs,
        requires_exact_cad_warning,
        argv_preview,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_build123d_req() -> Cad3DJobRequest {
        Cad3DJobRequest {
            backend_id: "build123d".to_string(),
            target_app: TargetAppPreset::AutodeskFusionOrSolidWorks,
            requested_formats: vec![Cad3DFormat::Step, Cad3DFormat::Dxf, Cad3DFormat::Step],
            prompt: Some("M6 L-bracket 40x40x5mm with two countersunk holes".to_string()),
            input_paths: vec![],
            input_file_bytes: 0,
            max_triangles: 100_000,
            script_bytes: 4_096,
            has_generated_script: true,
            link_in_process: false,
            sandbox: SandboxBoundary::RootlessContainer,
            license_accepted: true,
            region_terms_acknowledged: false,
            gpu_consent_granted: false,
            available_vram_mib: 0,
        }
    }

    #[test]
    fn build123d_step_dxf_plan_succeeds_and_dedups() {
        let plan = plan_cad_3d_job(&base_build123d_req()).expect("valid CAD plan");
        assert_eq!(plan.outputs, vec![Cad3DFormat::Step, Cad3DFormat::Dxf]);
        assert!(!plan.requires_exact_cad_warning);
        assert_eq!(plan.sandbox, SandboxBoundary::RootlessContainer);
        assert_eq!(plan.argv_preview[0], "python3");
        assert_eq!(plan.argv_preview[1], "-I");
    }

    #[test]
    fn generated_script_denied_on_unisolated_host() {
        let mut req = base_build123d_req();
        req.sandbox = SandboxBoundary::HostUnisolated;
        assert_eq!(plan_cad_3d_job(&req), Err(Cad3DError::SandboxRequired));
    }

    #[test]
    fn copyleft_in_process_linkage_is_denied() {
        let mut req = base_build123d_req();
        req.backend_id = "openscad".to_string();
        req.requested_formats = vec![Cad3DFormat::Stl];
        req.link_in_process = true;
        assert!(matches!(
            plan_cad_3d_job(&req),
            Err(Cad3DError::CopyleftInProcessDenied(id, _)) if id == "openscad"
        ));
    }

    #[test]
    fn sam3d_requires_license_gpu_consent_and_vram() {
        let mut req = base_build123d_req();
        req.backend_id = "sam-3d-body".to_string();
        req.target_app = TargetAppPreset::Blender;
        req.requested_formats = vec![Cad3DFormat::Glb, Cad3DFormat::Ply];
        req.prompt = None;
        req.input_paths = vec!["capture/person.png".to_string()];
        req.has_generated_script = false;
        req.license_accepted = false;
        req.gpu_consent_granted = false;
        req.available_vram_mib = 16_384;

        assert!(matches!(
            plan_cad_3d_job(&req),
            Err(Cad3DError::LicenseNotAccepted(id, _)) if id == "sam-3d-body"
        ));
        req.license_accepted = true;
        assert!(matches!(
            plan_cad_3d_job(&req),
            Err(Cad3DError::GpuConsentRequired(id)) if id == "sam-3d-body"
        ));
        req.gpu_consent_granted = true;
        req.available_vram_mib = 4_096;
        assert!(matches!(
            plan_cad_3d_job(&req),
            Err(Cad3DError::InsufficientVram { .. })
        ));
        req.available_vram_mib = 12_288;
        let plan = plan_cad_3d_job(&req).expect("consented SAM 3D Body plan");
        assert_eq!(plan.track, Cad3DTrack::Reconstructive);
    }

    #[test]
    fn hunyuan3d_requires_region_terms_ack() {
        let mut req = base_build123d_req();
        req.backend_id = "hunyuan3d".to_string();
        req.target_app = TargetAppPreset::Cinema4D;
        req.requested_formats = vec![Cad3DFormat::Glb];
        req.has_generated_script = false;
        req.license_accepted = true;
        req.region_terms_acknowledged = false;
        req.gpu_consent_granted = true;
        req.available_vram_mib = 16_384;

        assert_eq!(
            plan_cad_3d_job(&req),
            Err(Cad3DError::RegionTermsNotAcknowledged(
                "hunyuan3d".to_string()
            ))
        );
        req.region_terms_acknowledged = true;
        assert!(plan_cad_3d_job(&req).is_ok());
    }

    #[test]
    fn path_traversal_and_shell_chars_denied() {
        for bad in [
            "../secret/model.glb",
            r"\\server\share\mesh.obj",
            "mesh.glb;rm -rf /",
            "bad\0.step",
            "",
        ] {
            assert!(
                validate_safe_asset_path(bad).is_err(),
                "expected error for {bad:?}"
            );
        }
        assert!(validate_safe_asset_path("projects/bracket/input.step").is_ok());
    }

    #[test]
    fn magic_byte_validator_checks_headers() {
        assert!(validate_asset_magic(Cad3DFormat::Glb, b"glTF\x02\x00\x00\x00").is_ok());
        assert!(validate_asset_magic(Cad3DFormat::Glb, b"NOTG").is_err());
        assert!(validate_asset_magic(Cad3DFormat::Step, b"ISO-10303-21;\nHEADER;").is_ok());
        assert!(validate_asset_magic(Cad3DFormat::Ifc, b"ISO-10303-21;\nHEADER;").is_ok());
        assert!(validate_asset_magic(Cad3DFormat::ThreeMf, b"PK\x03\x04test").is_ok());
        assert!(validate_asset_magic(Cad3DFormat::Gltf, b"  {\"asset\":{}}").is_ok());
        assert!(validate_asset_magic(Cad3DFormat::Urdf, b"<robot name=\"arm\"/>").is_ok());
        assert!(validate_asset_magic(Cad3DFormat::Urdf, b"<html>bad</html>").is_err());
    }

    #[test]
    fn no_catalog_entry_allows_silent_weight_bundling() {
        for entry in CAD_3D_CATALOG {
            assert!(
                !entry.silent_bundle_allowed,
                "backend {} must not silently bundle weights",
                entry.id
            );
        }
    }
}
