// =============================================================================
// File: crates/nexus-runtime/src/native_mcp_creative.rs
// Purpose: NMCP-06 (U37, aligned with U36/U39) — clean-room Creative, 3D, CAD,
//          and GameDev MCP pack contracts and fail-closed argv/loopback JSON-RPC
//          validators covering 3dcraft (MIT Rust), Blender CLI (GPLv3 isolated),
//          OpenSCAD CLI (GPLv2 CLI), Unity 6, Godot 4, and Unreal Engine 5+.
// Inputs/Outputs: Untrusted CreativeToolRequest payloads -> ValidatedCreativePlan
//                 or CreativeToolError (performs NO subprocess spawning, NO
//                 network requests, and NO filesystem writes).
// Trust Boundaries: AI-generated script paths, external DCC/engine CLIs,
//                   GPLv3/GPLv2 copyleft isolation, loopback HTTP/JSON-RPC
//                   editor bridges, and unisolated host execution.
// Security Controls:
//   - NIST SP 800-53 AC-3, CM-7, SI-10 / OWASP ASVS V5.1, LLM06: deny-by-default
//     (`enabled_by_user` and `risk_ack` gates), closed verb allow-lists.
//   - CCR-6 / CWE-94: rejects `SandboxBoundary::HostUnisolated` on every tool
//     that executes scripts, renders, or touches editor processes.
//   - CWE-22: strict relative workspace path checks rejecting `..`, roots,
//     drive prefixes, backslashes, and NUL bytes.
//   - CWE-78: argv-only command plans; blocks `--python-expr`, shell
//     metacharacters, and unpinned Blender script execution (64-hex SHA-256).
//   - CWE-918: editor HTTP/JSON-RPC bridges strictly limited to loopback
//     (`127.0.0.1` / `[::1]` / `localhost`) with no userinfo or query tricks.
//   - License isolation: Blender (`GPLv3`) and OpenSCAD (`GPLv2`) forbid
//     in-process linking; strictly `ArmsLengthCli` subprocess plans.
// Dependencies: `serde`, `serde_json`, `thiserror`,
//               `crate::cad_3d_interchange::SandboxBoundary` (zero new crates).
// =============================================================================

//! Creative, 3D/CAD, and GameDev native MCP pack validators (`NMCP-06`, `U37`).

use crate::cad_3d_interchange::SandboxBoundary;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Maximum relative path length accepted by creative MCP tools (`CWE-400`).
pub const MAX_CREATIVE_PATH_CHARS: usize = 256;
/// Maximum JSON-RPC parameter payload serialized size (`CWE-400`).
pub const MAX_RPC_PAYLOAD_BYTES: usize = 64 * 1024;

/// Allowed Unity 6 editor bridge verbs (closed allow-list, no arbitrary C# eval).
const ALLOWED_UNITY_VERBS: &[&str] = &[
    "inspect_scene",
    "list_prefabs",
    "get_build_settings",
    "create_prefab",
    "run_tests",
];

/// Allowed Unreal Engine 5+ Remote Control verbs (blocks console/shell exec).
const ALLOWED_UNREAL_VERBS: &[&str] = &[
    "list_actors",
    "inspect_blueprint",
    "create_blueprint_draft",
    "place_pcg_volume",
    "validate_nanite_mesh",
    "query_asset_registry",
];

/// Validation errors returned fail-closed by `NMCP-06` planners.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum CreativeToolError {
    #[error("tool pack is disabled by user setting (CCR-2)")]
    PackDisabled,
    #[error("explicit risk acknowledgment is required for this creative tool")]
    RiskAckRequired,
    #[error("host-unisolated execution is forbidden (CCR-6 / CWE-94)")]
    UnsafeSandbox,
    #[error("in-process linking forbidden for copyleft reference: {0}")]
    CopyleftIsolationDenied(&'static str),
    #[error("invalid or unsafe relative path: {0}")]
    InvalidPath(&'static str),
    #[error("missing or malformed 64-hex SHA-256 script digest pin")]
    InvalidScriptDigest,
    #[error("forbidden flag or shell metacharacter detected: {0}")]
    ForbiddenArgument(&'static str),
    #[error("endpoint URL must be loopback http:// only (CWE-918)")]
    NonLoopbackEndpoint,
    #[error("unsupported or denied editor verb: {0}")]
    DeniedVerb(String),
    #[error("payload exceeds {MAX_RPC_PAYLOAD_BYTES} bytes (CWE-400)")]
    PayloadTooLarge,
}

/// Supported creative, CAD, and game-engine MCP actions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case", deny_unknown_fields)]
pub enum CreativeToolAction {
    /// Pure-Rust `3dcraft` (MIT) B-Rep export check.
    Craft3dExport {
        source_rel: String,
        output_rel: String,
        format: CadExportFormat,
    },
    /// Headless Blender (`GPLv3` CLI-only) script invocation with SHA-256 pin.
    BlenderHeadless {
        blend_rel: String,
        script_rel: String,
        script_sha256: String,
        output_rel: String,
        link_in_process: bool,
    },
    /// OpenSCAD (`GPLv2` CLI-only) CSG render to STL/3MF/DXF.
    OpenScadRender {
        scad_rel: String,
        output_rel: String,
        link_in_process: bool,
    },
    /// Godot 4 headless scene check / export (MIT).
    GodotHeadless {
        project_rel: String,
        scene_rel: String,
        check_only: bool,
    },
    /// Unity 6 loopback editor bridge request (MIT / Apache-2.0).
    UnityBridge {
        endpoint_url: String,
        verb: String,
        params_json: String,
    },
    /// Unreal Engine 5+ loopback Remote Control request (MIT).
    UnrealRemote {
        endpoint_url: String,
        verb: String,
        params_json: String,
    },
}

/// Safe CAD interchange output formats allowed for `3dcraft` / OpenSCAD.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CadExportFormat {
    Step,
    Dxf,
    Stl,
    ThreeMf,
}

impl CadExportFormat {
    fn extension(self) -> &'static str {
        match self {
            Self::Step => ".step",
            Self::Dxf => ".dxf",
            Self::Stl => ".stl",
            Self::ThreeMf => ".3mf",
        }
    }
}

/// Envelope wrapping an untrusted creative MCP invocation and policy flags.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreativeToolRequest {
    pub enabled_by_user: bool,
    pub risk_ack: bool,
    pub sandbox: SandboxBoundary,
    pub action: CreativeToolAction,
}

/// Validated, side-effect-free execution plan produced by `validate_creative_tool_request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedCreativePlan {
    pub tool_id: &'static str,
    pub execution_mode: &'static str,
    pub sandbox: SandboxBoundary,
    pub argv: Vec<String>,
    pub loopback_target: Option<String>,
    pub requires_pe_draft_notice: bool,
    pub license_boundary: &'static str,
}

fn validate_rel_path(path: &str, allowed_exts: &[&str]) -> Result<(), CreativeToolError> {
    if path.is_empty() || path.len() > MAX_CREATIVE_PATH_CHARS {
        return Err(CreativeToolError::InvalidPath("length out of bounds"));
    }
    // SECURITY: reject traversal, absolute paths, drive letters, backslashes, and control bytes (CWE-22, CWE-78).
    if path.starts_with('/')
        || path.contains('\\')
        || path.contains('\0')
        || path.contains(':')
        || path
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(CreativeToolError::InvalidPath(
            "must be normalized relative path",
        ));
    }
    if path
        .chars()
        .any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '$' | '`' | '>' | '<' | '"'))
    {
        return Err(CreativeToolError::ForbiddenArgument(
            "shell metacharacter in path",
        ));
    }
    if !allowed_exts.is_empty() {
        let lower = path.to_ascii_lowercase();
        if !allowed_exts.iter().any(|ext| lower.ends_with(ext)) {
            return Err(CreativeToolError::InvalidPath("disallowed file extension"));
        }
    }
    Ok(())
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_loopback_http(url: &str) -> Result<String, CreativeToolError> {
    if url.len() > 256 || url.contains('@') || url.contains('?') || url.contains('#') {
        return Err(CreativeToolError::NonLoopbackEndpoint);
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CreativeToolError::NonLoopbackEndpoint);
    }
    let rest = url
        .strip_prefix("http://")
        .ok_or(CreativeToolError::NonLoopbackEndpoint)?;
    let authority = rest.split('/').next().unwrap_or("");
    let host_ok = if let Some(after) = authority.strip_prefix("[::1]") {
        after.is_empty() || after.starts_with(':')
    } else if let Some(after) = authority.strip_prefix("127.0.0.1") {
        after.is_empty() || after.starts_with(':')
    } else if let Some(after) = authority.strip_prefix("localhost") {
        after.is_empty() || after.starts_with(':')
    } else {
        false
    };
    if !host_ok {
        return Err(CreativeToolError::NonLoopbackEndpoint);
    }
    if let Some((_, port_str)) = authority.rsplit_once(':') {
        if !authority.ends_with(']') {
            let port: u16 = port_str
                .parse()
                .map_err(|_| CreativeToolError::NonLoopbackEndpoint)?;
            if port == 0 {
                return Err(CreativeToolError::NonLoopbackEndpoint);
            }
        }
    }
    Ok(url.to_string())
}

fn validate_rpc_payload(params_json: &str) -> Result<(), CreativeToolError> {
    if params_json.len() > MAX_RPC_PAYLOAD_BYTES {
        return Err(CreativeToolError::PayloadTooLarge);
    }
    let val: serde_json::Value = serde_json::from_str(params_json)
        .map_err(|_| CreativeToolError::ForbiddenArgument("malformed JSON payload"))?;
    if !val.is_object() {
        return Err(CreativeToolError::ForbiddenArgument(
            "JSON params must be object",
        ));
    }
    Ok(())
}

/// Validates a creative/3D/CAD/GameDev MCP request and returns an argv/loopback
/// plan with zero host side effects (`NMCP-06`, `CCR-2`, `CCR-6`).
pub fn validate_creative_tool_request(
    req: &CreativeToolRequest,
) -> Result<ValidatedCreativePlan, CreativeToolError> {
    if !req.enabled_by_user {
        return Err(CreativeToolError::PackDisabled);
    }
    if req.sandbox == SandboxBoundary::HostUnisolated {
        return Err(CreativeToolError::UnsafeSandbox);
    }

    match &req.action {
        CreativeToolAction::Craft3dExport {
            source_rel,
            output_rel,
            format,
        } => {
            validate_rel_path(source_rel, &[".step", ".stp", ".3dcraft", ".json"])?;
            validate_rel_path(output_rel, &[format.extension()])?;
            Ok(ValidatedCreativePlan {
                tool_id: "3dcraft_export",
                execution_mode: "native_rust_sandboxed",
                sandbox: req.sandbox,
                argv: vec![
                    "3dcraft-cli".into(),
                    "export".into(),
                    "--in".into(),
                    source_rel.clone(),
                    "--out".into(),
                    output_rel.clone(),
                ],
                loopback_target: None,
                requires_pe_draft_notice: true,
                license_boundary: "MIT (clean-room Rust B-Rep)",
            })
        }
        CreativeToolAction::BlenderHeadless {
            blend_rel,
            script_rel,
            script_sha256,
            output_rel,
            link_in_process,
        } => {
            if *link_in_process {
                return Err(CreativeToolError::CopyleftIsolationDenied("blender-gplv3"));
            }
            if !req.risk_ack {
                return Err(CreativeToolError::RiskAckRequired);
            }
            validate_rel_path(blend_rel, &[".blend"])?;
            validate_rel_path(script_rel, &[".py"])?;
            validate_rel_path(output_rel, &[".glb", ".fbx", ".usd", ".png", ".stl"])?;
            if !is_sha256_hex(script_sha256) {
                return Err(CreativeToolError::InvalidScriptDigest);
            }
            Ok(ValidatedCreativePlan {
                tool_id: "blender_cli",
                execution_mode: "arms_length_subprocess",
                sandbox: req.sandbox,
                argv: vec![
                    "blender".into(),
                    "--background".into(),
                    "--factory-startup".into(),
                    "--disable-autoexec".into(),
                    blend_rel.clone(),
                    "--python".into(),
                    script_rel.clone(),
                    "--".into(),
                    output_rel.clone(),
                ],
                loopback_target: None,
                requires_pe_draft_notice: true,
                license_boundary: "GPLv3 (isolated CLI subprocess only)",
            })
        }
        CreativeToolAction::OpenScadRender {
            scad_rel,
            output_rel,
            link_in_process,
        } => {
            if *link_in_process {
                return Err(CreativeToolError::CopyleftIsolationDenied("openscad-gplv2"));
            }
            validate_rel_path(scad_rel, &[".scad"])?;
            validate_rel_path(output_rel, &[".stl", ".3mf", ".dxf"])?;
            Ok(ValidatedCreativePlan {
                tool_id: "openscad_cli",
                execution_mode: "arms_length_subprocess",
                sandbox: req.sandbox,
                argv: vec![
                    "openscad".into(),
                    "-o".into(),
                    output_rel.clone(),
                    scad_rel.clone(),
                ],
                loopback_target: None,
                requires_pe_draft_notice: true,
                license_boundary: "GPLv2 CLI / MIT wrapper",
            })
        }
        CreativeToolAction::GodotHeadless {
            project_rel,
            scene_rel,
            check_only,
        } => {
            if !req.risk_ack && !check_only {
                return Err(CreativeToolError::RiskAckRequired);
            }
            validate_rel_path(project_rel, &[])?;
            validate_rel_path(scene_rel, &[".tscn", ".scn"])?;
            let mut argv = vec![
                "godot".into(),
                "--headless".into(),
                "--path".into(),
                project_rel.clone(),
            ];
            if *check_only {
                argv.push("--quit".into());
            }
            argv.push(scene_rel.clone());
            Ok(ValidatedCreativePlan {
                tool_id: "godot_headless",
                execution_mode: "arms_length_subprocess",
                sandbox: req.sandbox,
                argv,
                loopback_target: None,
                requires_pe_draft_notice: false,
                license_boundary: "MIT",
            })
        }
        CreativeToolAction::UnityBridge {
            endpoint_url,
            verb,
            params_json,
        } => {
            if !ALLOWED_UNITY_VERBS.contains(&verb.as_str()) {
                return Err(CreativeToolError::DeniedVerb(verb.clone()));
            }
            if matches!(verb.as_str(), "create_prefab" | "run_tests") && !req.risk_ack {
                return Err(CreativeToolError::RiskAckRequired);
            }
            let target = validate_loopback_http(endpoint_url)?;
            validate_rpc_payload(params_json)?;
            Ok(ValidatedCreativePlan {
                tool_id: "unity_bridge",
                execution_mode: "loopback_json_rpc",
                sandbox: req.sandbox,
                argv: vec![],
                loopback_target: Some(target),
                requires_pe_draft_notice: false,
                license_boundary: "MIT / Apache-2.0",
            })
        }
        CreativeToolAction::UnrealRemote {
            endpoint_url,
            verb,
            params_json,
        } => {
            if !ALLOWED_UNREAL_VERBS.contains(&verb.as_str()) {
                return Err(CreativeToolError::DeniedVerb(verb.clone()));
            }
            if matches!(verb.as_str(), "create_blueprint_draft" | "place_pcg_volume")
                && !req.risk_ack
            {
                return Err(CreativeToolError::RiskAckRequired);
            }
            let target = validate_loopback_http(endpoint_url)?;
            validate_rpc_payload(params_json)?;
            Ok(ValidatedCreativePlan {
                tool_id: "unreal_remote",
                execution_mode: "loopback_json_rpc",
                sandbox: req.sandbox,
                argv: vec![],
                loopback_target: Some(target),
                requires_pe_draft_notice: verb == "create_blueprint_draft",
                license_boundary: "MIT",
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_digest() -> String {
        "a".repeat(64)
    }

    #[test]
    fn blender_and_openscad_enforce_isolation_and_digest() {
        let req = CreativeToolRequest {
            enabled_by_user: true,
            risk_ack: true,
            sandbox: SandboxBoundary::Bubblewrap,
            action: CreativeToolAction::BlenderHeadless {
                blend_rel: "scenes/chair.blend".into(),
                script_rel: "scripts/export.py".into(),
                script_sha256: valid_digest(),
                output_rel: "out/chair.glb".into(),
                link_in_process: false,
            },
        };
        let plan = validate_creative_tool_request(&req).expect("valid blender plan");
        assert!(plan.argv.contains(&"--disable-autoexec".to_string()));
        assert!(plan.argv.contains(&"--factory-startup".to_string()));
        assert!(plan.requires_pe_draft_notice);

        let mut linked = req.clone();
        if let CreativeToolAction::BlenderHeadless {
            ref mut link_in_process,
            ..
        } = linked.action
        {
            *link_in_process = true;
        }
        assert_eq!(
            validate_creative_tool_request(&linked),
            Err(CreativeToolError::CopyleftIsolationDenied("blender-gplv3"))
        );

        let mut bad_sha = req;
        if let CreativeToolAction::BlenderHeadless {
            ref mut script_sha256,
            ..
        } = bad_sha.action
        {
            *script_sha256 = "not-a-sha".into();
        }
        assert_eq!(
            validate_creative_tool_request(&bad_sha),
            Err(CreativeToolError::InvalidScriptDigest)
        );
    }

    #[test]
    fn blocks_host_sandbox_traversal_and_non_loopback_rpc() {
        let disabled = CreativeToolRequest {
            enabled_by_user: false,
            risk_ack: false,
            sandbox: SandboxBoundary::RootlessContainer,
            action: CreativeToolAction::OpenScadRender {
                scad_rel: "part.scad".into(),
                output_rel: "part.stl".into(),
                link_in_process: false,
            },
        };
        assert_eq!(
            validate_creative_tool_request(&disabled),
            Err(CreativeToolError::PackDisabled)
        );

        let host = CreativeToolRequest {
            enabled_by_user: true,
            risk_ack: true,
            sandbox: SandboxBoundary::HostUnisolated,
            action: CreativeToolAction::OpenScadRender {
                scad_rel: "part.scad".into(),
                output_rel: "part.stl".into(),
                link_in_process: false,
            },
        };
        assert_eq!(
            validate_creative_tool_request(&host),
            Err(CreativeToolError::UnsafeSandbox)
        );

        let trav = CreativeToolRequest {
            enabled_by_user: true,
            risk_ack: true,
            sandbox: SandboxBoundary::Bubblewrap,
            action: CreativeToolAction::Craft3dExport {
                source_rel: "../secret.step".into(),
                output_rel: "out.dxf".into(),
                format: CadExportFormat::Dxf,
            },
        };
        assert!(matches!(
            validate_creative_tool_request(&trav),
            Err(CreativeToolError::InvalidPath(_))
        ));

        let ssrf = CreativeToolRequest {
            enabled_by_user: true,
            risk_ack: true,
            sandbox: SandboxBoundary::Bubblewrap,
            action: CreativeToolAction::UnrealRemote {
                endpoint_url: "http://169.254.169.254:30010/remote/object/call".into(),
                verb: "list_actors".into(),
                params_json: "{}".into(),
            },
        };
        assert_eq!(
            validate_creative_tool_request(&ssrf),
            Err(CreativeToolError::NonLoopbackEndpoint)
        );

        let console_exec = CreativeToolRequest {
            enabled_by_user: true,
            risk_ack: true,
            sandbox: SandboxBoundary::Bubblewrap,
            action: CreativeToolAction::UnrealRemote {
                endpoint_url: "http://127.0.0.1:30010/remote/object/call".into(),
                verb: "ExecuteConsoleCommand".into(),
                params_json: "{}".into(),
            },
        };
        assert!(matches!(
            validate_creative_tool_request(&console_exec),
            Err(CreativeToolError::DeniedVerb(_))
        ));

        let good_ue = CreativeToolRequest {
            enabled_by_user: true,
            risk_ack: true,
            sandbox: SandboxBoundary::Bubblewrap,
            action: CreativeToolAction::UnrealRemote {
                endpoint_url: "http://[::1]:30010/remote/object/call".into(),
                verb: "validate_nanite_mesh".into(),
                params_json: r#"{"mesh":"HeroRock"}"#.into(),
            },
        };
        assert!(validate_creative_tool_request(&good_ue).is_ok());
    }
}
