//! **Not connected (PRC-78):** no program, route or page uses this module yet; only its tests or examples do.
// =============================================================================
// File: crates/nexus-runtime/src/native_mcp_dispatch.rs
// Purpose: Unified clean-room dispatch gate connecting `native_mcp_registry`
//          (`NMCP-02`), `native_mcp_schema_loader` (deferred turn-0 budget),
//          `native_mcp_creative` (`NMCP-06`), and `native_mcp_ecosystem`
//          (`NMCP-07`) into one fail-closed policy surface (`U37`).
// Inputs/Outputs: User `NativeMcpSettings` + host OS + untrusted tool action ->
//                 validated `DeferredSchemaLoader`, `ValidatedCreativePlan`, or
//                 `EcosystemDecision` (zero I/O, zero subprocesses, zero network).
// Trust Boundaries: Untrusted tool arguments, user settings overrides, OS
//                   mismatch, copyleft license isolation, and host execution.
// Security Controls:
//   - NIST SP 800-53 AC-3, AC-6, CM-7, SI-10 / OWASP LLM06, ASVS V4/V5:
//     every dispatch checks `default_native_mcp_catalog()` +
//     `validate_enable_request` before invoking category-specific planners.
//   - CCR-2: disabled packs fail closed; unknown pack IDs fail closed.
//   - CCR-6 / CWE-94: rejects `SandboxBoundary::HostUnisolated`.
//   - License isolation: forwards `request_in_process_link` so GPL/AGPL/FSL/MPL
//     references never link in-process.
//   - CWE-400: keeps turn-0 catalog index under `TURN0_TOKEN_BUDGET` (500 tokens).
// Dependencies: `serde`, `thiserror`, `native_mcp_registry`,
//               `native_mcp_schema_loader`, `native_mcp_creative`,
//               `native_mcp_ecosystem` (zero new crates).
// =============================================================================

//! Unified fail-closed native MCP policy dispatch gate (`U37`, `NMCP-02/06/07`).

use crate::native_mcp_creative::{
    validate_creative_tool_request, CreativeToolAction, CreativeToolError, CreativeToolRequest,
    ValidatedCreativePlan,
};
use crate::native_mcp_ecosystem::{
    validate_ecosystem_request, EcosystemDecision, EcosystemMcpError, EcosystemMcpRequest,
};
use crate::native_mcp_registry::{
    default_native_mcp_catalog, validate_enable_request, McpOsTarget, NativeMcpError,
    NativeMcpSettings,
};
use crate::native_mcp_schema_loader::{DeferredSchemaLoader, DeferredToolEntry};
use thiserror::Error;

/// Unified error returned when pack activation or action validation fails closed.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum McpDispatchError {
    #[error("pack disabled by user setting: {0}")]
    PackDisabled(String),
    #[error(transparent)]
    Registry(#[from] NativeMcpError),
    #[error(transparent)]
    Creative(#[from] CreativeToolError),
    #[error(transparent)]
    Ecosystem(#[from] EcosystemMcpError),
}

/// Builds a `DeferredSchemaLoader` strictly from packs that pass
/// `validate_enable_request` for `host_os` (`CCR-2`, `CCR-6`, license isolation).
pub fn build_enabled_schema_loader(
    settings: &NativeMcpSettings,
    host_os: McpOsTarget,
) -> DeferredSchemaLoader {
    let entries: Vec<DeferredToolEntry> = default_native_mcp_catalog()
        .iter()
        .map(|entry| {
            let enabled = settings.toggles.get(entry.id).is_some_and(|t| {
                t.enabled && validate_enable_request(entry.id, t, host_os).is_ok()
            });
            // Approximate placeholder schema payload matching the catalog's eager token estimate.
            let pad = entry.eager_schema_tokens.saturating_mul(4);
            let full_schema_json = format!(
                r#"{{"id":"{}","category":"{:?}","pad":"{}"}}"#,
                entry.id,
                entry.category,
                "x".repeat(pad.min(4_096))
            );
            DeferredToolEntry {
                tool_id: entry.id.to_string(),
                category: format!("{:?}", entry.category).to_ascii_lowercase(),
                summary: entry.summary.to_string(),
                full_schema_json,
                enabled,
            }
        })
        .collect();
    DeferredSchemaLoader::new(entries)
}

/// Validates pack enablement in `native_mcp_registry` and plans a `NMCP-06`
/// creative/3D/CAD/GameDev tool invocation fail-closed.
pub fn gate_and_plan_creative(
    pack_id: &str,
    settings: &NativeMcpSettings,
    host_os: McpOsTarget,
    action: CreativeToolAction,
) -> Result<ValidatedCreativePlan, McpDispatchError> {
    // SECURITY: enforce CCR-2 default-off before touching any downstream planner.
    let toggle = settings
        .toggles
        .get(pack_id)
        .filter(|t| t.enabled)
        .ok_or_else(|| McpDispatchError::PackDisabled(pack_id.to_string()))?;
    let activation = validate_enable_request(pack_id, toggle, host_os)?;
    let req = CreativeToolRequest {
        enabled_by_user: true,
        risk_ack: toggle.risk_acknowledged,
        sandbox: activation.sandbox,
        action,
    };
    Ok(validate_creative_tool_request(&req)?)
}

/// Validates pack enablement in `native_mcp_registry` and evaluates a `NMCP-07`
/// ecosystem category request fail-closed.
pub fn gate_and_plan_ecosystem(
    pack_id: &str,
    settings: &NativeMcpSettings,
    host_os: McpOsTarget,
    req: &EcosystemMcpRequest,
) -> Result<EcosystemDecision, McpDispatchError> {
    // SECURITY: enforce CCR-2 default-off and license/OS/sandbox gates first.
    let toggle = settings
        .toggles
        .get(pack_id)
        .filter(|t| t.enabled)
        .ok_or_else(|| McpDispatchError::PackDisabled(pack_id.to_string()))?;
    let activation = validate_enable_request(pack_id, toggle, host_os)?;
    Ok(validate_ecosystem_request(true, activation.sandbox, req)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cad_3d_interchange::SandboxBoundary;
    use crate::native_mcp_registry::{McpToggleState, TURN0_TOKEN_BUDGET};

    #[test]
    fn default_settings_enable_zero_tools_and_stay_within_budget() {
        let settings = NativeMcpSettings::default();
        let loader = build_enabled_schema_loader(&settings, McpOsTarget::Windows);
        let idx = loader.build_turn0_index();
        assert_eq!(idx.enabled_tool_count, 0);
        assert!(idx.estimated_tokens <= TURN0_TOKEN_BUDGET);

        let err = gate_and_plan_creative(
            "cad-blender-cli",
            &settings,
            McpOsTarget::Windows,
            CreativeToolAction::BlenderHeadless {
                blend_rel: "a.blend".into(),
                script_rel: "s.py".into(),
                script_sha256: "a".repeat(64),
                output_rel: "o.glb".into(),
                link_in_process: false,
            },
        );
        assert_eq!(
            err,
            Err(McpDispatchError::PackDisabled("cad-blender-cli".into()))
        );
    }

    #[test]
    fn enforces_license_sandbox_and_allows_valid_creative_and_ecosystem_calls() {
        let mut settings = NativeMcpSettings::default();
        settings.toggles.insert(
            "cad-blender-cli".into(),
            McpToggleState {
                enabled: true,
                risk_acknowledged: true,
                sandbox: SandboxBoundary::Bubblewrap,
                network_allowed: false,
                request_in_process_link: true,
            },
        );
        let link_err = gate_and_plan_creative(
            "cad-blender-cli",
            &settings,
            McpOsTarget::Linux,
            CreativeToolAction::BlenderHeadless {
                blend_rel: "a.blend".into(),
                script_rel: "s.py".into(),
                script_sha256: "a".repeat(64),
                output_rel: "o.glb".into(),
                link_in_process: false,
            },
        );
        assert!(matches!(
            link_err,
            Err(McpDispatchError::Registry(
                NativeMcpError::LicenseIsolationDenied { .. }
            ))
        ));

        // Flip off in-process link: Blender CLI plan succeeds isolated.
        settings
            .toggles
            .get_mut("cad-blender-cli")
            .unwrap()
            .request_in_process_link = false;
        let ok_plan = gate_and_plan_creative(
            "cad-blender-cli",
            &settings,
            McpOsTarget::Linux,
            CreativeToolAction::BlenderHeadless {
                blend_rel: "a.blend".into(),
                script_rel: "s.py".into(),
                script_sha256: "a".repeat(64),
                output_rel: "o.glb".into(),
                link_in_process: false,
            },
        )
        .expect("isolated blender plan");
        assert_eq!(ok_plan.tool_id, "blender_cli");

        settings.toggles.insert(
            "data-sql-readonly".into(),
            McpToggleState {
                enabled: true,
                risk_acknowledged: false,
                sandbox: SandboxBoundary::RootlessContainer,
                network_allowed: false,
                request_in_process_link: false,
            },
        );
        let loader = build_enabled_schema_loader(&settings, McpOsTarget::Linux);
        let idx = loader.build_turn0_index();
        assert_eq!(idx.enabled_tool_count, 2);
        assert!(idx.estimated_tokens <= TURN0_TOKEN_BUDGET);

        let dec = gate_and_plan_ecosystem(
            "data-sql-readonly",
            &settings,
            McpOsTarget::Linux,
            &EcosystemMcpRequest::DataReadOnlySql {
                sql: "SELECT 1".into(),
                timeout_ms: 500,
            },
        )
        .expect("sql allowed");
        assert!(dec.read_only);
    }
}
