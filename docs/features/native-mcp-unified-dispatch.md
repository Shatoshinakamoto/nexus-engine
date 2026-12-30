# Unified Native MCP Policy Dispatch Gate (`U37`, `NMCP-02/06/07`)

## Overview

`crates/nexus-runtime/src/native_mcp_dispatch.rs` connects the curated pack catalog (`native_mcp_registry.rs`), token-budgeted deferred schema loader (`native_mcp_schema_loader.rs`), creative/3D/CAD/GameDev validators (`native_mcp_creative.rs`), and 9-category ecosystem policy gates (`native_mcp_ecosystem.rs`) behind one single fail-closed surface.

## How it works

1. `build_enabled_schema_loader(settings, host_os)` evaluates every pack in `default_native_mcp_catalog()` through `validate_enable_request` (`CCR-2`, `CCR-6`, OS match, license isolation) and populates a `DeferredSchemaLoader` strictly with verified-enabled packs so turn-0 overhead remains under `500` tokens.
2. `gate_and_plan_creative` and `gate_and_plan_ecosystem` require the pack to be explicitly enabled in `NativeMcpSettings`, re-validate the registry toggle (`risk_acknowledged`, `sandbox`, `request_in_process_link`, `host_os`), and only then delegate to `validate_creative_tool_request` or `validate_ecosystem_request`.

## How it is secure

- **Single authoritative gate (`NIST SP 800-53 AC-3, CM-7`, `OWASP ASVS V4`, `OWASP LLM06`)**: Eliminates split-brain validation between the settings catalog and per-category planners; disabled or unknown packs fail closed.
- **License & sandbox isolation (`CWE-94`, `CCR-6`)**: Refuses `SandboxBoundary::HostUnisolated` and blocks `request_in_process_link = true` for `GPLv3`/`AGPL-3.0`/`FSL-1.1`/`MPL-2.0` packs.
- **Token-budget bounds (`CWE-400`)**: Caps turn-0 index overhead at `TURN0_TOKEN_BUDGET` (`500` tokens) and individual placeholder schema padding at `4,096` bytes.

## How to use it

Pass the user's `NativeMcpSettings` and detected `McpOsTarget` to `build_enabled_schema_loader`, `gate_and_plan_creative`, or `gate_and_plan_ecosystem` before dispatching any native MCP worker action.

## Dependencies

Pure Rust workspace modules already in `nexus-runtime`: `native_mcp_registry`, `native_mcp_schema_loader`, `native_mcp_creative`, `native_mcp_ecosystem`, and `thiserror`. Zero new crates.

## Limitations

This module enforces policy and builds deferred indexes in-process; it does **not** spawn external CLIs, open loopback HTTP sockets, or mount runtime routes. Live `local_mcp_bridge.rs` wiring remains pending coordinate with open PR `#596`.

## Troubleshooting

- **`PackDisabled`**: Enable the matching pack ID in `NativeMcpSettings` (`CCR-2`).
- **`LicenseIsolationDenied`**: Clear `request_in_process_link` for copyleft/restricted reference packs.
- **`SandboxRequired` / `UnsafeSandbox`**: Select `Bubblewrap`, `RootlessContainer`, or `MicroVm`.
