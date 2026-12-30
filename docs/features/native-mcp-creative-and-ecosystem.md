# Native MCP Creative, GameDev & Ecosystem Packs (`NMCP-06`, `NMCP-07`, Deferred Loader)

## Overview

This document describes the clean-room native MCP policy validators and deferred anti-token-bloat schema loader added to `crates/nexus-runtime`:

- **`native_mcp_creative.rs` (`NMCP-06`, `U37`/`U36`/`U39`)**: Fail-closed argv-only subprocess planners and loopback-only HTTP/JSON-RPC validators for `3dcraft` (MIT pure-Rust B-Rep CAD), headless Blender (`GPLv3` CLI-only), OpenSCAD (`GPLv2` CLI-only), Godot 4 headless checks, Unity 6 editor bridge, and Unreal Engine 5+ Remote Control.
- **`native_mcp_ecosystem.rs` (`NMCP-07`, `U37`)**: Fail-closed policy gates covering Data (read-only SQL + offline Jupyter), Scraping (`CWE-918` SSRF + robots/terms), Cloud/Observability (read-only verb allow-list + approval ID for mutations), Productivity (Obsidian vault path confinement), Search & Science (bounded hits/timeouts), Browser (no host cookies + isolated profile), Design (`vault://` token refs only), Mobile/IoT (write confirmation tokens), and Swarm (`WFR-5` bounded non-wildcard leases).
- **`native_mcp_schema_loader.rs` (`NMCP-02`, `U37`)**: Token-budgeted deferred `mcp.search_tools` index keeping turn-0 prompt overhead strictly under `500` estimated tokens (`TURN0_TOKEN_BUDGET`), returning at most `5` matching enabled tool schemas per turn.

## How it works

1. Callers wrap untrusted tool requests in `CreativeToolRequest` or `EcosystemMcpRequest` along with the user toggle state (`enabled_by_user`), explicit risk acknowledgment (`risk_ack`), and chosen `SandboxBoundary`.
2. `validate_creative_tool_request` checks enablement (`CCR-2`), refuses `SandboxBoundary::HostUnisolated` (`CCR-6`), enforces copyleft subprocess isolation (`blender-gplv3`, `openscad-gplv2`), validates relative workspace paths and 64-hex SHA-256 script pins, and produces a pure side-effect-free `ValidatedCreativePlan` (argv vector or loopback HTTP target).
3. `validate_ecosystem_request` enforces category-specific read-only defaults, SSRF IP/scheme filtering, robots/terms gates, vault secret references, cookie isolation, and bounded non-wildcard lease scopes.
4. `DeferredSchemaLoader::build_turn0_index` summarizes enabled categories within `TURN0_TOKEN_BUDGET` tokens, while `search_tools` ranks matching enabled tools deterministically and reports exact `tokens_saved` relative to eager schema injection.

## How it is secure

- **Access control & deny-by-default (`NIST SP 800-53 AC-3, AC-6, CM-7`, `OWASP LLM06`, `OWASP ASVS V4`)**: Disabled packs and disabled tools are never returned or planned; mutating cloud/IoT/creative operations require explicit risk acknowledgment or approval tokens.
- **Sandbox & execution safety (`CWE-94`, `CCR-6`)**: Rejects `SandboxBoundary::HostUnisolated`; forbids `--python-expr`, in-process linking of GPLv2/GPLv3 tools, and shell metacharacters (`CWE-78`).
- **Input validation & path traversal (`CWE-22`, `CWE-89`, `NIST SP 800-53 SI-10`, `OWASP ASVS V5.1`)**: Rejects `..`, root paths, drive letters, backslashes, NUL bytes, non-SELECT/stacked SQL statements, and unallow-listed editor verbs such as `ExecuteConsoleCommand`.
- **SSRF & credential hygiene (`CWE-918`, `CWE-798`, `NIST SP 800-53 SC-7`)**: Editor RPC bridges accept loopback HTTP only; scraping rejects non-HTTPS, userinfo, `.local`/`.internal`, private, loopback, link-local, metadata, and CGNAT IP ranges; design connectors require `vault://` references and reject raw `figd_` secrets.
- **Resource bounds (`CWE-400`)**: Caps path lengths, RPC payloads (`64 KiB`), query lengths, search hits (`<= 25`), timeouts (`<= 15 s`), lease TTL (`<= 3600 s`), and turn-0 schema tokens (`<= 500`).

## How to use it

- Call `validate_creative_tool_request(&req)` before handing any `NMCP-06` argv or loopback RPC plan to an isolated sandbox worker.
- Call `validate_ecosystem_request(enabled, sandbox, &req)` before dispatching any `NMCP-07` adapter call.
- Call `DeferredSchemaLoader::build_turn0_index()` at session start and `search_tools(query, max_results)` on demand instead of injecting full MCP JSON schemas eagerly.

## Dependencies

Pure Rust standard library plus workspace crates already used by `nexus-runtime`: `serde`, `serde_json`, `thiserror`, `crate::cad_3d_interchange::SandboxBoundary`, and `crate::native_mcp_registry` constants. Zero new crates added; zero third-party source vendored.

## Limitations

- These modules validate plans and enforce policy fail-closed; they do **not** spawn Blender, OpenSCAD, Godot, Unity, Unreal, browsers, containers, or network requests themselves.
- Live editor smoke tests on the owner's PC (`NMCP-06`) and end-to-end provider/vault connector tests (`NMCP-07`) remain pending.
- Architectural/CAD outputs carry `requires_pe_draft_notice = true` and remain draft design aids only (never PE/architect-stamped drawings).

## Troubleshooting

- **`PackDisabled` / `CategoryDisabled`**: Enable the matching pack toggle in Settings (`CCR-2`).
- **`UnsafeSandbox`**: Select `Bubblewrap`, `RootlessContainer`, or `MicroVm` instead of `HostUnisolated`.
- **`InvalidScriptDigest`**: Pin the relative `.py` script with its exact 64-character hexadecimal SHA-256 digest.
- **`SsrfBlocked` / `NonLoopbackEndpoint`**: Use `127.0.0.1` / `[::1]` / `localhost` for editor RPC bridges and public `https://` URLs for scraping.
- **`RawSecretRejected`**: Store provider tokens in the vault and pass a `vault://...` reference rather than a raw API token.
