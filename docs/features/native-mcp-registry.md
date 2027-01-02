# Native MCP Tool Registry & Deferred Discovery (`NMCP-02`, `U37`)

## 1. Overview

`crates/nexus-runtime/src/native_mcp_registry.rs` defines the deny-by-default catalog, OS/license/risk/sandbox policy gate, `CCR-2` precedence resolver, and deferred `mcp.search_tools` anti-token-bloat loader for `nexus-native-mcp-tools`.

The curated catalog spans 23 categories aligned with the 54 permissive and reference-only MCP repositories tracked in `Nexus-Mono-Repo`'s `mcp-reference-catalog.json` (zero third-party source vendored inside `nexus-engine`).

## 2. How it works

1. Turn 0 exposes only `turn0_category_summary()` (`~32 + 12 × categories` tokens, verified strictly `< 500` tokens instead of 15K–50K eager schema tokens).
2. `deferred_search_tools()` matches queries on demand and returns at most `MAX_SEARCH_RESULTS` (5) packs, reporting exact loaded vs. eager token savings.
3. `validate_enable_request()` enforces OS compatibility, risk acknowledgment, isolated sandbox boundaries (`CCR-6`), and license isolation before any pack is staged.

## 3. How it is secure

- **Deny-by-default (`CCR-2`, `OWASP LLM06`):** Every pack starts with `default_enabled = false`. `resolve_toggle_precedence()` enforces `CLI flag > Setting > Default`.
- **License isolation:** `GPLv3` (`blender-mcp`, `mcp-server-docker`), `AGPL-3.0` (`basic-memory`), `FSL-1.1` (`sentry-mcp`), and `MPL-2.0` (`terraform-mcp-server`) entries cannot be linked in-process (`LicenseIsolationDenied`).
- **Sandbox enforcement (`CCR-6`, `CWE-94`):** High/critical and sandbox-required packs reject `SandboxBoundary::HostUnisolated`.
- **Resource bounds (`CWE-400`):** Search queries are capped at 200 characters with control characters rejected; results are capped at 5 per call.

## 4. How to use it

```bash
cargo test --locked -p nexus-runtime --lib native_mcp_registry
```

Open **NEXUS Desktop → Research** to preview OS filtering, license badges, sandbox selection, risk acknowledgement, and deferred token savings in `NativeMcpCatalogCard`.

## 5. Dependencies

Zero new crates or npm dependencies. Reuses `crate::cad_3d_interchange::SandboxBoundary`.

## 6. Limitations & known risks

This batch implements the pure policy registry and UI preview (`NMCP-02`). Actual process execution, cross-runtime benchmarks (`NMCP-03`), native tool implementations (`NMCP-04..07`), and `local_mcp_bridge.rs` wiring follow in dedicated PRs to avoid colliding with open containment work.

## 7. Troubleshooting

- `OsMismatch`: select a pack matching the current OS or `Any`.
- `RiskNotAcknowledged`: explicitly acknowledge risk before enabling high/critical packs.
- `SandboxRequired`: choose `Bubblewrap`, `RootlessContainer`, or `MicroVm`.
- `LicenseIsolationDenied`: keep copyleft/restricted references arm's-length CLI or design-reference only.
