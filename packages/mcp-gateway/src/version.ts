// =============================================================================
// File: packages/mcp-gateway/src/version.ts
// Purpose: The gateway's own name and version, reported by `--version` and `GET /health` (backend ideas 12 and 60
//          of docs/architecture/claude-desktop-redesign-plan.md), so all three NEXUS services report versions the
//          same way and the desktop can warn on mismatched versions.
// Inputs/Outputs: none; constants only. tests/version.test.ts checks GATEWAY_VERSION against package.json.
// Security: reports only the product name, version and API level, never paths, hosts or configuration
//           (CWE-200, NIST SC-7). No dependencies.
// =============================================================================

/** Service name, as in `/health` (`service`). */
export const GATEWAY_SERVICE = 'nexus-mcp-gateway';
/** Package version; must equal `version` in package.json (checked by tests/version.test.ts). */
export const GATEWAY_VERSION = '0.1.0';
/** Version of the HTTP API this gateway speaks; raised only on an incompatible change. */
export const GATEWAY_API_VERSION = 1;

/** The one line `--version` prints, `nexus-mcp-gateway <version>`, the same shape as the Rust services' `--version`. */
export function versionLine(): string {
  return `${GATEWAY_SERVICE} ${GATEWAY_VERSION}`;
}
