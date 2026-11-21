# NEXUS MCP Gateway (separate service)

The supported production shape is a **separately hosted Node MCP Gateway** on a
loopback interface, connected to the Rust proxy over authenticated HTTP. The
proxy synchronizes the Gateway's allow-listed ToolCards at startup and uses the
Gateway for registered external MCP calls. It does not silently fall back to a
mock adapter when a Gateway is configured. Gateway-backed external-tool workflows are implemented as sequential steps.
A later Windows bundle reports a passing Rust-to-Gateway smoke test on a heavily
modified checkout; this does not verify the exact current branch or comprehensive
production behavior. See the [validation audit](./reports/20261120-validation-audit.md).

## Operator configuration

Install dependencies and build the workspace:

```bash
npm ci
npm run build --workspace @nexus-engine/mcp-gateway
```

Provide the same high-entropy secret to both processes using a secret manager or
protected environment injection. Do not put it in source control, logs, or a
command-line argument. Configure a static, operator-owned server list, exact
server/tool allow-list, and an explicit risk for every allowed tool:

```bash
export NEXUS_MCP_GATEWAY_TOKEN='<at-least-32-byte-secret>'
export NEXUS_MCP_SERVERS='[{"name":"filesystem","options":{"type":"stdio","command":"node","args":["/opt/mcp/filesystem-server.js"],"env":{}}}]'
export NEXUS_MCP_ALLOWED_TOOLS='filesystem:read_file,filesystem:write_file'
export NEXUS_MCP_TOOL_POLICIES='{"filesystem:read_file":"readonly","filesystem:write_file":"write"}'
```

`NEXUS_MCP_SERVERS` accepts only operator-configured `stdio` or `sse` entries;
there is no HTTP endpoint to register a command or URL. The Gateway requires a
non-empty server allow-list, tool allow-list, and risk-policy map. Stdio children
receive only a minimal platform environment plus explicitly configured values.
The tool risk policy is operator-owned; upstream MCP descriptions or request
fields do not grant write/destructive permission.

Start the Gateway first, then start the proxy with the same token and policy:

```bash
npm run start --workspace @nexus-engine/mcp-gateway
# in the proxy service environment:
export NEXUS_MCP_GATEWAY_URL='http://127.0.0.1:11436'
# NEXUS_MCP_GATEWAY_TOKEN and NEXUS_MCP_TOOL_POLICIES are shared above
cargo run --release -p nexus-proxy
```

The Gateway defaults to `127.0.0.1:11436`, exposes an unauthenticated minimal
`GET /health`, and requires Bearer authentication for tool discovery and calls.
The separate native runtime also defaults to port 11436; if running both on the
same host, configure a different port for one service and update the Gateway URL
in the proxy configuration. The Gateway token authenticates the proxy-to-Gateway
connection, not clients connecting to the proxy or native runtime.
The proxy fails startup if the configured Gateway is unreachable, its tool list
is incomplete, or a discovered ToolCard disagrees with the trusted policy. The
proxy allows HTTP only to loopback; use HTTPS for a remote Gateway. Both sides
bound message sizes; Rust applies an upstream timeout, while the Gateway applies
MCP request timeouts, rate limits, output redaction, and a concurrent-call cap.

Write and destructive calls are denied unless the Rust proxy operator also sets
an exact qualified tool ID in `NEXUS_ALLOW_WRITE_TOOLS` or
`NEXUS_ALLOW_DESTRUCTIVE_TOOLS`, respectively. For example:

```bash
export NEXUS_ALLOW_WRITE_TOOLS='filesystem:write_file'
```

These policy gates are separate: the risk map classifies the tool; the grant
list decides whether that class may execute. Caller-provided `side_effect_level`,
`approved`, `allow_write`, `allow_destructive`, and `mock_output` do not alter a
live Gateway call. The Rust verifier checks only a subset of JSON Schema, not all
constraints, and the live path does not enforce idempotency keys. An upstream
server may perform additional validation but must not be assumed to do so. See
the [remediation plan](./reports/20261120-comprehensive-remediation-plan.md)
before enabling side-effecting tools or sharing a proxy.

## Mock mode

Local deterministic adapters and request-supplied fixture output are disabled by
default. `NEXUS_MOCK_TOOLS=1` is an explicit opt-in for tests and local mock
workflows only; do not use it as evidence of live MCP execution. The E2E harness
sets it in its isolated proxy subprocess.

## Current validation limits

The Gateway service exposes stdio/SSE clients through the existing MCP host pool.
This branch has passing Node tests for HTTP authentication, static policy/config
validation, request limits, local stdio/SSE discovery and calls, output redaction,
upstream failure sanitization/retry, MCP timeout recovery, and HTTP-disconnect
cancellation. A later Windows bundle reports a passing Rust↔Node smoke including
single-tool and sequential-workflow calls on a dirty checkout. Clean-revision
reproduction, broader Rust-proxy-to-SSE integration, upstream failure/timeout
coverage, container orchestration, and broader workflow-path verification remain
outstanding. The Node HTTP Gateway suite covers real local stdio and SSE MCP servers. Follow
`RELEASE_CHECKLIST.md` and `docs/RELEASE-VALIDATION.md`; this document is not a
release-readiness claim.
