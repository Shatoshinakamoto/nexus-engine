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
non-empty server allow-list, tool allow-list, and risk-policy map. Server names,
allow-listed `server:tool` IDs, policy keys and discovered IDs must match exactly,
including case; missing or mismatched configured tools stop the Gateway before it
listens. Stdio children receive only the Gateway's platform-essential environment
allow-list plus explicit server `env` values; the SDK's extra default inheritance
is masked. Configure credentials only when the selected server needs them. Child
stderr is discarded rather than copied into Gateway logs; troubleshoot the server
separately without exposing secrets. The tool risk policy is operator-owned; upstream MCP descriptions or request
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
live Gateway call. The Rust verifier checks only a subset of JSON Schema. The
Gateway independently compiles the discovered input schema before publishing a
tool and validates each invocation before dispatch, as described below. The
live path rejects an idempotency key on side-effecting calls;
without one, retries can repeat effects and there is no built-in durable idempotency.
If Airlock archival fails after a Gateway call has returned, the proxy reports a
sanitized HTTP 500 and does not expose the raw output. The tool already ran and
may have changed external state: reconcile its effect before retrying. This error
is not a durable execution record and workflows do not roll back earlier steps.
An upstream server may perform additional validation but must not be assumed to do so. See
the [remediation plan](./reports/20261120-comprehensive-remediation-plan.md)
before enabling side-effecting tools or sharing a proxy.

## Gateway input-schema validation

The Gateway validates calls from both its HTTP API and direct `McpHostPool` users
against the registered MCP server's discovered input schema. Invalid arguments
return HTTP 422 from the Gateway without invoking the tool; the Rust proxy
currently translates a Gateway error to HTTP 502. Arguments are not coerced,
defaulted, redacted, or modified before dispatch. The configured upstream owns
the schema; it is not a substitute for operator policy or client authorization.

This is a deliberately limited profile, not full JSON Schema. Root schemas must
be objects. An omitted `$schema` selects draft 2020-12; draft 2020-12 and
explicit draft-07 are accepted. Nested constraints, enums, bounds, compositions,
and acyclic local references into `$defs`/`definitions` are supported. External
or recursive references, `$id`, unknown keywords, `format`, and unsupported draft
versions fail discovery (the connection is not published). Patterns use RE2's
Unicode semantics, not JavaScript's backtracking semantics; unsupported patterns
such as lookahead and backreferences fail discovery. Schema size is capped at
64 KiB, expanded schema nodes at 512, depth at 24, composition width at 8 and
branch depth at 4. Arguments are capped at 256 KiB, 8,192 nodes, 32 levels and
256 elements per array. These bounds limit resource use but are not a proof of
immunity from all computational denial of service.

This is a compatibility change: an allowed tool with an unsupported schema makes
its server connection fail instead of silently weakening validation. Choose or
adapt an upstream tool schema within the profile; do not remove checks merely to
make a side-effecting tool start. Local/mock proxy tools and virtual tools do not
pass through this Gateway validator. Schema validation does not establish upstream
tool honesty or full tenant isolation.

## Registry changes and readiness

`GET /health` reports process liveness. `GET /ready` returns 200 only while every
configured server is connected with a usable registry; otherwise it returns 503.
Authenticated `GET /v1/status` reports each configured server's sanitized state
(`ready`, `connecting`, `not_connected`, `tool_list_changed`, or
`connection_closed`) without exposing connection options or schemas.
If a server sends the MCP `notifications/tools/list_changed` notification, or
its transport closes, the Gateway withdraws that server's in-memory tools and
validators and refuses subsequent calls to it. Authenticated `GET /v1/tools`
returns 503 while any configured server is unavailable rather than advertising a
partial registry. Other unaffected servers can still accept direct calls. Review
the changed upstream tools and operator allow-list/policies before restarting the
Gateway and proxy to rediscover; there is no automatic schema reapproval.

Discovery follows MCP `nextCursor` pages before publishing any of that server's
cards. It rejects duplicate names (case-insensitive), repeated/empty or over-1-KiB
cursors, over 32 pages, over 2,048 total tools, or over 2 MiB of serialized
responses. List requests share a 25-second elapsed-time budget; synchronous
parsing/compilation itself is not preempted. Discovery limits are applied after
the MCP SDK parses each page. For stdio, a separate SDK read-buffer limit of
2 MiB applies before JSON parsing to all incoming messages, including tool-call
results. Overflow closes the connection and invalidates its registry; it can
also reject a burst of multiple messages buffered together. For SSE, the Gateway
counts raw bytes through each blank-line event boundary before the EventSource
parser; an event above 2 MiB closes the transport and invalidates its registry.
Unexpected SSE EOF or read failure also closes the transport instead of silently
reconnecting with an old registry. The opening/handshake, including waiting for
an SSE endpoint event, has a 25-second timeout (cleanup can take longer). SSE
non-2xx POST bodies are discarded instead of copied into errors. These controls
are not a total memory bound: the network stack may allocate a chunk before it is
checked, and JSON parsing, schema compilation and concurrent connections also
consume memory. A tool may already have executed before a response is rejected
or a connection is lost; reconcile effects before retrying.

Because the SDK currently replaces
its output-schema and task-support metadata cache on each `listTools` page,
the Gateway refuses a paginated registry containing an allowed tool with either
an output schema or task-support metadata. Single-page registries retain the
SDK's existing behavior. This is a compatibility restriction, not full paginated
MCP support; adapt the upstream or use a single page until metadata handling is
implemented without weakening checks.

This responds only to notifications actually received and transport closures
observed. A server can change silently or between dispatch and notification;
requests already sent may have caused side effects. The Gateway does not compare
schema hashes, poll for silent changes, cancel or roll back in-flight operations,
or remove stale ToolCards already persisted elsewhere (including the proxy's
SQLite database). Direct calls through a stale Gateway are blocked, but stale
metadata may still be visible in other local views. The process-level `/health`
endpoint must not be used as readiness or authorization evidence.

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
