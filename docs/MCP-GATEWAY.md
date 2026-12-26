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

### Servers behind a wall (since 2026-12-26)

A `stdio` entry may carry `contain`, which starts the server in Docker, Podman or Bubblewrap instead of directly on this
computer, without network and without folders unless you name them:

```bash
export NEXUS_MCP_SERVERS='[{"name":"filesystem","options":{"type":"stdio","command":"node","args":["/opt/mcp/filesystem-server.js"],
  "contain":{"with":"docker","image":"node:22-alpine","folders":[{"path":"/opt/mcp"}]}}}]'
export NEXUS_MCP_REQUIRE_CONTAINMENT=true   # optional: refuse to start while any stdio server has no wall
```

A wrong setting, a missing program or a missing image stops the server; it never starts without its wall instead. `GET
/v1/tools` says `runs_in` (`host`, `container`, `vm`, `remote`) for every tool. Every key and the threat model:
[features/contained-mcp-servers.md](features/contained-mcp-servers.md).

### Owner approvals ("ask the owner", backend idea 11, since 2026-11-24)

Any allowed tool can wait for the owner instead of running at once (read-only tools too since 2026-12-22, for
example one that reads private files):

```bash
export NEXUS_MCP_APPROVAL_TOOLS='filesystem:write_file'     # allowed tools, any risk level
export NEXUS_MCP_APPROVER_TOKEN='<another-at-least-32-byte-secret>'  # must differ from NEXUS_MCP_GATEWAY_TOKEN
```

A call to a listed tool is not run: the Gateway answers **202** `{"approval":{"id":"<32 hex>","status":"pending","expires_at":<ms>}}`.
The owner's app lists pending approvals with `GET /v1/approvals` and decides with
`POST /v1/approvals/decide {"id","decision":"approve"|"decline"}`, both with `Authorization: Bearer <approver token>`
(the Gateway token is refused there, so the caller cannot approve its own calls). The caller then sends the same
call again with `"approval_id"`; it runs once, only if server, tool and arguments match the approved ones exactly
(SHA-256 over canonical JSON). A mismatched, declined, expired (5 minutes) or used id gets **403**. The id is spent
on its first use even when the arguments do not match, so a corrected resend needs a new approval. At most 16
approvals wait at once (503 beyond). Pending approvals are in memory and are lost when the Gateway restarts.
Setting `NEXUS_MCP_APPROVER_TOKEN` without `NEXUS_MCP_APPROVAL_TOOLS`, listing a tool that is not allowed or
listing one twice, or a short or reused approver token stops the Gateway at start.

Start the Gateway first, then start the proxy with the same token and policy:

```bash
npm run start --workspace @nexus-engine/mcp-gateway
# in the proxy service environment:
export NEXUS_MCP_GATEWAY_URL='http://127.0.0.1:11437'
# NEXUS_MCP_GATEWAY_TOKEN and NEXUS_MCP_TOOL_POLICIES are shared above
cargo run --release -p nexus-proxy
```

The Gateway defaults to `127.0.0.1:11437` (it was 11436 until 2026-11-24, which
clashed with the native runtime's default; set `NEXUS_MCP_GATEWAY_PORT=11436` to
keep the old port), exposes an unauthenticated minimal `GET /health`
(`{"status":"ok","service":"nexus-mcp-gateway","version":"0.1.0","api_version":1}`:
no servers, tools or paths), and requires Bearer authentication for tool
discovery and calls. `node dist/host/service.js --version` prints
`nexus-mcp-gateway <version>` and exits without reading any configuration. The Gateway token authenticates the proxy-to-Gateway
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

## HTTP call admission

For authenticated `POST /v1/tools/call`, the Gateway reserves one of 64 shared
slots **before** reading the body and holds it through tool execution. Excess
calls receive HTTP 503; an upload has an absolute 10-second body-read deadline
(HTTP 408), even if bytes continue to arrive. Bodies over 256 KiB receive 413.
Rejected incomplete uploads close the HTTP connection rather than draining or
reusing it. Malformed, disconnected, timed-out and failed calls release their
slot. Socket-level tests cover partial uploads, trickling, disconnect and retry,
including a real local stdio MCP tool.

These bounds apply to admitted call requests, not the total number of TCP
connections, incomplete headers, other endpoints, response allocations, or
upstream work that ignores cancellation. Timers depend on the Node event loop;
the read deadline is not a whole-call deadline and cannot undo a dispatched
side effect. Restrict access to the loopback service and apply external resource
controls as appropriate.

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
(`ready`, `connecting`, `not_connected`, `tool_list_changed`,
`connection_closed`, `schema_drift`, or `schema_check_failed`) without exposing
connection options or schemas.
If a server sends the MCP `notifications/tools/list_changed` notification, or
its transport closes, the Gateway withdraws that server's in-memory tools and
validators and refuses subsequent calls to it. Authenticated `GET /v1/tools`
returns 503 while any configured server is unavailable rather than advertising a
partial registry. Other unaffected servers can still accept direct calls. Review
the changed upstream tools and operator allow-list/policies before restarting the
Gateway and proxy to rediscover. Optional operator-provided schema pins can enforce
reviewed input schemas at startup as described below; there is no automatic reapproval.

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
non-2xx POST bodies are discarded instead of copied into errors. Each SSE
transport also allows at most 64 network POSTs awaiting response headers, with
a separate 25-second header deadline per HTTP fetch. This prevents indefinitely
hanging transport POSTs from accumulating after JSON-RPC timeouts. SDK
cancellation messages share those slots and may fail when capacity is exhausted;
the client does not queue them. Embedded pool users can tighten (not relax) the
limits using `sseMaxPendingPosts` and `ssePostHeaderTimeoutMs`. Same-origin
redirects remain controlled by the SDK; the header deadline applies separately
to each fetch in a redirect chain, not to the whole chain or body.

These controls are not a total memory or connection bound: the network stack may
allocate a chunk before it is checked, and JSON parsing, schema compilation,
response bodies and concurrent connections also consume memory. Timers depend on
the Node event loop. Aborting a client POST does not guarantee upstream
cancellation. A tool may already have executed before a timeout, response
rejection or connection loss; reconcile effects before retrying.

Because the SDK currently replaces
its output-schema and task-support metadata cache on each `listTools` page,
the Gateway refuses a paginated registry containing an allowed tool with either
an output schema or task-support metadata. Single-page registries retain the
SDK's existing behavior. This is a compatibility restriction, not full paginated
MCP support; adapt the upstream or use a single page until metadata handling is
implemented without weakening checks.

Notifications and transport closures are handled only when observed. If optional
pins are configured, the Gateway also performs the pre-dispatch checks described
below; without pins there is no silent-drift check. The Gateway does not cancel
or roll back in-flight operations, or remove stale ToolCards already persisted
elsewhere (including the proxy's SQLite database). Direct calls through a stale
Gateway are blocked, but stale metadata may still be visible in other local views.
The process-level `/health` endpoint must not be used as readiness or authorization evidence.

For library users who inject a `SqliteStore` into `McpHostPool`, each discovered
server batch and its FTS rows are upserted in one SQLite transaction before the
in-memory registry is published. Direct registration also validates its whole
batch before persistence or registry mutation. This provides atomicity for that
store operation only; it does not delete old cards, establish ownership or
invalidate cards on drift. The standalone Gateway service does not attach this
store, and the proxy persists its own copy separately.

**Proxy startup sync:** Rust source now validates the complete, unique registry
against the configured policies before attempting a single SQLite transaction
for all ToolCards and trigger-maintained FTS rows. Unit tests are included but
have not been compiled or run in this environment; an extracted-SQL SQLite test
covers rollback, not the Rust transaction or cross-process sync. A Cargo and
live proxy-to-Gateway run are still required. This does not establish ownership
or remove unlisted/stale cards, and Gateway readiness and call-time validation
do not make stale proxy-side routing metadata disappear. Keep the Gateway trusted
and the proxy database protected.

## Optional operator-approved input-schema pins

Set `NEXUS_MCP_TOOL_SCHEMA_SHA256` to a JSON object mapping **every** exact
allowed `server:tool` ID to a lowercase SHA-256 digest. When configured, the
Gateway compares all discovered `full_schema_json` input schemas to the supplied
pins after discovery and before listening. A missing, extra, malformed or
mismatched pin stops startup; matching pins do not override the allow-list, risk
policy or schema validator. The setting is optional for backward compatibility:
**without it no operator schema approval is enforced**.

To prepare an initial pin set, run the Gateway only in a trusted, isolated
bootstrap environment and use an authenticated client to save `GET /v1/tools`
to a protected local file. Carefully inspect the *complete* input schemas and
operator-owned side-effect policies before approving them. The following command
only generates candidate pins from that JSON; it does not establish trust:

```bash
umask 077
node packages/mcp-gateway/dist/host/schema-pins-cli.js < reviewed-registry.json > candidate-pins.json
# After independent review, protect/store the approved map and inject it on startup:
export NEXUS_MCP_TOOL_SCHEMA_SHA256="$(cat approved-pins.json)"
```

Keep the registry and approval map protected: schemas and metadata may contain
sensitive information. Do not copy a newly generated set into approval merely
because a mismatch occurred. Investigate the upstream change, review the new
schema and risk, explicitly approve a new complete map, then restart the Gateway
and proxy. Commands launched as MCP servers themselves are trusted operator
configuration and may execute during bootstrap.

Fingerprint algorithm **v1** is SHA-256 over the UTF-8 compact JSON encoding of
the parsed input schema, with object keys recursively sorted by JavaScript's
UTF-16 ordering and arrays left in original order. It uses JavaScript JSON number
serialization, limits a schema to 64 KiB and 64 nested levels, and rejects
non-finite numbers. This is not RFC 8785; even semantically equivalent array
reordering changes the hash. Use the included utility rather than a generic JSON
hasher. Pins cover only the compiled ToolCard's input schema, not descriptions,
output schemas, tool implementation, server identity/version, deployment files,
or operator risk grants. Hashes do not authenticate upstream behavior.

When pins are configured, before each live tool call the Gateway also re-lists
the server's full registry within the discovery page, size and time limits, and
compares exact allowed names plus input schemas, output schemas and task-support
metadata against its startup snapshot. The same 64 KiB and 64-level fingerprint
limits also apply to each observed output schema. Output and task metadata are
compared to the snapshot, **not** independently operator-pinned or approved by these hashes.
Unallowed tools still count toward discovery bounds and duplicate-name checks,
but their schemas are not compared. A detected difference or failed check
withdraws the server registry and makes readiness fail; review the upstream and
restart rather than automatically reapproving. Overlapping calls share one check,
while each caller's cancellation and timeout are enforced independently. The
check adds at least one upstream round trip (more for paginated registries) and
shares the call's timeout budget; a cancelled caller cannot cancel a shared check.

This is an observed, pre-dispatch check, not continuous monitoring or an atomic
binding between list and execution. A malicious or inconsistent server can lie
about its schemas or change them after a check, including while concurrent calls
are dispatching; implementation and authorization changes can go undetected.
Existing in-flight calls are not rolled back, and persisted proxy cards are not
reapproved or removed automatically. This is not isolation or a production-readiness
claim.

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
