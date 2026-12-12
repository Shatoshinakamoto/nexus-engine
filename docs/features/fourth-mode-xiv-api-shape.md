# Fourth mode Domain XIV: API-shape columns 1, 13 and 23

Added 2026-12-12. Code: [`crates/nexus-runtime/src/xiv_api_shape.rs`](../../crates/nexus-runtime/src/xiv_api_shape.rs) (also compiled
into `nexus-proxy` by `#[path]`), route tables [`xiv_schemas.rs`](../../crates/nexus-runtime/src/xiv_schemas.rs) (runtime) and
[`xiv_proxy_schemas.rs`](../../crates/nexus-proxy/src/xiv_proxy_schemas.rs) (proxy).

## 1. Overview
Three of the 25 quality columns of the Domain XIV grid (`CAP-14861`..`CAP-16860`) describe the *shape* of the developer API, not one
handler: canonical request validation (column 1), streamed progress (column 13) and compatibility with existing client SDKs (column 23).
They are now one opt-in layer on every grid route of the runtime (66 routes) and the proxy (12 routes). Without the opt-ins requests
pass through untouched.

## 2. How it works
```mermaid
flowchart LR
  C[client] --> K[compat_middleware<br/>column 23] --> G[management guard] --> S[api_shape_middleware<br/>columns 1 + 13] --> L[xiv_layer<br/>other columns] --> H[handler]
  W[GET /v1/nexus/layer/ws] -. each frame .-> K
```
- **Column 1, schema.** Each route is registered with the serde request type its handler extracts. A small recording deserializer
  (`trace_schema`) drives that type's `Deserialize` impl and writes down the JSON shape it asks for (field names after `rename`,
  integer/number/string/bool, arrays, maps, options, enums). Objects are closed (`additionalProperties: false`). Types that only decide
  at run time (flattened structs, internally tagged enums, untyped oracle bodies) get small mirror structs in the route table, and the
  real type still does the final check. With `x-nexus-schema: strict` (or `NEXUS_XIV_SCHEMA_ALWAYS=1`) the body is refused before the
  handler when it nests deeper than 16 (`schema_too_deep`, byte scan, no recursion), has a field the route does not declare
  (`schema_unknown_field` + JSON pointer), has a wrong type (`schema_type`), misses a required field (`schema_required`) or is refused
  by the handler's own type (`schema_mismatch`). GET routes refuse unknown query keys (`schema_unknown_query`) and malformed declared
  values. Binary routes use their own decoder (`latent/exchange`: the NXLP v2 decoder; `airlock/ingest`: non-empty). Every route is
  published as OpenAPI 3.1 at `GET /v1/nexus/layer/openapi.json` with an example the handler type accepts.
- **Column 13, progress.** `x-nexus-progress: 1` answers as `text/event-stream`: `progress` events with a stage bitmap (accepted,
  dispatched, running heartbeat, answered, body complete, patch, epistemic, sealed = 0xFF), `chunk` events relaying a streamed answer
  live, `patch` (RFC 6902 from the previous answer of the same route + query + tenant to this one), `epistemic` (confidence /
  uncertainty / calibration fields found in the answer, `score` null when there are none), `result` and `done`.
  `x-nexus-progress-interval-ms` (10..5000, default 250) sets the heartbeat. `GET /v1/nexus/layer/ws` multiplexes calls on one
  WebSocket: each frame `{"id","method","path","body","headers"}` is dispatched through the whole router with progress on, and every
  event returns as `{"id","event","data"}`, interleaved across calls.
- **Column 23, SDK compatibility.** Detected from the headers SDKs send (`x-stainless-*`, `OpenAI-Organization`/`-Project`,
  `api-key`/`x-api-key`, `MCP-Protocol-Version`, `Mcp-Session-Id`, `ollama-*` user agents) or named with `x-nexus-compat`.
  `x-request-id` is honoured or generated and echoed; OpenAI answers carry `openai-processing-ms`, `openai-version` and
  `x-ratelimit-remaining-requests` (from the budget column); the OpenAI organisation/project select the tenant/workspace namespace;
  MCP revisions 2024-11-05, 2025-03-26, 2025-06-18 and 2025-11-25 are accepted and echoed (others: 400); errors are rewritten to
  `{"error":{"message","type","param","code"}}` (OpenAI), `{"error":"..."}` (Ollama) or a JSON-RPC 2.0 error (MCP).

## 3. How it is secure
- Input validation by allow-list before any handler work (OWASP ASVS V5.1, CWE-20, CWE-1284); depth limit by byte scan (CWE-674).
- No new authority: schema/progress run inside the management guard; the compatibility layer only maps `x-api-key`/`api-key` to the
  one bearer form the guard compares in constant time, only when no `Authorization` was sent, and removes the source header (CWE-532).
- WebSocket frames reuse the upgrade's credential (a frame cannot set `authorization` or client-signature headers), may only name
  `/v1/nexus/*` paths outside `/v1/nexus/layer/` without dot segments (CWE-22, no recursion), at most 16 calls in flight and 1 MiB per
  frame (CWE-400, CWE-770). A closed socket or SSE client aborts its handler tasks.
- Bounded buffers: 16 MiB per answer, 256 remembered patch bases. Header values are charset/length checked (CWE-113). serde error text
  is not echoed (it can quote input); only line/column.
- NIST SP 800-53 SI-10 (input validation), SC-5 (resource limits), AC-3 (unchanged access decisions). Formal compliance needs assessment.

## 4. How to use it
```bash
curl -s -H "authorization: Bearer $TOKEN" http://127.0.0.1:11436/v1/nexus/layer/openapi.json | jq '.paths | keys | length'
curl -s -H "authorization: Bearer $TOKEN" -H 'x-nexus-schema: strict' -H 'content-type: application/json' \
  -d '{"carve_id":"x","bogus":1}' http://127.0.0.1:11436/v1/nexus/models/carve    # 400 schema_unknown_field, pointer /bogus
curl -N -H "authorization: Bearer $TOKEN" -H 'x-nexus-progress: 1' http://127.0.0.1:11436/v1/nexus/state/commits
curl -s -H "x-api-key: $TOKEN" -H 'x-stainless-lang: python' http://127.0.0.1:11436/v1/nexus/state/commits -D - -o /dev/null
```
OpenAI Python: `OpenAI(base_url=..., api_key=TOKEN)` already sends the headers column 23 recognises.

## 5. Dependencies
No new crate. `tower 0.5.3` (feature `util`, `ServiceExt::oneshot`) added to `nexus-proxy` (already in Cargo.lock via the runtime);
`tokio-tungstenite =0.24.0` added to `nexus-proxy` dev-dependencies (test only, same pin as the runtime tests; OSV checked 2026-12-08).

## 6. Limitations and known risks
- Strict mode refuses field aliases that serde accepts but does not list (none are used by grid routes today).
- `sweeps/{id}/import-checkpoint` in strict mode needs the wrapped form `{"bundle": ...}`.
- `verify/proof` strict mirrors cover the ten oracles the handler runs; listed but unimplemented oracles are refused.
- The progress `epistemic` event reports what the answer contains; most grid answers carry no confidence field, so `score` is null.
- Progress events of a stream cannot change the HTTP status (always 200); the call's status is in `result.status`.

## 7. Troubleshooting
- `400 schema_unregistered_route`: strict was requested on a route with no published schema (fail closed).
- `415 schema_content_type`: send `content-type: application/json`.
- `ws_too_many_inflight`: wait for a `done` frame before sending the 17th call.

## 8. Test evidence
Tests `xiv_api_shape_*` in `crates/nexus-runtime/tests/fourth_mode_xiv_layer.rs` and `xiv_proxy_api_shape_*` in
`crates/nexus-proxy/tests/fourth_mode_xiv_proxy_layer.rs`; unit tests in `xiv_api_shape.rs` / `xiv_schemas.rs`.
Run [`HistoryTest/runs/2026-12-12_140615Z_fourth-mode-caps_4930d06`](../../HistoryTest/runs/2026-12-12_140615Z_fourth-mode-caps_4930d06) (24/24 runtime, 21/21 proxy, router_builds 1/1): +234 ids (columns 1, 13, 23 on 78 routes).
