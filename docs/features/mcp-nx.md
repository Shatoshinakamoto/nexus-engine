# MCP-NX: fourth-mode MCP tool layer (Domain VIII)

Added 2026-12-07 by the thread "Build fourth-mode MCP-NX tool layer". Code: `crates/nexus-proxy/src/mcp_nx/`.
Tests: `crates/nexus-proxy/tests/fourth_mode_mcp_nx_caps.rs`, `fourth_mode_mcp_nx_more_caps.rs` (batch 2, 2026-12-08)
and `fourth_mode_mcp_nx_profiles.rs` (profile rows), all in the FM-V evidence `TEST_FILES`. Desktop side:
`claude-ui/src/shared/tool-cards.ts`, `claude-ui/src/shared/macros.ts`, Tools and Workflows › Macros views.

## 1. Overview

Domain VIII of the [fourth-mode encyclopedia](../track2/fourth-mode-500-plus-capabilities-encyclopedia.md) describes
"MCP-NX": a tool layer that keeps large tool payloads out of the prompt, refuses tools that change under you, stops
untrusted tool output from steering privileged calls, and can undo what tools did. Before this work, two of its 1,117
ids were verified. MCP-NX is an **opt-in library** inside `nexus-proxy`. By default nothing changes on the request path:
`/nexus/tools/execute`, the cache, the verifier and every route behave as before. Callers use the types directly. Two
switches bring parts of it onto `/nexus/tools/execute`: `NEXUS_MCP_NX_EXEC=1` (the approval gate for tools that write
or destroy, plus the management gate; it also covers workflow steps, see
[section 10](#10-approval-gate-for-tools-that-write-nexus_mcp_nx_exec1)) and `NEXUS_GUARDRAIL=1` (budgets per session and
an audit log, [agent-guardrail.md](agent-guardrail.md)).

## 2. How it works

```mermaid
flowchart LR
  M[model tool call] --> G{gate::check}
  G -->|1 resolve| R[catalog::ToolRegistry server:tool]
  G -->|2 allow| A[catalog::AllowPolicy]
  G -->|3 expanded?| L[catalog::LazyExpansion]
  G -->|4 pin| P[pinning::PinStore]
  G -->|5 handles + $ref| B[pipe::PipeBroker]
  G -->|6 schema depth 16| V[verifier::Verifier]
  G -->|7 taint| T[pipe::TaintGuard]
  G --> X[approval::ApprovalGate] --> E[tool runs: proc / saga / governor]
  E --> O[output -> PipeBroker art_hash12 -> quarantine_wrap / OutputDiffer / ledger]
```

| Module | What it does | CAP ids |
|---|---|---|
| `frame` | `nexus-binary-v1` frames: magic, kind, taint flag, SHA-256 over header+payload; decode borrows the payload (no copy); MCP capability negotiation with JSON fallback | 281, 1323-1327 |
| `pipe` | `art_<hash12>` content-addressed artifacts; `{"$ref": "art_..#jsonpath:$.items"}` / `#bytes:a-b` resolution; DATA_UNTRUSTED quarantine wrapping; taint guard | 299, 302, 374 |
| `catalog` | MCP / OpenAI / Ollama / native adapters to one `ToolSpec` + nexus-store `ToolCard`; `server:tool` namespacing and aliases; phase-1 cards / phase-2 schema expansion; fail-closed allow-list; paginated discovery committed in one transaction | 283, 286, 303, 312, 316 |
| `pinning` | canonical SHA-256 fingerprint of name+description+schema; unpinned or drifted tools refused | 284 |
| `governor` | per-tool + per-server token buckets allocated only after registry lookup; circuit breaker (failure rate, p95); stdio worker supervisor with atomic registry swap | 298, 304 |
| `units` | `x-nexus-unit` (ns..h, B..GiB, line_0/1_indexed) conversion and dimension checks | 318 |
| `schema_infer` | output schema inference, versions, pins, jsonpath key checks with suggestions | 319 |
| `elicit` | choice card instead of guessing a required write argument (missing, or candidate entropy high) | 311 |
| `saga` | `confine` root guard; inverse-tool sagas; copy-on-write overlay with unified-diff preview; all-or-nothing batches | 293, 294, 301, 317 |
| `proc` | sanitized child env; process-group kill on timeout; streaming output into `art_stream_<id>` with sentinel abort | 287, 300 (314 Unix only) |
| `sse` | pre-parser SSE event byte cap (2 MiB) and pending-POST limiter (64) | 288 |
| `admission` | loopback bind, loopback Host, Origin allow-list, required constant-time bearer token, JSON content type and length cap; axum middleware | 315 |
| `audit` | line diff + test-aware output deltas; JSON-pointer redaction + output scrubbing; SQLite ledger (p50/p95, cache hits, compression); sealed record/replay bundles | 305, 307, 308, 309 |
| `approval` | readonly runs + cacheable, write per policy, destructive halts with an HMAC-SHA256 approval card (exact args, expiry, one shot) | 289 |
| `gate` | deterministic pre-execution gate (fixed order, named stages) | 1331-1335 |
| `receipts` | Ed25519 receipts for artifacts, routing, pins, validation verdicts, pipes | 1339-1343 |
| `savepoint` | sealed savepoints of artifacts, tools and pins; atomic write; restore | 1355-1357, 1359 |
| `failure_gate` | repeat-failure blocker keyed by canonical args; returns a corrective hint (error class, scrubbed last error, advice) instead of a generic refusal | 291 |
| `prefetch` | when the intent head gives a readonly tool >= 0.9 and the path argument is complete, reads it ahead into a capped cache; the real call gets the bytes only if size and mtime are unchanged | 295 |
| `wasi_tool` | in-process WASI micro-tools on wasmi (fuel, memory, output, input and module caps; grant-gated clock / random / named blobs); model-written tool proposals compiled, run against fixtures, and mounted only through an approval card (`POST /v1/nexus/mcp/wasi/synthesize` compiles and tests a proposal and answers with `approval_id` and `summary`, never with the signed card; no route mounts the tool); session snapshot / restore | 296, 297, 1328/1329, 1336/1337, 1344/1345, 1352/1353, 1360/1361 |
| `competence` | competence tag per tool fingerprint; slices use a tool natively, mount a signed `.nxskill` adapter, or hide it; calibration report | 310 |
| `resource_sync` | `resources/subscribe` per dependency, cache invalidation and task wake on `notifications/resources/updated` and `prompts/list_changed`, unsubscribe when the last task ends (SQLite) | 313 |
| `proc` + `job_windows` | process-tree kill: Unix process group; Windows Job Object with `KILL_ON_JOB_CLOSE`, child created suspended and resumed only after it is in the job | 314 |
| `browser` | ephemeral-profile Chromium (0700 temp dir, DevTools over a pipe, no remote port), loopback egress proxy with domain allow-list and private-IP / rebinding refusal, DOM actions with selector escaping. NTI-10 (2026-12-12): tabs (at most 8), back, settle wait, an isolated world for compile-time page functions, a write gate (non-GET requests paused in the browser, and WebSocket connections stopped at a second proxy port, unless the current action was approved), pop-ups and shared workers switched off, no WebRTC UDP past the proxy, downloads refused or stored under the browser's random id | 306 |
| `browser_agent` | NTI-10 browser agent on the broker: numbered page state, one model action per step, budgets, signed one-use approvals for form posts, log-ins, purchases, downloads, password typing and page-script writes; see [browser-agent.md](browser-agent.md) | — |
| `validator_store` | validator schema set in SQLite (WAL, `synchronous=FULL`); batches applied under a SAVEPOINT, rolled back as a whole; crash-safe reopen | 1358 |
| `cards` | server side of the desktop tool cards: stage the result, choose the card kind, emit the card frame | 292, 1330, 1338, 1346, 1354, 1362 |
| `macros` | workflow recorder: gated, successful calls become a sealed, parameterized `nxmacro/1` DAG; replay re-gates every step and refuses drifted tools; same format as the desktop recorder | 320 |
| `telemetry` | live metrics from every topic to a host sink (the runtime's 60 Hz telemetry bus and SSE stream) | 1363-1370 |

Profile rows: tenant isolation (1371-1378, runtime `tenancy.rs`), canary + fallback (1379-1386, runtime
`CanaryGuard`), power-budget scaling (1387-1394, runtime `power_budget.rs`) and divergence scoring (1395-1399, runtime
`uncertainty.rs`) apply the shared runtime modules to real MCP-NX operations in `fourth_mode_mcp_nx_profiles.rs`.

### Deep grid (CAP-8861..9860)

`crates/nexus-proxy/tests/fourth_mode_mcp_nx_deep_grid.rs` implements the runtime's `DeepEngine` trait for five MCP-NX
engines (one per deep topic), each in eight distinct configurations (copies #1..#8). Every input byte drives the
topic's real operation: frame encode/decode (transport), score + lazy expand (router), pin check + Verifier
(pins/validator), stage + `$ref` jsonpath resolve (pipe), and a fixture-verified synthesized wasmi micro-tool
(WASI). The result also drives an 8-float recurrent state through an 8 x 8 weight matrix, which the ternary, SSM,
canary and quarantine columns act on. Ids: `8861 + topic*200 + (copy-1)*25 + column`. One test per (topic, column)
checks all eight copies and asserts each id. Each byte's result is emitted as one 4-letter text token (the text the
model would see), which the Airlock-interception and 512-D anchor columns read. 24 harness columns x 5 topics x 8
copies = 960 ids; the WebGPU column is PC-only.

### NEXUS Desktop

- **Tool cards (CAP-292).** Tools › Run shows results as a side-by-side diff, a sortable table, a flamegraph or a
  clickable task DAG (`claude-ui/src/components/ToolCards.tsx`); `nexus-binary-v1` frames are decoded and
  SHA-256-checked in the browser. Card actions (sort, open task, copy, commit/discard overlay) are allow-listed.
- **Workflow macros (CAP-320).** Turn on *Record into a macro* in Tools › Run. In Workflows › Macros, *Save recording
  as macro* (name, `name=value` parameter lines) seals the recording; values you copied from one result into the next
  tool become `step:` links. Each macro shows its graph, a parameter form and **Run**, which re-checks every tool's
  pin against the current tool list and runs each step through `toolsExecute` (native confirm for privileged tools
  plus the proxy's policy). Macros can be imported and exported as JSON and open in the Rust recorder too.

Bounded memory and worst-case latency for frames, router/registry, pins, validator and pipes are covered by
CAP-1347..1351. CAP-282 (router) and CAP-285 (Rust validator) were already built in nexus-store / nexus-proxy and are
now verified by contract tests.

## 3. How it is secure

Threat model: tool servers, tool output, model-written arguments, local web pages and other local processes are
untrusted. Assets: the user's files and credentials, remote accounts reached by tools, the model's context.

| Threat | Control | Standard |
|---|---|---|
| Prompt injection in tool output steers a privileged call | quarantine markers the output cannot close, zero-width stripping, taint guard on context and on piped arguments | OWASP LLM01, CWE-74, NIST AC-3 |
| Tool description / schema changed mid-session ("rug pull") | SHA-256 pins, fail closed | CWE-345, NIST SI-7 |
| Unknown or unapproved tools | `server:tool` allow-list, deny by default, no wildcards | NIST AC-3, AC-6 |
| Destructive call without a person | HMAC-signed one-shot approval cards bound to exact args. In the proxy's approval gate the card stays in the proxy, and only the holder of a separate approver token can release it; without such a token the call is refused | OWASP LLM08, CWE-294, CWE-862, NIST AC-5 |
| Malformed / oversized args, ReDoS | depth-16 Verifier, `regex` (linear time), unit checks | CWE-20, CWE-1333, CWE-1284 |
| Path traversal, symlink escape | `confine` canonicalises ancestors and target | CWE-22, CWE-59 |
| Secret leakage to children / logs | env_clear + allow-list, injection vars refused; pointer redaction and output scrubbing | CWE-526, CWE-532, NIST AU-9 |
| DoS: floods, giant SSE lines, runaway children | token buckets after lookup, breaker, SSE byte cap, pending-POST cap, process-group kill, caps everywhere | CWE-400, CWE-770, NIST SC-5 |
| Local web page / DNS rebinding calls the tool endpoint | loopback Host, Origin allow-list, required bearer token (constant time) | CWE-352, CWE-350, CWE-306, CWE-208 |
| Tampered frames, bundles, savepoints, receipts | SHA-256 seals; Ed25519 (ring) receipts | CWE-345, CWE-347, NIST AU-10 |
| Half-applied multi-file changes | overlay + temp-file rename, backups restored on failure | CWE-367 |

Writing code to these controls does not by itself make a system compliant with any standard; that needs assessment.

## 4. How to use it

```rust
use nexus_proxy::mcp_nx::{catalog::*, pinning::PinStore, pipe::*, gate};
let mut reg = ToolRegistry::new();
reg.register(ToolSpec::from_mcp("fs", &tool_json)?)?;          // from tools/list
let allow = AllowPolicy::new(&["fs"], &["fs:read_file"])?;
let mut pins = PinStore::new(); pins.pin(reg.get("fs:read_file").unwrap())?; // operator approval
let mut lazy = LazyExpansion::new();
let cards = lazy.show_cards(&reg, &routed_ids);                 // phase 1 into the prompt
let schema = lazy.expand(&reg, "fs:read_file")?;                // phase 2 for the chosen tool
let mut broker = PipeBroker::new();
let h = broker.stage("db:query", output_bytes, /*untrusted*/ false)?;
let ctx = gate::GateCtx { registry: &reg, allow: &allow, lazy: &lazy, pins: &pins, broker: &broker, taint: &TaintGuard::new() };
let ok = gate::check(&ctx, &gate::ToolCall { name: "db:insert".into(),
    args: serde_json::json!({"rows": {"$ref": format!("{h}#jsonpath:$.items")}}), binary_handles: vec![] })?;
```

Workflow macro (Rust):

```rust
use nexus_proxy::mcp_nx::macros::{Recorder, Macro, standard_gate};
let gate_fn = standard_gate(&allow, &lazy, &pins, &taint);
let mut rec = Recorder::new();
let v = gate_fn(&reg, &broker, &call)?;                      // gate-admitted call
rec.record(&v, &call.args, ok, Some(&output_handle))?;      // only successful calls are kept
let m = rec.finish("count_words", &[("file".into(), json!("notes/a.txt"))], &reg)?;
let sealed = m.to_json();                                   // {"macro": ..., "sha256": ...}
let runs = Macro::parse(&bytes)?.run(&params, &reg, &mut broker, &gate_fn, &mut exec)?;
```

Telemetry: `nexus_proxy::mcp_nx::telemetry::set_sink(Some(f))` once in the host; NEXUS hosts pass a function that
calls `nexus_runtime::telemetry_bus::publish`, and the desktop / CLI read `GET /v1/nexus/telemetry/stream?topics=mcp_nx.wasi`.

Run the tests:

```bash
(cd claude-ui && npm ci --ignore-scripts)    # cap292 / cap320 run the desktop tests too
cargo test -p nexus-proxy --test fourth_mode_mcp_nx_caps -- --test-threads=1
cargo test -p nexus-proxy --test fourth_mode_mcp_nx_more_caps -- --test-threads=1
cargo test -p nexus-proxy --test fourth_mode_mcp_nx_profiles -- --test-threads=1
```

## 5. Dependencies

Added 2026-12-08 (OSV.dev querybatch 2026-12-08: no advisories for any of them or their new transitive crates
wasmi_core / wasmi_ir / wasmi_collections, wasmparser 0.228.0, wast 264.0.0, wasm-encoder 0.264.0, bumpalo 3.20.4,
spin 0.9.9, libm 0.2.16, leb128fmt 0.1.0, unicode-width 0.2.3):

| Crate | Pin | Why |
|---|---|---|
| `wasmi` | `=2.0.6` (2026-12-12, fixes a Windows debug miscompile crash, wasmi #2102; OSV clean), default features off, `std` + `validate` + `auto-dispatch` (`portable-dispatch` on Windows); dev profile builds wasmi* at opt-level 3 (needs wasmi >= 2.0.6; Windows PC pass 2026-12-12) | in-process WASI interpreter (no JIT, fuel metering); `auto-dispatch` avoids native stack overflow (CWE-674) |
| `wat` | `=1.264.0` | WAT text to wasm for model-written micro-tools (parser only) |
| `windows-sys` | `=0.61.2` (Windows only, already in `Cargo.lock`) | Job Object API for CAP-314 |
| `nexus-mesh` | workspace | signed `.nxskill` capsule parser and the secret scrubber |
| `nexus-runtime` | workspace path, **dev-dependency only** | shared quality modules for the profile-row tests |

Earlier (2026-12-07): no new third-party crates. `nexus-proxy` now names existing workspace pins directly: `ring =0.17.14` (Ed25519,
HMAC), `rusqlite 0.43.0` bundled SQLite 3.54.1 (ledger), `libc =0.2.191` (Unix process-group kill). All three were
already in `Cargo.lock`; see `docs/SECURITY-LOG.md` (2026-12-07 MCP-NX entry) for the CVE check.

## 6. Limitations and known risks

- Off by default: `/nexus/tools/execute` uses only the approval gate (`NEXUS_MCP_NX_EXEC=1`) and the budget and
  audit gate (`NEXUS_GUARDRAIL=1`, or the first switch). Workflow steps ask the approval gate but do not count in the
  budgets. The other parts have no wiring there. The desktop's tool cards and macros run tools through the existing
  `toolsExecute` path and its policy.
- NEXUS Desktop cannot switch the approval gate on: a proxy that it starts gets no `NEXUS_MCP_NX_EXEC`, also when the
  variable is set for the app itself. So calls held by this gate do not appear in the desktop today. A proxy that you
  start yourself keeps its own approver token, which the desktop does not know; answer its calls through the routes in
  [section 10](#10-approval-gate-for-tools-that-write-nexus_mcp_nx_exec1).
- The gate keeps at most 16 held calls and each for 5 minutes. A 17th call pushes out the oldest one, whose caller then
  has to send it again. Held calls live in memory and are gone when the proxy stops.
- Telemetry reaches the SSE stream only where the host installs the sink (the runtime bus); the standalone proxy
  binary has no telemetry route.
- CAP-314 on Windows (Job Object) is compile- and clippy-checked from Linux only; it is tested on the owner's PC
  (FM-PC-VIII-4).
- The browser broker needs a local Chromium; the test runs it with `--no-sandbox` only when the test process is root
  (cloud containers). **SECURITY-WARNING: INSECURE — DEV ONLY**; normal users keep the Chromium sandbox.
- Desktop macro pins use the card's published purpose as the description, so a proxy that shortens descriptions
  makes Rust-recorded macros show "changed since recorded" in the desktop; re-record there.
- Shared-memory / Arrow transport is not built; frames carry bytes in-process.
- Deep grid: 960 of the 1,000 rows CAP-8861..9860 are verified through the shared deep-grid harness. The WebGPU /
  Vulkan column (40 ids) runs on the owner's PC only under the GPU safety rules and stays open. A deep-grid tick proves
  the harness mechanism on the engine's real MCP-NX operation at unit scale; it does not prove scale.
- Ed25519 is not post-quantum; receipts are audit evidence, not long-term secrets.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `pin check: ... is not pinned` | the operator never approved the tool; call `PinStore::pin` after review |
| `pin check: ... changed since it was pinned` | the server changed description or schema; review, then re-pin |
| `lazy check: schema of X was not expanded this turn` | call `LazyExpansion::expand` for the chosen tool before the call |
| `taint check: ...` | untrusted output is in context; get the person's confirmation, or do not pipe tainted artifacts into privileged tools |
| 403 "no approver token is configured (NEXUS_MCP_NX_APPROVER_TOKEN)" | the approval gate is on, but nobody could approve; set the variable ([section 10](#10-approval-gate-for-tools-that-write-nexus_mcp_nx_exec1)) and start the proxy again. The proxy also says so when it starts |
| 403 "approval invalid, not given yet, expired, used or for a different call" | the call was sent again before the approval, more than 5 minutes later, a second time, or with other arguments; send it without `mcp_nx_approval` and have it approved again |
| `admission_token_not_configured` (503) | set a bearer token in `AdmissionPolicy`; MCP-NX never runs unauthenticated |

## 9. Read-only tool listing route (`GET /v1/nexus/mcp/tools`)

For IDE/ADE clients (P2P-AI-IDE HX-17). Off unless `NEXUS_MCP_NX=1` (404 `mcp_nx_off`). Management gate as `/v1/nexus/db`:
foreign `Origin` -> 403; with `NEXUS_MANAGEMENT_TOKEN` set, a missing or wrong `Authorization: Bearer` / `X-Nexus-Management-Token` -> 401.
Query: `server=<name>` and `class=readonly|write|destructive` (anything else -> 400). Response:
`{count, truncated, read_only: true, tools: [{id, server, name, description, input_schema, class, read_only}]}`, at most 8,192 tools.
Source: the nexus-store tool cards (what `/nexus/tools` also reads). It never executes a tool and never returns embeddings or tags.
Example: `NEXUS_MCP_NX=1 nexus-proxy` then `curl -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" "http://127.0.0.1:11435/v1/nexus/mcp/tools?class=readonly"`.

## 10. Approval gate for tools that write (`NEXUS_MCP_NX_EXEC=1`)

Code: `crates/nexus-proxy/src/mcp_nx/exec_gate.rs`. Off by default. When it is on, the proxy decides by its own record of
the tool's side-effect level, never by a field in the request:

| Level | What happens |
|---|---|
| read only | the call runs |
| write | the call is held until a person approves it |
| destructive | refused, unless `NEXUS_MCP_NX_ALLOW_DESTRUCTIVE=1`; then held like a write |
| unknown | treated as destructive |

The same rules apply to a single call (`POST /nexus/tools/execute`) and to every step of a workflow
(`POST /nexus/workflows/execute`), with and without an MCP gateway, so a workflow with one step is no way around the gate.
The operator's grants (`NEXUS_ALLOW_WRITE_TOOLS`, `NEXUS_ALLOW_DESTRUCTIVE_TOOLS`) are still needed: an approval does not
replace them.

**Who may approve.** Set `NEXUS_MCP_NX_APPROVER_TOKEN` to a separate secret of at least 32 random bytes and give it only to
the person or program that approves, never to an agent. Without it, or when it is the same as `NEXUS_MANAGEMENT_TOKEN`,
every call that writes or deletes is refused with HTTP 403 and nothing waits. Before 2026-12-26 the caller itself got the
signed card in that case and could approve its own call by sending it back.

**What the caller sees.** A held call answers HTTP 202 with `success: false`, `error` and `status`
`"approval_required"`, and the id in `approval_id`. The answer holds neither the signed card nor the arguments. A held
workflow step pauses the run (`status: "paused"`), and the id is in the result of that step.

```bash
# Start (placeholders; keep both tokens in a secrets manager or in files that only you can read).
export NEXUS_MCP_NX_EXEC=1
export NEXUS_MCP_NX_APPROVER_TOKEN="$(openssl rand -hex 32)"
nexus-proxy

# The person's side: read what is held, then answer.
curl -H "Authorization: Bearer $NEXUS_MCP_NX_APPROVER_TOKEN" http://127.0.0.1:11435/v1/nexus/mcp/approvals
curl -H "Authorization: Bearer $NEXUS_MCP_NX_APPROVER_TOKEN" -H "Content-Type: application/json" \
  -d '{"id": "<approval_id>", "decision": "approve"}' http://127.0.0.1:11435/v1/nexus/mcp/approvals/decide
```

`decision` is `approve` or `decline`. After an approval the caller sends exactly the same call again with
`"mcp_nx_approval": {"id": "<approval_id>"}` (in a workflow: on that step, together with the steps after it). The approval
counts once, for that tool with those arguments, and for 5 minutes. A tool that is also set to "Ask me first" at the MCP
gateway can be held a second time there; that approval goes into `approval_id`.

Every decision is added to a hash-chained log in memory, with session, tool and level but without the arguments
(CWE-532, NIST AU-9). With `NEXUS_MANAGEMENT_TOKEN` set, both execute routes need it while the gate is on.

## 8. Test evidence

The approval gate is tested by `crates/nexus-proxy/tests/mcp_nx_exec_route.rs` (both routes, without and with an MCP
gateway) and by the unit tests in `exec_gate.rs`.


FM-V run folder: see `docs/features/fourth-mode-verification.md` (the Domain VIII line) and
`docs/track2/fourth-mode-cap-evidence.json`. PC checks: FM-PC-VIII-1..6 in `docs/qa/single-pc-pass-2026-12.md`.
