# MCP-NX: fourth-mode MCP tool layer (Domain VIII)

Added 2026-12-07 by the thread "Build fourth-mode MCP-NX tool layer". Code: `crates/nexus-proxy/src/mcp_nx/`.
Tests: `crates/nexus-proxy/tests/fourth_mode_mcp_nx_caps.rs` (in the FM-V evidence `TEST_FILES`).

## 1. Overview

Domain VIII of the [fourth-mode encyclopedia](../track2/fourth-mode-500-plus-capabilities-encyclopedia.md) describes
"MCP-NX": a tool layer that keeps large tool payloads out of the prompt, refuses tools that change under you, stops
untrusted tool output from steering privileged calls, and can undo what tools did. Before this work, two of its 1,117
ids were verified. MCP-NX is an **opt-in library** inside `nexus-proxy`. Nothing is wired into the default request
path: `/nexus/tools/execute`, the cache, the verifier and every route behave as before. Callers use the types directly.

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
| Destructive call without a person | HMAC-signed one-shot approval cards bound to exact args | OWASP LLM08, CWE-294 |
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

Run the tests: `cargo test -p nexus-proxy --test fourth_mode_mcp_nx_caps -- --test-threads=1`.

## 5. Dependencies

No new third-party crates. `nexus-proxy` now names existing workspace pins directly: `ring =0.17.14` (Ed25519,
HMAC), `rusqlite 0.43.0` bundled SQLite 3.54.1 (ledger), `libc =0.2.191` (Unix process-group kill). All three were
already in `Cargo.lock`; see `docs/SECURITY-LOG.md` (2026-12-07 MCP-NX entry) for the CVE check.

## 6. Limitations and known risks

- Library only: no HTTP route or gateway wiring yet. Wiring the gate into `/nexus/tools/execute` would change default
  behaviour and needs its own decision.
- Not built: shared-memory / Arrow transport, WASI micro-tools (CAP-296/297, 1328/1329), desktop tool cards (292,
  1330), speculative prefetch from the tool-intent head (295), Sentinel-slice wake on resource updates (313),
  tool-competence calibration (310), browser broker (306), workflow recorder (320).
- CAP-291 (FailureMemory) blocks repeats but returns a generic message, not a corrective hint: left unticked.
- CAP-314: Unix uses a real process group; Windows falls back to `taskkill /T` (no Job Object) and stays unticked
  until FM-PC-VIII-2.
- Profile rows for telemetry, hardware keys, canary, power and uncertainty (CAP-1363..1399) and the grid rows
  CAP-8861..9860 are not built.
- Ed25519 is not post-quantum; receipts are audit evidence, not long-term secrets.

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `pin check: ... is not pinned` | the operator never approved the tool; call `PinStore::pin` after review |
| `pin check: ... changed since it was pinned` | the server changed description or schema; review, then re-pin |
| `lazy check: schema of X was not expanded this turn` | call `LazyExpansion::expand` for the chosen tool before the call |
| `taint check: ...` | untrusted output is in context; get the person's confirmation, or do not pipe tainted artifacts into privileged tools |
| `admission_token_not_configured` (503) | set a bearer token in `AdmissionPolicy`; MCP-NX never runs unauthenticated |

## 8. Test evidence

FM-V run folder: see `docs/features/fourth-mode-verification.md` (the Domain VIII line) and
`docs/track2/fourth-mode-cap-evidence.json`. PC checks: FM-PC-VIII-1..3 in `docs/qa/single-pc-pass-2026-12.md`.
