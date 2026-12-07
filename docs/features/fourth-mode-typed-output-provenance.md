# Fourth mode Domains IX–X: typed output, compute traps, proof receipts and provenance

Added 2026-12-07 by the thread "Build fourth-mode typed output and provenance" (universal roadmap, fourth mode).
All code is **opt-in**: nothing in the default generate path calls it. Verification follows the FM-V rules in
[fourth-mode-verification.md](./fourth-mode-verification.md).

| File | What it holds |
|---|---|
| [`crates/nexus-runtime/src/fourth_mode_typed_output.rs`](../../crates/nexus-runtime/src/fourth_mode_typed_output.rs) | COPY_SPAN gate, AST copy + rename, anchored edits / unified diffs, ECDSA P-256 signer and proof receipts, output channel multiplexing, output budget governor, citation span verifier, multi-hypothesis table, streaming secret airlock, confidence highlighting, prefix committer, reasoning debugger, uncertainty split |
| [`crates/nexus-runtime/src/fourth_mode_traps.rs`](../../crates/nexus-runtime/src/fourth_mode_traps.rs) | compute traps: hash / encoding, calendar / timezone / ISO duration / cron, regex + glob synthesis, SQL explain-plan, JSON Patch (RFC 6902), constant-time linter, completion trie mask, symbolic derivative + shape checker, counterfactual flip, diagram verifier, Mirostat v2, DRY penalty, seeded latent MCTS, 3-stage trap pipeline |
| [`crates/nexus-runtime/src/fourth_mode_provenance.rs`](../../crates/nexus-runtime/src/fourth_mode_provenance.rs) | contradiction ledger, near-duplicate damper + MMR, supersession index, ablation gate, root-cause walk, constraint sentinel, requirement ledger, chain confidence, entropy quarantine, signed approval broker, quote limiter, calibration ledger, generation bisection, type-state machine, numeric ledger, Markdown hash-chain seal, circular justification finder, declassification gate, provenance zoom, retry breaker, perturbation stability, assumption ledger, model identity header value, OOD guard, dangling-edge pruning, policy kernel |
| [`crates/nexus-runtime/src/fourth_mode_routes.rs`](../../crates/nexus-runtime/src/fourth_mode_routes.rs) | HTTP handlers for custom traps (CAP-542) and the verification oracle (CAP-548) |
| [`crates/nexus-runtime/src/fourth_mode_profiles.rs`](../../crates/nexus-runtime/src/fourth_mode_profiles.rs) | extended-id profiles: 64-byte binary frames, pre-execution gate, signed lineage, 60 FPS telemetry, canary revert |
| [`crates/nexus-airlock/src/lib.rs`](../../crates/nexus-airlock/src/lib.rs) `strip_invisible_controls` | CAP-381: invisible tag / bidi / zero-width characters removed from pass-through tool output |
| Tests: [`crates/nexus-runtime/tests/fourth_mode_ix_x_contracts.rs`](../../crates/nexus-runtime/tests/fourth_mode_ix_x_contracts.rs) (59), CAP-381 in `crates/nexus-airlock/tests/fourth_mode_cap_contracts.rs`, CAP-363 in `crates/nexus-proxy/tests/fourth_mode_cap_contracts.rs` | |

## 1. Overview

Domain IX is about making model output *checkable*: exact byte pointers instead of retyped text, deterministic
co-processors ("compute traps") for things models get wrong (hashes, dates, regexes, SQL plans, derivatives), and
signed receipts that say which oracle checked what. Domain X is about *honest memory*: keep contradictions, damp
duplicates, notice stale or circular evidence, account for partial completion, calibrate confidence, bisect bad
weight generations, and refuse anything a fixed host policy forbids.

CAP ids verified at contract level by this work (first `///` line of a passing test, archived run):

- Domain IX base: CAP-327, 328, 329, 331, 332, 333, 334, 337, 338, 339, 341, 342, 344, 345, 347, 348, 349, 350, 351,
  353, 354, 356, 357, 359, 360, 361.
- Domain X base: CAP-363, 364, 366, 367, 369, 371, 372, 373, 375, 377, 378, 379, 380, 381, 384, 385, 386, 389, 390,
  391, 392, 393, 394, 397, 398, 400.
- Developer API: CAP-542 (`/v1/nexus/contracts/trap`), CAP-548 (`/v1/nexus/verify/proof`).
- Extended (base × profile), 40 ids: binary frames CAP-1400, 1402, 1403, 1404, 1406, 1477, 1480, 1481, 1483, 1484;
  pre-execution gate CAP-1408, 1410, 1411, 1412, 1414, 1485, 1488, 1489, 1491, 1492; provenance binding CAP-1416,
  1418, 1419, 1420, 1422, 1493, 1496, 1497, 1499, 1500; canary self-healing CAP-1456, 1458, 1459, 1460, 1462, 1533,
  1536, 1537, 1539, 1540.

**Not ticked on purpose** (the title promises a part that is not built): CAP-330 (full type checker), 335/336
(layer skip / ponder in a real model), 340 (600B contrastive decoding), 343 (FIM head), 352 (SIMD/WGPU < 2 µs),
358 (colours in the desktop UI; classifier built), 370, 376 (NLI model), 382, 383, 388 (seal not applied to the real
logs; seal built), 395 (header not sent on every response; header value built), 396 (zero-knowledge disclosure),
399 (formal Hoare proofs). Extended telemetry ids CAP-1440..1446 / 1517..1524 stay open: the 60 FPS publisher is
built and tested but not wired into the desktop app or the CLI. Profiles needing heap / latency bounds, SQLite
WAL < 1 ms, hardware keys, hardware proprioception or fuzzy scoring are not built.

## 2. How it works

```mermaid
flowchart LR
  H[model heads<br/>typed events] -->|P1 encode_frame| F[64-byte aligned frame<br/>header + SHA-256 + CBOR]
  F -->|view_frame / decode_frame| G{P2 PreExecGate<br/>re-derive every claim}
  G -- refused --> X[nothing committed]
  G -- passed --> C[committed log]
  C --> L[P3 lineage digest<br/>inputs + slices + frame<br/>ECDSA P-256 signature]
  C --> T[P6 telemetry SSE ≤ 60/s]
  V[new primitive version] --> K{P8 canary parity}
  K -- any probe differs --> R[keep active version]
  K -- full parity --> P[promote]
```

- **Compute traps** are pure functions with bounded input sizes. `run_trap_pipeline` chains up to three of them,
  passing `$prev` from one stage to the next.
- **Proof receipts** (`ProofReceipt::issue / verify`) sign a canonical, length-prefixed message
  `NEXUS_PROOF_V2 | oracle | verified | artifact | SHA-256(subject) | detail | time` with ECDSA P-256 (`ring`).
  The oracle name must be in `PROOF_ORACLES`.
- **Custom traps** (`POST /v1/nexus/contracts/trap`): a name `[a-z][a-z0-9_]{0,47}`, up to 8 parameters and an
  arithmetic expression over them. The expression is dry-run with all parameters = 1 before it is stored; the
  registry holds at most 256 traps per process. `POST /v1/nexus/contracts/trap/invoke` substitutes numbers
  (|x| ≤ 1e15) and returns the value, the time taken and a signed receipt.
- **Verification oracle** (`POST /v1/nexus/verify/proof`): `oracle` is one of `math_trap`, `regex_verify`,
  `json_patch`, `sqlite_explain`, `hash_trap`, `temporal_trap`, `diagram_verify`, `citation_verify`, `sat_solver`,
  `ast_parse`; the answer carries a receipt signed by a per-process key, readable at `GET /v1/nexus/verify/key`.
- **Airlock (CAP-381)**: pass-through tool text loses U+E0000..E007F tag characters, U+202A..202E and U+2066..2069
  bidi controls, U+200B, U+200E, U+200F, U+061C and U+FEFF. ZWJ / ZWNJ stay (emoji and several scripts need them).
  Intercepted payloads stay byte-exact in the store for forensics.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Forged or edited proofs, approvals, lineage | ECDSA P-256 over length-prefixed canonical messages, trusted key must match | NIST SC-13, AU-10, CWE-347 |
| Hidden instructions in tool output | invisible / bidi character stripping at the airlock | CWE-1007, CVE-2021-42574 class, OWASP LLM01 |
| Secrets leaking in streamed output | `StreamAirlock` holds text until a safe cut (newline outside an open PEM block), max 64 KiB held | CWE-200, CWE-532 |
| Malformed or hostile frames | magic, version, kind, length, 64-byte alignment and payload SHA-256 checked before CBOR decode; 1 MiB cap; fixed Rust types only | CWE-20, CWE-125, CWE-502 |
| Unauthenticated state change / CPU spend | `/v1/nexus/contracts/` and `/v1/nexus/verify/` POSTs are management routes (bearer token) | CWE-306, ASVS V4 |
| Resource exhaustion | bounded inputs everywhere (trap registry 256, 8 params, regex/glob sizes, SQL statement allow-list, MCTS budget, pipeline ≤ 3 stages, retry breaker) | CWE-400, CWE-1333 |
| SQL trap abuse | in-memory SQLite, `SQLITE_DBCONFIG_DEFENSIVE`, triggers off, only CREATE TABLE / INDEX / VIEW + one read-only query | CWE-89 |
| Regressed primitive serving traffic | canary parity gate keeps the last good version | NIST CM-3, CP-10 |
| Host policy bypass | `PolicyKernel` deny rules cannot be overridden by any allow | NIST AC-3, AC-6 |

## 4. How to use it

```rust
use nexus_runtime::fourth_mode_traps::{hash_trap, HashOp};
let digest = hash_trap(HashOp::Sha256, b"abc")?;

use nexus_runtime::fourth_mode_typed_output::{NxSigner, ProofReceipt};
let signer = NxSigner::generate()?;
let r = ProofReceipt::issue(&signer, true, "math_trap", "art_0123abcd", b"2+2", "4", 1_765_000_000)?;
assert!(r.verify(&signer.public_key_hex(), Some(b"2+2")));
```

```bash
# Management token required for POST (see docs/configuration for NEXUS_MANAGEMENT_TOKEN).
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"name":"margin","params":["price","cost"],"expression":"(price - cost) / price","description":"gross margin"}' \
  http://127.0.0.1:11436/v1/nexus/contracts/trap
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"name":"margin","args":{"price":200,"cost":150}}' http://127.0.0.1:11436/v1/nexus/contracts/trap/invoke
curl -s -H "Authorization: Bearer $NEXUS_MANAGEMENT_TOKEN" -H 'content-type: application/json' \
  -d '{"oracle":"regex_verify","input":{"pattern":"^[a-z]+$","positives":["ab"],"negatives":["A1"]}}' \
  http://127.0.0.1:11436/v1/nexus/verify/proof
curl -s http://127.0.0.1:11436/v1/nexus/verify/key
```

The exact request fields are in the handlers in `fourth_mode_routes.rs` and the HTTP test
`cap542_548_trap_registration_and_proof_oracle_over_http`.

## 5. Dependencies

| Crate | Version | Why | CVE check |
|---|---|---|---|
| `blake3` | =1.8.9, `pure` feature (no C / asm) | CAP-331 hash trap | OSV query 2026-12-07: no advisories |
| `ciborium` | =0.2.2 (already in Cargo.lock) | CBOR payload of P1 frames | OSV query 2026-12-07: no advisories |
| `ring` | workspace pin | ECDSA P-256, SHA-256 | workspace scans |
| `rusqlite` | workspace pin (bundled SQLite) | CAP-344 SQL trap | workspace scans (RUSTSEC-2026-0459 fixed in pin) |

## 6. Limitations and known risks

- Contract level only: tests prove the primitive keeps its promise on synthetic data. No model emits these typed
  events yet; nothing here is a speed, scale or quality claim.
- The oracle signing key is generated per process and is not persisted; receipts from a previous run cannot be
  checked against the new key. TODO(security): persist the key with OS key storage (see PC check FM-PC-21).
- P3 titles name Ed25519; we sign with ECDSA P-256 (owner's approved-crypto decision), as for CAP-378.
- The custom trap registry is in memory (lost on restart) and process-wide (not per user).

## 7. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `401` on `POST /v1/nexus/contracts/trap` | send `Authorization: Bearer <management token>` |
| `unknown oracle` | the oracle name is not in the allow-list above |
| `trap name invalid` / `too many traps` | name must match `[a-z][a-z0-9_]{0,47}`; 256 traps max per process |
| frame decode error | the frame was truncated, edited, misaligned or over 1 MiB; re-encode from the event |

## 8. Test evidence

See the run linked in [CHANGELOG](../CHANGELOG.md) under "Fourth mode Domains IX–X" and the evidence map
[`docs/track2/fourth-mode-cap-evidence.json`](../track2/fourth-mode-cap-evidence.json).
