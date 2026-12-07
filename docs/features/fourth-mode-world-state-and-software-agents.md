# Fourth mode Domains XII–XIII: world state and software agents

Added 2026-12-07 (thread "Build fourth-mode world state and software agents"). Opt-in library code in
`nexus-runtime`: nothing in the default runtime path, server or desktop calls it yet. FM-V status: Domain XII
51 / 1,117 and Domain XIII 71 / 1,117 CAP ids verified at contract level (unit scale, see
[`fourth-mode-verification.md`](fourth-mode-verification.md)).

## 1. Overview

Domain XII ("true multimodal world state") and Domain XIII ("autonomous software engineering") of the fourth mode
encyclopedia describe what a local agent needs to see a screen, a terminal or a binary file honestly, and to
change code without breaking it. This work builds the deterministic, testable parts of those rows:

| Module | What it holds |
|---|---|
| [`fourth_mode_world_state.rs`](../../crates/nexus-runtime/src/fourth_mode_world_state.rs) | Frames and rectangles; CAP-442 foveated `<VISION_ROI>` slicing; CAP-443 `<OBSERVATION_GAP>` envelopes with certainty decay; CAP-444 DOM / accessibility / pixel grounding on a [0,1000]² grid; CAP-445 16×16 XOR delta frames; CAP-447 SSIM visual diff; CAP-449 20 ms barge-in detector; CAP-450 ternary dilated causal encoder; CAP-452 privacy masking; CAP-455 SVG loopback and self-correction; CAP-460 one nanosecond timeline; CAP-462 resolution pyramid; CAP-466 cross-modal contradiction; CAP-468 surprise keyframe archive; CAP-471 multi-monitor DPI topology; CAP-472 shared `pts_us`; CAP-479 golden UI snapshots |
| [`fourth_mode_world_parsers.rs`](../../crates/nexus-runtime/src/fourth_mode_world_parsers.rs) | CAP-458 PCAP dissector (flows, TLS SNI); CAP-459 folded-stack flame summary; CAP-464 OBJ / STL / glTF / URDF readers and octree query; CAP-474 geo (haversine, polygons, STR R-tree); CAP-475 spreadsheet formulas with cycle detection; CAP-476 FASTA, 2-bit packing, SMILES check; CAP-453 media broker (Mermaid SVG, WAV tone); CAP-454 element-to-source binding |
| [`fourth_mode_swe_audit.rs`](../../crates/nexus-runtime/src/fourth_mode_swe_audit.rs) | Static auditors: CAP-483 CSR taint graph; 485 allocation arithmetic (CWE-190); 486 TOCTOU / atomic publish (CWE-367/362); 487 semver API diff; 492 dead code and unused deps; 493 loop complexity; 494 docs drift; 496 portability; 501 state-machine extraction; 502 SQL index coverage (leftmost prefix, aliases) and transaction scope; 505 error-message leaks (CWE-209); 507 env-default single source of truth; 508 ReDoS analysis with a backtracking probe; 509 parser bomb guards; 510 crypto misuse; 511 secret blocking in diffs; 512 lockfile drift; 513 container hardening; 515 PR walkthrough; 516 flaky patterns; 518 standards citations; 519 doc links |
| [`fourth_mode_swe_harness.rs`](../../crates/nexus-runtime/src/fourth_mode_swe_harness.rs) | CAP-481 property-harness synthesis (proptest / fast-check / Hypothesis text) and a property runner; 482 differential oracle; 489 `git bisect` in temporary worktrees; 490 atomic multi-crate refactor with `cargo check`; 491 supply-chain verdict on lockfile changes; 497 mock / live adapter parity; 498 fault-injection sweep; 499 fd / RSS / zombie leak audit (Linux); 500 ECDSA P-256 readiness seal; 517 porting plan (Tarjan SCC) |
| [`fourth_mode_world_swe_profiles.rs`](../../crates/nexus-runtime/src/fourth_mode_world_swe_profiles.rs) | Extended rows CAP-1631..1784: typed records of each built topic, 64-byte aligned `NXWS` binary frames, the re-deriving pre-execution gate |

## 2. How it works

Every primitive is a pure function over caller-supplied bytes or text, with explicit size caps. The extended
("profile") rows apply one quality to a topic's real output:

```mermaid
flowchart LR
  I[topic input JSON] --> R[run_topic: real primitive] --> REC[TopicRecord]
  REC --> F[q0 NXWS frame: 64-byte header + CBOR, SHA-256]
  REC --> G[q1 gate: re-run + invariant, fail closed]
  REC --> P[q2 Ed25519 over SHA-256 of canonical JSON]
  REC --> S[q3 BoundedSla size + steps + deadline]
  REC --> SP[q4 Savepoints: rollback, atomic persist, recover]
  REC --> C[q7 canary_guard: refuse regressed version, keep serving verified output]
```

What an extended tick means: for each ticked topic the quality was applied to that topic's actual output and
checked against tampering or regression in
[`tests/fourth_mode_xii_xiii_profiles.rs`](../../crates/nexus-runtime/tests/fourth_mode_xii_xiii_profiles.rs).
Ticked topics: XII 1 ROI slicer, 2 OBSERVATION_GAP, 3 delta frames, 4 a11y grounding; XIII 0 fuzz harness,
1 differential oracle, 2 taint flow, 4 CWE-190/362 linter, 5 delta debugging, 6 SECURITY-comment guard.
Qualities ticked: q0, q1, q2, q3, q4, q7 (60 ids). Floats in records are canonicalised to 12 significant digits
and a JSON round-trip fixed point, so savepoints and signatures stay stable.

## 3. How it is secure

Threat model: every input (frames, tags emitted by a model, PCAP files, source trees, lockfiles, peer frames) is
untrusted.

- Input validation (CWE-20, NIST SI-10, ASVS V5.1): hand-written anchored parsers, no regex over untrusted input
  in the auditors' hot paths; `<VISION_ROI>` and `<OBSERVATION_GAP>` tags have length caps and allow-listed values;
  SVG and URDF parsers refuse DOCTYPE / ENTITY, scripts, `href`, `foreignObject`, `style` and `on*` (CWE-611, CWE-79).
- Resource limits (CWE-400, CWE-770, CWE-190): pixel cap 8192², `checked_mul` on every size, byte and count caps on
  every list; JSON / XML / archive bomb guards (CAP-509); topic inputs ≤ 256 KiB, frame payloads ≤ 1 MiB.
- Bounds (CWE-125, CWE-787): crops, tiles and masks are clamped; an untrusted delta tile cannot write outside the
  frame.
- Integrity (CWE-345, NIST SI-7, AU-10): NXWS frames are validated (magic, version, alignment, length, zero padding,
  SHA-256) before CBOR decoding (CWE-502); the gate re-derives outputs; provenance uses Ed25519 (ring); the
  readiness seal uses ECDSA P-256 (ring).
- Process execution (CWE-78): `git` and `cargo` are run with argument vectors, never a shell, in temporary
  worktrees / staging copies; the differential kernel name is allow-listed (CWE-94).
- Secrets (CWE-532, CWE-200): `block_secrets_in_diff` returns redacted findings only; privacy masking zeroes
  pixels outside allowed windows and inside password fields before anything reads the frame.
- Concurrency: savepoints persist with temp + `fsync` + rename (CWE-362).

Formal compliance with any named standard needs an assessment; these are design controls, not certifications.

## 4. How to use it

```rust
use nexus_runtime::fourth_mode_world_state::*;
let frame = Frame::filled(1920, 1080, [0, 0, 0])?;
let req = parse_vision_roi_tag(&format!("<VISION_ROI artifact=\"{}\" bbox=[1700,1000,200,80] zoom=2x>", frame.artifact_id()))?;
let plan = foveated_plan(&frame, &req, 384, 16)?; // thumbnail + native ROI crop, token savings

use nexus_runtime::fourth_mode_swe_audit::*;
let mut files = SourceMap::new();
files.insert("src/a.rs".into(), std::fs::read_to_string("src/a.rs")?);
for f in audit_alloc_arithmetic(&files)? { println!("{}:{} {} {}", f.file, f.line, f.cwe, f.message); }
```

Run the contract tests:

```bash
cargo test -p nexus-runtime --test fourth_mode_xii_xiii_contracts --test fourth_mode_xii_xiii_profiles
```

## 5. Dependencies

No new crates. Uses crates already pinned in `nexus-runtime`: `ring` (Ed25519, ECDSA P-256, CSPRNG), `sha2`,
`hex`, `serde` / `serde_json`, `ciborium =0.2.2` (CBOR frames; OSV checked 2026-12-07 by the Domain IX-X thread, no
advisories), `libc =0.2.191` (tests only, Linux leak audit). External tools at run time: `git` (CAP-489), `cargo`
(CAP-490).

## 6. Limitations and known risks

- Unit scale only. Nothing here is wired into the server, the desktop or the CLI yet.
- Not built (rows stay unticked): XII 446 diagram extraction, 448, 451 (needs OCR), 461, 463, 465, 467, 469,
  470 (GPU), 473, 477, 478 (C2PA), 480; XIII 503, 504, 506, 514, 520.
- Extended rows not ticked: XII topic 0 (airlock magic bytes, separate crate), 5 (OCR firewall), 6 (title also
  promises DWARF), 7 (DMA-BUF, GPU); XIII topic 3 (title also promises async cancel-safety), 7 (continuous
  background posture seal); qualities q5 desktop telemetry, q6 hardware keys, q8 hardware proprioception, q9
  epistemic scoring. Deep grids CAP-12861..14860 are not ticked.
- The static auditors are line- and token-based, not full parsers: expect false positives and misses on unusual
  formatting. Treat findings as review prompts.
- The barge-in detector learns its noise floor from the first 100 ms; speech in that window raises the floor.
- `audit_resource_leaks` reads `/proc` (Linux); fd counts are process-wide, so parallel work adds noise (use a
  tolerance).

## 7. Troubleshooting

- `roi: request names a different artifact`: the tag's `art_` id is not the frame's content id; re-capture.
- `delta: tile outside frame` / `tile byte length mismatch`: the delta is corrupt or for another frame size.
- `gate: recorded output does not match a fresh run`: the record was changed after it was made; discard it.
- `frame payload digest mismatch` or `non-zero reserved or padding bytes`: the NXWS frame was altered in transit.
- CAP-490 test fails offline without a cargo registry cache: it runs `cargo check --offline` on a two-crate
  workspace with no dependencies, so only a working `cargo` is needed.

## 8. Test evidence

- [`HistoryTest/runs/2026-12-07_233430Z_fourth-mode-caps_77e891f`](../../HistoryTest/runs/2026-12-07_233430Z_fourth-mode-caps_77e891f)
  (after merging main: every FM-V TEST_FILES file, 471 passed, 0 failed; all 907 ids in one run).
- [`HistoryTest/runs/2026-12-07_233021Z_fourth-mode-caps_b106261`](../../HistoryTest/runs/2026-12-07_233021Z_fourth-mode-caps_b106261)
  (every FM-V TEST_FILES file, 0 failed; 56 base + 6 extended tests from this work).
- [`HistoryTest/runs/2026-12-07_232558Z_fourth-mode-caps_392836c`](../../HistoryTest/runs/2026-12-07_232558Z_fourth-mode-caps_392836c)
  (fail, kept on record: the CAP-499 heap-leak check saw no RSS growth in a single-threaded run because the
  allocator reused memory freed by earlier tests; the test now leaks fresh anonymous mappings).
- The first local run of the new tests found 11 real bugs, fixed before commit: barge-in noise floor, DPI
  round trip at 1.5×, keyframe test scenes, `vec![..; (w*h).min(..)]` argument split, parameterised routes in docs
  drift, enum-body states in FSM extraction, SQL aliases and composite indexes, `Err(bad(..))` sinks, ReDoS
  adjacency through required literals, fd noise in the leak test, JSON float round trip in savepoints.
- PC checks: FM-PC-XII-1, FM-PC-XIII-1, FM-PC-XIII-2 in [`docs/qa/single-pc-pass-2026-12.md`](../qa/single-pc-pass-2026-12.md).
