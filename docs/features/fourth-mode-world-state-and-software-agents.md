# Fourth mode Domains XII–XIII: world state and software agents

Added 2026-12-07 (thread "Build fourth-mode world state and software agents"). Opt-in library code in
`nexus-runtime`: nothing in the default runtime path, server or desktop calls it yet. FM-V status 2026-12-08: Domain XII
875 / 1,117 and Domain XIII 1,077 / 1,117 CAP ids verified at contract level (unit scale, see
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
| [`fourth_mode_swe_advisors.rs`](../../crates/nexus-runtime/src/fourth_mode_swe_advisors.rs) (2026-12-08) | XIII code advisors that rewrite code and prove the rewrite: CAP-503 borrow refactor (clone/`String` params to borrows, verified by `cargo test` + an allocation counter in a scratch crate), 504 SIMD advisor (AVX2 + `zip` code and a parity test, compiled and run), 506 instrumentation pass (span timing inserted into every multi-line fn, compiled and recorded), 514 impact simulator (call graph, tests, FFI, docs and a Mermaid blast radius), 520 600-slice posture seal (resumable background sweep with checkpoint, idle probe, re-sweep of changed files, ECDSA P-256 seal), CAP-484 extension (async cancel-safety: `.await` while a `std` lock guard lives, `select!` over non-cancel-safe futures; lock-pair extraction) |
| [`fourth_mode_world_vision.rs`](../../crates/nexus-runtime/src/fourth_mode_world_vision.rs) (2026-12-08) | XII perception: 5×7 bitmap-font OCR with contrast normalisation and a faint-text pass; CAP-451 image-text + QR prompt-injection firewall (DATA_UNTRUSTED envelopes, quarantine); 446 flowchart screenshot to Mermaid with bbox provenance; 461 1.58-bit ternary patch projector in 4 KiB cell-major micro-cells with a byte LUT; 463 ROI to byte-patch latents without an OCR string; 467 action preview + dispatch gate; 469 rotation-sensitive $1 stroke recogniser to LaTeX with exact rational checks; 473 ARIA trees, spoken summaries, sonification; 477 one-frame-ahead cursor prediction and snap-to-node; 480 512-D anchor subspace across screenshot, TS, SQL, Rust and DTMF audio |
| [`fourth_mode_world_docs.rs`](../../crates/nexus-runtime/src/fourth_mode_world_docs.rs) (2026-12-08) | CAP-478 C2PA verification for JPEG (JUMBF in APP11, CBOR claim, assertion hash links, `c2pa.hash.data` exclusions, COSE_Sign1 ES256 / ES384 / PS256 / PS384 / EdDSA, X.509 chain links, pinned anchors, evidence-ledger line) and a minimal C2PA signer; 448 PDF spatial layout index (ASCII85 / Flate streams, positioned text, columns, tables, figures, `art_pdf_<12hex>#page:N:table:K` ids); 465 camera / microphone / screen interlock (deny by default, per-session grants, indicator must read ON) |
| [`fourth_mode_world_swe_profiles.rs`](../../crates/nexus-runtime/src/fourth_mode_world_swe_profiles.rs) | Extended rows CAP-1631..1784: typed records of each built topic, 64-byte aligned `NXWS` binary frames, the re-deriving pre-execution gate; 2026-12-08: new topics XII 0 Airlock magic-byte and dimension inspector (through `nexus_airlock`), XII 5 image-text / QR injection firewall, XIII 7 posture seal; XII 6 PTY now adds DWARF file:line lookup and a PCAP packet; XIII 3 adds async cancel-safety; every finished topic run is published on the shared telemetry bus |
| [`fourth_mode_world_dwarf.rs`](../../crates/nexus-runtime/src/fourth_mode_world_dwarf.rs) (2026-12-08) | Bounded ELF64 little-endian reader (sections, `SHF_COMPRESSED` zlib, `.symtab` / `.dynsym` functions) and a DWARF v2-v5 `.debug_line` state machine (`addr_to_line`, `addr_to_function`); a writer for small test ELF files. Checked against `gcc -g` output, `llvm-dwarfdump --debug-line` and `addr2line` |
| [`fourth_mode_world_swe_deep.rs`](../../crates/nexus-runtime/src/fourth_mode_world_swe_deep.rs) (2026-12-08) | Deep-expansion rows CAP-12861..14860 on the shared harness ([`fourth-mode-deep-grid-harness.md`](fourth-mode-deep-grid-harness.md)): nine streaming engines (XII 0-3, XIII 0-4), 8 configured copies each. An engine reads framed JSON records (`0x1E NXWR <8 hex len>:`), runs the real topic primitive per record and keeps an 8-float recurrent byte scorer (weights for the ternary-LUT and canary columns, O(1) state for the SSM column). Adds four generic column checks: io_uring / IoRing prefetch through the `nexus-fm-sys` ring arena (CAP-010), Airlock >250-token interception (real `nexus_airlock` + lossless SQLite read-back), 512-D anchor alignment, 60-FPS telemetry on the shared bus. XIII 1 adds a real AVX2 sum-of-squares candidate (`std::arch`, runtime-detected) |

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
cargo test -p nexus-runtime --test fourth_mode_xii_xiii_contracts --test fourth_mode_xii_xiii_profiles --test fourth_mode_xii_xiii_more
```

## 5. Dependencies

No new third-party crates. 2026-12-08: `nexus-runtime` now depends on the workspace crates `nexus-airlock` and `nexus-store` (no cycle: neither depends on `nexus-runtime`) for the XII 0 Airlock topic. Uses crates already pinned in `nexus-runtime`: `ring` (Ed25519, ECDSA P-256, CSPRNG), `sha2`,
`hex`, `serde` / `serde_json`, `miniz_oxide` (PDF Flate streams, output capped at 64 MiB), `ciborium =0.2.2` (CBOR frames; OSV checked 2026-12-07 by the Domain IX-X thread, no
advisories), `libc =0.2.191` (tests only, Linux leak audit). External tools at run time: `git` (CAP-489), `cargo`
(CAP-490, and the scratch crates of CAP-503/504/506). Test-only: `rcgen =0.14.12` (dev-dependency already
pinned) makes C2PA test certificates at run time; four C2PA sample files from the c2pa-rs project (MIT) are in
[`tests/fixtures/c2pa/`](../../crates/nexus-runtime/tests/fixtures/c2pa/README.md); the PDF fixture is made by
ReportLab with [`make_datasheet.py`](../../crates/nexus-runtime/tests/fixtures/pdf/make_datasheet.py).

## 6. Limitations and known risks

- Unit scale only. Nothing here is wired into the server, the desktop or the CLI yet.
- Not built (row stays unticked): XII 470 zero-copy GPU texture import (GPU work, PC pass only).
- Built 2026-12-08 with honest limits: the OCR reads the built-in 5×7 bitmap font at integer scales (text NEXUS
  renders, synthetic attacks), not arbitrary fonts or photos; the diagram reader handles box-and-line screenshots,
  not whiteboard photos; the C2PA reader checks signatures, chain links and hashes but not certificate dates,
  OCSP or RFC 3161 time-stamps, and reads JPEG only; the PDF reader needs unencrypted files with simple fonts;
  CAP-465's physical LED is a PC-pass check (FM-PC-XII-2); CAP-477 predicts with a quadratic fit, not the
  0.5B Sentinel slice the encyclopedia mentions.
- Extended rows not ticked: XII topic 7 (DMA-BUF zero-copy, GPU; 9 ids CAP-1638, 1646, ..., 1702 -> PC pass).
  The shared qualities q5 (telemetry bus + SSE stream), q6 (per-tenant AES-256-GCM vaults), q8 (power headroom
  from `/proc` + `/sys`, checked against fake sysfs roots) and q9 (epistemic divergence) are ticked for every
  built topic. The DWARF reader handles DWARF v2-v5 line tables in ELF64 little-endian only (no Mach-O, PE or
  split DWARF). Deep grids: 9 topics x 8 copies x 24 columns ticked (column 2 prefetch added 2026-12-08: state cells read
  through the `nexus-fm-sys` io_uring ring arena while the engine computes). Open: column 16 (WebGPU / Vulkan
  co-execution, GPU) for every topic, and all of XII deep topic 4 (title promises
  DMA-BUF GPU ingestion, FM-PC-XII-4). XIII deep topic 1 is "scalar oracle vs SIMD/WGPU": the SIMD (AVX2) side
  is built and tested; a WGPU candidate would be GPU work and is not built. A deep cell proves the column
  mechanism on that engine copy at unit scale (small fixtures), not production throughput.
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

- [`HistoryTest/runs/2026-12-08_043206Z_fourth-mode-caps_05ad163`](../../HistoryTest/runs/2026-12-08_043206Z_fourth-mode-caps_05ad163)
  (2026-12-08: every FM-V TEST_FILES file except the real-model file `fourth_mode_ix_x_real`, 1,034 tests, 0
  failed). Adds column 2 prefetch to every deep cell (+72 ids; io_uring backend confirmed in the container).
  The run before it, [`2026-12-08_042149Z_fourth-mode-caps_24d8f92`](../../HistoryTest/runs/2026-12-08_042149Z_fourth-mode-caps_24d8f92),
  is kept as a fail: it stopped at the real-model file, which needs `NEXUS_REAL_MODELS` and `--release`.
- [`HistoryTest/runs/2026-12-08_040301Z_fourth-mode-caps_ecc1027`](../../HistoryTest/runs/2026-12-08_040301Z_fourth-mode-caps_ecc1027)
  (2026-12-08: every FM-V TEST_FILES file, 822 tests, 0 failed; all 3,062 ids in one run). Adds 1,656 deep ids:
  `tests/fourth_mode_xii_xiii_deep.rs`, 72 cell tests (9 topics x 8 copies, 23 columns each) and 3 refusal tests.
  The first local runs found two problems, fixed before the run: the differential op was missing from the test's
  gate map, and the anchor "other surface form" re-tokenised stemmed tokens (`12s` -> `12` is then dropped as a
  number); the check now compares the same concept set in another order and multiplicity.
- [`HistoryTest/runs/2026-12-08_034427Z_fourth-mode-caps_01416fd`](../../HistoryTest/runs/2026-12-08_034427Z_fourth-mode-caps_01416fd)
  (2026-12-08: every FM-V TEST_FILES file, 567 tests, 0 failed; all 1,185 ids in one run). Adds 85 XII-XIII
  extended ids: the five new topics on q0-q4 and q7, and q5 telemetry, q6 tenant, q8 power, q9 divergence on
  every built topic; plus `xii_ext_dwarf_matches_gcc_and_llvm_dwarfdump` (real `gcc -g` binary, rows equal to
  `llvm-dwarfdump`, lookups equal to `addr2line`).
- [`HistoryTest/runs/2026-12-08_032219Z_fourth-mode-caps_0dc315f`](../../HistoryTest/runs/2026-12-08_032219Z_fourth-mode-caps_0dc315f)
  (2026-12-08, after merging main: every FM-V TEST_FILES file, 516 passed, 0 failed; adds the 18 tests of
  `tests/fourth_mode_xii_xiii_more.rs` and 17 new base-row ids; FM-V total 952 at the run, 979 after merging main). The first local runs of those tests found
  and fixed: faint text hidden next to strong-contrast content (added a second faint-ink OCR pass), hash-bucket
  collisions in the 512-D anchor (now one SHA-256-seeded direction per concept), `$1` recogniser confusing `1`, `-`
  and `/` (rotation-sensitive variant), and ring needing PKCS#8 with the public key for ECDSA signing.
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
