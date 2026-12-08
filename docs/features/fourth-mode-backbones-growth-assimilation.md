# Fourth mode Domains III–V: new backbones, self-growth and model assimilation

Status 2026-12-07: **191 more CAP ids verified at contract level** (Domain III 61, IV 86, V 66 of 1,117 each;
whole fourth mode 709 / 16,860). Built by the thread "Build fourth-mode new backbones and model growth".
Everything here is **opt-in library code**: nothing in the default runtime, CLI, desktop or proxy calls it yet.

## 1. Overview

The fourth mode encyclopedia
([`docs/track2/fourth-mode-500-plus-capabilities-encyclopedia.md`](../track2/fourth-mode-500-plus-capabilities-encyclopedia.md))
lists three domains that were barely started:

- **Domain III, beyond-transformer backbones** (CAP-081..120): sparse attention, latent attention, fast-weight
  memories, recurrent cells, ternary arithmetic, position schemes, constrained decoding.
- **Domain IV, self-growing and self-training models** (CAP-121..160): the verified data ledger, growth and
  pruning of cells, curriculum, training-state compression and the audit trail of every change.
- **Domain V, cross-model assimilation** (CAP-161..200): reading other models (Ollama, GGUF, safetensors,
  LoRA), converting them, mixing them, checking fidelity and signing where each output came from.

This work adds the missing primitives as three new modules, each with a contract test that compares it against an
independent reference or an adversarial input.

## 2. How it works

| Module | Domain | Main pieces |
|---|---|---|
| [`fourth_mode_backbones.rs`](../../crates/nexus-runtime/src/fourth_mode_backbones.rs) | III | byte-block parallel decode (082), MONETA p-norm memory (086), preconditioned DeltaNet (090), 3-path native sparse attention (091), MLA with weight absorption (092), ternary RWKV-7 cell (095), stabilised mLSTM (096), mixture-of-depths (097), KL-optimal per-cell precision (099), Cayley rotations folded into weights (101), int8 x ternary matvec (103), MTP self-speculation and Jacobi decoding (104/105), YaRN (106), CoPE (107), sink KV cache (108), radix prefix tree (109), reversible blocks (110), forward-forward cells (111), straight-through cell training (112), LOTA ternary adapters (113), entropy-stable length scaling (115), dead-row revival (116), spectral-norm projection (117), YOCO cache sharing (118), DFA token masks and byte-fallback repair (119/120) |
| [`fourth_mode_growth.rs`](../../crates/nexus-runtime/src/fourth_mode_growth.rs) | IV | content-addressed ledger with SQLite save/load and multi-modal rows (124/159), contrastive DPO pairs (126), curriculum (127), System-2 to System-1 reflexes (128), apoptosis (129), identity layer insertion (130), Procrustes alignment (132), canary gate (133), rule cells (135), prioritised replay sum-tree (136), edge-case generation (137), byte-bounded cell training (138), licence taint (140), domain router (141), linear distillation (143), scale recalibration (144), task-vector skills (145), Pareto front (146), growth event log and signed evolution certificate (147/160), portable benchmark export (148), temporal cell tiers (149), double-buffer promotion (150), Byzantine-robust aggregation (151), immunity guards (152), feedback to dataset (153), skill inheritance (154), 4-bit Adam / ternary Lion state (156), ablation attribution (157), quota compaction (158) |
| [`fourth_mode_assimilation.rs`](../../crates/nexus-runtime/src/fourth_mode_assimilation.rs) | V | Ollama store discovery with digest checks (161), streaming ternary transcoder with a memory ceiling (162), sharded safetensors ingestion through the existing reader (163), Taylor-feature linearised attention (165), GGUF to ternary re-quantisation through the existing dequantisers (167), failure-driven teacher harvesting and multi-teacher consensus (168/169), chimera grafting (171), ShortGPT layer pruning (172), capability extraction (173), synthetic calibration (174), fidelity gate (175), lossless residual archive (176), LoRA/DoRA ingestion (179), self-drafter (180), resumable conversion (182), router distillation (186), background conversion (187), safetensors export (188), row-scale self-distillation (189), prefix anchors (192), selective un-quantisation (194), signed conversion chain (195), glitch-token finder (197), PII scrub and DP aggregation (198), multi-variant tensors (199) |

The tests are in [`tests/fourth_mode_iii_v_caps.rs`](../../crates/nexus-runtime/tests/fourth_mode_iii_v_caps.rs)
(102 tests). Each core test checks one capability against a reference (for example NSA against full attention
when every block is selected, MLA absorbed attention against the explicit up-projection, mLSTM against an f64
reference, Byzantine aggregation against the honest mean, the transcoder's peak memory against its ceiling).

### What a grid tick means

The encyclopedia also lists each topic crossed with operational qualities (CAP-938..1168). A grid test ticks
six qualities for one topic, and only when all six pass on that topic's real state:

1. **wire**: the state round-trips through a binary frame; wrong kind, truncation and a flipped bit are refused;
2. **gate**: a topic-specific invariant passes, and a corrupted state is refused before it runs;
3. **provenance**: an Ed25519 binding verifies, and fails for a changed state or a wrong key;
4. **SLA**: byte, step and deadline limits are enforced;
5. **savepoint**: rollback returns the exact earlier state, and recovery ignores a torn temp file;
6. **canary**: a regressed state is rejected and the good one kept.

The telemetry, multi-tenant/hardware-key, power and divergence columns are **not** ticked: nothing measures them.
The encyclopedia's deep-expansion rows (CAP-3861+, 4861+, 5861+) are also not ticked.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Oversized or malformed tensors / prompts | every entry point checks lengths and finiteness; caps `MAX_DIM`, `MAX_TOKENS`, `MAX_STATES`, `MAX_LEDGER_ROWS`, byte ceilings | CWE-20, CWE-125, CWE-400, NIST SI-10 |
| Overflow in exponentials (hostile pre-activations) | log-sum-exp and mLSTM max-state stabilisers | CWE-682, CWE-369 |
| SQL injection in the ledger store | bound parameters only | CWE-89, ASVS V5.3 |
| Tampered data rows, benchmarks, canaries, growth logs | SHA-256 content addressing and hash chains; import refuses edited, dropped or added rows | CWE-345, NIST SI-7, AU-9 |
| Forged growth or conversion history | Ed25519 (ring) signed evolution certificates and conversion chains checked against trusted keys | CWE-347, NIST SC-13, AU-10, SR-4 |
| Path traversal when writing converted files | single-component names (no separators, `..`, NUL); temp file + rename | CWE-22, CWE-367 |
| Unverified teacher output entering training data | archived only when an oracle verifies it; budget-limited | NIST SI-10 |
| Secrets / PII in harvested data | scrubbing before archival; DP noise from the OS CSPRNG | CWE-359, CWE-532, CWE-338 |
| Poisoned federated updates | checksums, coordinate-wise median with MAD outlier rejection | CWE-345 |
| Model swaps that regress | canary gate and double-buffer promotion (readers never see a mixed generation) | CWE-362, NIST CM-3 |
| ReDoS in scrubbing patterns | `regex` crate (no backtracking), fixed patterns | CWE-1333 |

No GPU code: everything runs on the CPU (owner rule 2026-12-01 not triggered). No network access.

## 4. How to use it

The modules are a library API in `nexus_runtime::{fourth_mode_backbones, fourth_mode_growth, fourth_mode_assimilation}`.

```rust
use nexus_runtime::fourth_mode_backbones as bb;
// 3-path sparse attention over 64 keys, 16-key blocks, top-2 blocks, 8-key window
let cfg = bb::NsaConfig { block: 16, top_blocks: 2, window: 8, gates: [1.0, 1.0, 1.0] };
let out = bb::native_sparse_attention(&q, &keys, &values, &cfg)?;
```

Run the contract tests:

```bash
cargo test -p nexus-runtime --test fourth_mode_iii_v_caps
```

Re-run the evidence (all TEST_FILES; see [`fourth-mode-verification.md`](./fourth-mode-verification.md)):

```bash
python3 -I scripts/fourth_mode_cap_evidence.py --run <run folder> && python3 -I scripts/verify-fourth-mode-checklist.py
```

## 5. Dependencies

No new crates. Uses crates already in `nexus-runtime`: `ring` (Ed25519, CSPRNG), `sha2`, `hex`, `serde`,
`serde_json`, `rusqlite` (bundled SQLite), `regex`, `miniz_oxide`, and the workspace crate `nexus-ollama` (Ollama
store, GGUF dequantisers, safetensors reader, CAT). CVE status: unchanged lockfile, so no new advisories were
introduced (checked 2026-12-07 by diffing `Cargo.lock`: no change).

## 6. Limitations and known risks

- **Contract level only.** Unit-scale tensors on the CPU. None of the encyclopedia's scale claims (70B-600B
  conversion, tokens per second, memory at scale) are verified.
- **Not wired in.** No route, CLI command or desktop panel uses these modules yet.
- **Closed 2026-12-08 (`fourth_mode_iii_v_closure.rs`):** CAP-098, 142, 155, 166, 177, 178, 183, 184, 190, 191,
  193 and 196 (see section 9), plus every profile row CAP-938..1168 (section 10). CAP-200 (HTTP projection and a real FUSE
  mount) ticked in run `2026-12-08_045228Z_fourth-mode-caps_03ca40c` after its `#[cfg]` was moved above the doc line.
- **CAP-114 built 2026-12-08:** live neural firing capture in the engine, `/v1/nexus/telemetry/firing` routes and the
  desktop Runtime > Neural firing 3D view ([`neural-firing-view.md`](./neural-firing-view.md)); test
  `cap114_live_neural_firing_view` runs a real compiled model end to end; ticked by run `2026-12-08_052244Z_fourth-mode-caps_7686534`.
- **Still open:** deep-grid column 16 (GPU co-execution, owner's PC) for all 120 III-V engine copies (section 11).
- `fourth_mode_domains::linearize_attention_to_ssm_weights` (older code) is a placeholder; CAP-165 is ticked by
  the new `linearized_attention_parallel`, not by it.
- The growth module does not run a background trainer; a future one must use `growth_limits.rs`.

## 7. Troubleshooting

- `grammar: step limit before accept`: the model keeps choosing tokens that loop inside the grammar; raise
  `max_steps` or change the logits. `grammar deadlock`: no whole token fits and byte repair is off.
- `Micro-Cell N failed SHA-256 Merkle leaf verification`: a CAT cell was changed without resealing its digest.
- `benchmark manifest does not match its rows`: the JSONL was edited; re-export it.

## 8. Test evidence

- [`HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b`](../../HistoryTest/runs/2026-12-07_231323Z_fourth-mode-caps_d721e0b)
  (all 336 tests of every FM-V TEST_FILES file, including the 102 new ones; 708 ids).
- [`HistoryTest/runs/2026-12-08_042229Z_fourth-mode-caps_b5ce6e6`](../../HistoryTest/runs/2026-12-08_042229Z_fourth-mode-caps_b5ce6e6)
  (every TEST_FILES file except the real-model one, 970 tests pass; adds the core closures and all III-V
  profile rows, 221 ids).
- PC checks: FM-PC-III-1, FM-PC-IV-1, FM-PC-V-1 in [`docs/qa/single-pc-pass-2026-12.md`](../qa/single-pc-pass-2026-12.md).

## 9. Core closure (2026-12-08): what each closed id does and what it does not

Module `crates/nexus-runtime/src/fourth_mode_iii_v_closure.rs` (opt-in). Tests are in
`tests/fourth_mode_iii_v_caps.rs`, starting at `cap098_concept_level_planning`.

| Id | Built | Measured / proved | Not covered |
|---|---|---|---|
| 098 | Concept planner (ridge transitions in concept-embedding space) plus verified token expansion with repair | 7-concept plan exact; a failed expansion is replaced by the canonical one; token bigram decoding loses the structure | No diffusion sampler: the planner is deterministic regression |
| 142 | Windows `GetSystemPowerStatus` / `GetLastInputInfo` and Linux `power_supply` probes; scheduler that pauses on battery or user input | Pause within 10 ms of a state flip (test probe) | Real Windows probe is PC check FM-PC-III-2 |
| 155 | Repo brain: function/call extraction (Rust, Python), masked-call model, test-impact graph, signed `.nxskill` capsule | Exact top-1 callee on 1,782 held-out call sites of `nexus-proxy/src`: **0.231** vs 0.057 for the most-frequent-callee baseline | Token-level lexer, not a full parser |
| 166 | Family detection (Mamba, Mamba-2, RWKV-7, Griffin, Zamba, Jamba) and Mamba-1 / Mamba-2 / RG-LRU / RWKV-7 time-mix kernels from HF-named safetensors | Max relative error against HuggingFace transformers 4.57.1: Mamba-1 2.97e-7, Mamba-2 3.54e-7, RG-LRU 3.66e-8 (fixtures in `tests/fixtures/hf_parity/`) | RWKV-7 is checked against an f64 reference, with no HF fixture (transformers has no RWKV-7) |
| 177 | SEG 6 codec pack (vision patch embed, Whisper conv front end) at absolute 4096-byte offsets in `.nxm` v2 | Matches im2col and erf-GELU references; tamper refused by both the SEG 6 digests and the container Merkle root | Full ViT/Whisper encoder stacks |
| 178 | Jinja chat templates (minijinja, fuel-limited) compiled into a SEG 5 formatter | Byte-identical to Jinja on 56-64 random conversations each for Qwen2.5, SmolLM2, Phi-3, TinyLlama, Llama-3- and Llama-2-style templates | Templates with tool-call blocks are refused at compile time when they do not verify |
| 183 | Role detection from shapes and storage order only | Exact roles on a real quantised GGUF (GQA) and an MHA layout, including vocab == d_ff | Assumes GGUF/llama storage order |
| 184 | Fact-neuron detection by activation entropy, SEG 4 engram index | 16 planted fact neurons of 64 found and pruned; facts reproduced through engrams; general inputs unchanged | Planted circuits, not a trained model |
| 190 | Built-in math/JSON/tool/code probes, Ed25519-signed scorecard in SEG 0 bound to the SEG 1..7 digest | Oracle 100%, non-answering 0%; changed weights, scores or keys refused | Real-model scores are PC check FM-PC-V-3 |
| 191 | Ledger-filtered distillation of a top-1 MoE teacher into an SSM + NSA student | Held-out MSE **0.144** (ledger) vs 1.18 (poisoned data kept) vs 0.41 (memory-blind linear) | Toy scale; the 600B-to-1B scale is hardware |
| 193 | Per-dimension RoPE frequency factors (LongRoPE form) | Logits equal the source model to 32,768 tokens of distance (explicit rotations) | |
| 196 | Push transcoder (safetensors F32/F16/BF16, GGUF all quant types) plus HF/Ollama pull with host allow-list, SHA-256 pin and redirect policy | Any chunking gives byte-identical output equal to offline decode-then-encode; a wrong digest keeps no file | A real network pull is PC check FM-PC-V-2 |
| 200 | Virtual `.safetensors` / `.gguf` projections of `.nxm` v2; loopback HTTP Range server; read-only FUSE mount (feature `fuse-mount`) | Engine loaders open the mounted files by path with exact tensors; writes refused | Windows mount (WinFsp) is PC check FM-PC-V-4; on Windows the HTTP projection is the fallback |

Evidence: the FM-V run listed in section 8.

## 10. Profile rows (2026-12-08): CAP-938..1168

Every III-V topic (8 per domain) is checked against every profile quality in
`tests/fourth_mode_iii_v_caps.rs` (`grid_*` and `profile_*` tests). Formula: id = domain base (III 938,
IV 1015, V 1092) + quality offset (wire 0, gate 8, provenance 16, SLA 24, savepoint 32, telemetry 40,
tenant 48, canary 56, power 64, divergence 72; divergence exists for topics 0..4 only) + topic.

| Quality | What the test proves on the topic's real state |
|---|---|
| Telemetry (40) | Six progress events published on the shared bus reach `GET /v1/nexus/telemetry/recent` (the route the desktop Live telemetry tab and `nexus-runtime telemetry tail` read) with the bearer token; 401 without it; the last event is the `done` one |
| Tenant (48) | Two tenants' states under one logical key are sealed separately; the other tenant cannot open a blob; a flipped byte is refused; the state restores exactly |
| Power (64) | Batch size scales with the fake sysfs budget (full, low memory, hot, on battery) and the scaled run gives the same result as the full one |
| Divergence (72) | Two replicas that apply the same steps score 0 divergence; a diverged replica is detected and named |

New code for this pass: `balanced_kmeans_decompose` (V topic 2: capacity-constrained cosine k-means over
gate rows, each cluster compiled to page-rounded Cell-Major micro-cells, routed forward over all clusters
equals the dense FFN) and `BackgroundTileCompile` (V topic 7: a worker thread compiles tiles while the
foreground keeps answering through the dense path; resumable state whose digests equal a fresh compile).

## 11. Deep grids (2026-12-08): CAP-3861..6860

Module `crates/nexus-runtime/src/fourth_mode_iii_v_deep.rs` (opt-in) puts each of the 15 deep topics on the
generic record engine (`fourth_mode_deep_record.rs`). Tests: `tests/fourth_mode_iii_v_deep.rs`, one generated
test per (topic, copy); each asserts the topic primitive ran on four framed records (one output line each, no
error, every output passes the topic's independent check), then drives 24 harness columns (column 2 through the real io_uring ring arena) and checks that the
evidence ids equal its doc-line ids. Column 16 (GPU) stays open (120 ids). All 2,880 other ids are ticked by run
[`2026-12-08_045228Z_fourth-mode-caps_03ca40c`](../../HistoryTest/runs/2026-12-08_045228Z_fourth-mode-caps_03ca40c/RUN.md) (FM-V 10,376).

| Topic | Real primitive per record | Independent check |
|---|---|---|
| III 0 BLT codec | `segment_blt_entropy_patches` | Re-implemented patching rule gives the same patch lengths; patches cover the input exactly |
| III 1 Coconut BFS | `step_coconut_latent_bfs` x depth | Frontier within the beam, sorted, latents in (-1, 1) |
| III 2 Titans / MIRAS | `TitansMirasMemory`, `MonetaMemory` | Memory stays on the MEMORA simplex; memorising lowers the p-norm loss |
| III 3 TTT-MLP + GDN-2 | `TttMlp` (new: two-layer MLP fast weights, one inner SGD step per token), `GatedDeltaNet2State` | Second-pass loss below first-pass loss; finite-difference gradient check; unit-gate delta rule recalls the last value |
| III 4 NSA / MLA / Diff | `native_sparse_attention`, `MlaLayer::attend_absorbed`, `differential_attention_step` | Full-coverage NSA equals full attention; absorbed MLA equals the expanded form; A1 - lambda A2 |
| IV 0 CAT grower | `CellAllocationTable` + mitosis | Base cell digests unchanged (append-only), generation and ids consistent |
| IV 1 Mitosis + null-space | `null_space_split` (new) | Children are unit vectors orthogonal to all earlier rows; splits only above the surprise threshold; output unchanged at birth |
| IV 2 Ledger | `ContentLedger` behind an arithmetic verifier | Exactly the wrong claims are refused; chain verifies |
| IV 3 Reflex | `ReflexCompiler` | Fast path exactly where an independent count reaches `min_repeats` |
| IV 4 Lion-4bit | `Lion4BitTrainer` (new: 4-bit momentum codes, 64 MiB ceiling) | Loss falls; momentum bytes = ceil(n/2) + 4 ceil(n/32); an 8 Mi-weight cell is refused |
| V 0 Ollama + GGUF | Real Ollama store on disk, `discover_and_verify_ollama`, `PushTranscoder` (GGUF v2/v3) | Tampered blob refused before transcoding; report matches a rebuilt blob (bytes, SHA-256, shapes, cells, bounded buffering) |
| V 1 k-means FFN | `balanced_kmeans_decompose` | Balanced clusters; all-cluster forward equals dense; planted experts recovered |
| V 2 Linearizer | `LinearizedAttentionState` | Recurrent output equals the parallel form; constant state size |
| V 3 Harvester | `harvest_on_gap`, `teacher_consensus` | Decisions re-derived from entropy and budget; untied plurality of verified answers |
| V 4 Subspace grafter | `subspace_graft` (new: least-squares bridge between hidden sizes) + `graft_chimera` | Grafted tensor reproduces the donor's outputs on the receiver's hidden states; unbridged graft refused; provenance names the bridged donor |

Measured at contract scale only (dimensions 3..64). The 64 MiB Lion ceiling is enforced, not measured on a real
device.
