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
- **Open on purpose:** CAP-098 (latent consistency decoding), 114 (telemetry visualisation), 142 (power
  sensing), 155, 166, 177, 178, 183, 184, 190, 191, 193, 196 (network pulls), 200 (FUSE mount); grid topics
  FFN k-means decomposer (1094) and background compile (1099); all telemetry, multi-tenant, power and
  divergence columns.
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
- PC checks: FM-PC-III-1, FM-PC-IV-1, FM-PC-V-1 in [`docs/qa/single-pc-pass-2026-12.md`](../qa/single-pc-pass-2026-12.md).
