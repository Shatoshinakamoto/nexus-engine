# W2 results: formats, detection and conversion (real runs)

Workstream W2 of [the real-run test plan](../real-run-test-plan.md) (section 5.2). Run on 2026-11-28 in the cloud
container (Linux x86_64, Rust 1.97, release binaries) with real models from `scripts/real/fetch_models.py`.
Standards touched: NIST SI-10, SI-7, SC-39; OWASP ASVS V5, V12; CWE-20, 125, 200, 400, 754.

## Evidence (HistoryTest runs)

| Run | What | Result |
|---|---|---|
| [`2026-11-28_131214Z_w2-detect-ollama_2b59392`](../../../HistoryTest/runs/2026-11-28_131214Z_w2-detect-ollama_2b59392/RUN.md) | `nexus-detect` + `nexus-ollama` suites incl. 7 real files and real upstream TQ blocks | pass |
| [`2026-11-28_131348Z_w2-sandbox-hub_2b59392`](../../../HistoryTest/runs/2026-11-28_131348Z_w2-sandbox-hub_2b59392/RUN.md) | sandbox escape attempts on real processes, live Hub lookup | pass |
| [`2026-11-28_131527Z_w2-roundtrip_2b59392`](../../../HistoryTest/runs/2026-11-28_131527Z_w2-roundtrip_2b59392/RUN.md) | conversion round trips with load-and-run, tampering, hostile files | **partial**: 32 of 36 pass, 4 known failures |
| [`2026-11-28_133245Z_w2-roundtrip_f74ecca`](../../../HistoryTest/runs/2026-11-28_133245Z_w2-roundtrip_f74ecca/RUN.md) | same driver after the follow-up fixes | 35 of 36 pass, 1 known failure (RRB-W2-08, waits for W1) |
| [`2026-11-28_132800Z_w2-followup-workspace_44f63f3`](../../../HistoryTest/runs/2026-11-28_132800Z_w2-followup-workspace_44f63f3/RUN.md) | `cargo test --workspace` after the follow-up (working tree, see its note) | 982 passed, 0 failed |
| [`2026-11-28_123900Z_w2-fuzz_2b59392`](../../../HistoryTest/runs/2026-11-28_123900Z_w2-fuzz_2b59392/RUN.md) | 9 fuzz targets, 90 s each | pass after fixes |

Models: tiny-llama 260K and 15M (F32/Q8_0/Q4_0), SmolLM2-135M-Instruct (safetensors BF16 and GGUF F16/Q8_0/Q4_K_M),
a real BitNet TQ2_0 GGUF (`nid811/ggml-model-TQ2_0.gguf@67c7ca0c`, sha256 `b9e95bba...8469`) and one real TQ1_0 tensor
(`blk.0.attn_k.weight`, Llama-3-8B ternary GGUF `BoscoTheDog/...@61347d16`, cut out by HTTP range, sha256 `5810c3c9...5323`).
The last two are cached by hand under `w2-bitnet-large-tq2_0/` and `w2-tq1_0-tensors/` in the model cache; they are not
yet in `models.lock.json` (W1 owns that file).

## What was covered and how it came out

- **Detection and tagging** (`crates/nexus-detect/tests/real_models.rs`): 7 real files tagged end to end, folder scan of
  the whole model cache, truncated and renamed real files, unknown architecture stays unknown. Pass after RRB-W2-01.
- **Round trips** (`tests/fixtures/w2/real_run_w2.py`): GGUF to `.nexus` at f16/q8_0/q4_0 (greedy-token agreement with
  the f16 build: q8_0 0.90 and 0.74, q4_0 0.38 and 0.32; floors 0.7 and 0.3), safetensors folder and GGUF F16 of the same
  model give identical q8_0 output (agreement 1.00), `.nexus` and embedded `.nxm` v2 give identical tokens, composite
  import then unpack is byte-identical. Every converted file was loaded and run by `nexus-runtime`.
- **TQ1_0 / TQ2_0 bridge** (`crates/nexus-ollama/tests/real_tq_bridge.rs`): three real TQ2_0 tensors and one real
  TQ1_0 tensor decode to valid ternary blocks, bridge to NEXUS exactly, return to the identical upstream bytes, and match the
  dequantized matrix-vector product. Truncated buffers refused. Pass.
- **Hostile and tampered files**: GGUF count bomb, safetensors header bomb, overlapping offsets, traversal name, pickle,
  renamed GGUF, truncation at 5 points, manifest and digest flips: all refused with typed errors, no panic.
- **Sandbox** (`sandboxed_converter.rs`, 6 real-process tests): no socket, ptrace, execveat, clone3, unshare; 16 GiB
  allocation fails; garbage output refused; a good converter accepted. Found the hang RRB-W2-10 (fixed).
- **Fuzz**: all 9 targets clean for 90 s each after fixes.
- **Live Hub lookup**: real lookup of `HuggingFaceTB/SmolLM2-135M-Instruct` through the opt-in HTTPS transport, cache hit
  with a dead transport, consent, offline and allow-list refusals, missing repository, hostile URLs. Pass.

## Bug ledger (W8 will copy these into `bug-ledger.md`)

| Id | Severity | Status | Found by | What |
|---|---|---|---|---|
| RRB-W2-01 | medium | fixed | real_models | Tied-embedding decoders (SmolLM2, Qwen2.5-0.5B, Llama-3.2) have no `lm_head.weight`; the decoder fingerprint required it, so a real SmolLM2 safetensors came out with no task. Now found with stricter evidence and lower confidence. Tests in `fingerprint.rs` and `fingerprints.rs`. |
| RRB-W2-02 | low | fixed 2026-12-26 | real_models | GGUF without `general.file_type` (llama2.c converters) reports encoding `unknown`, although the tensor table shows F32. Honest, listed in `unknowns`; could be derived from tensor types. Needs `RecordInput` to carry tensors (touches `server.rs`, `remote_records.rs`). |
| RRB-W2-03 | high | fixed | fuzz_folders | `parse_json_no_dup_top` panicked on a `""` key (slice start after end) and treated every depth-1 string VALUE as a key, so `{"a":"x","b":"x"}` was refused as a duplicate. Regression tests added; crash input is a corpus seed. |
| RRB-W2-04 | high | **fixed 2026-11-28 (follow-up)** | R4 | `nexus-ollama compile-nxm` (UNX-CON-13) writes an eight-segment `.nxm` that `nexus-runtime` cannot load ("Micro-Cell metadata without compiled text-generation weights"): no tokenizer or executable manifest. `compile --format nxm-v2` does load and run. Row UNX-CON-13 is marked Met although the file does not run. Fix: `compile-nxm` now stores the runnable `.nexus` v1 in SEG 6 (named by SEG 1 `executable_segment`), inside the Merkle root; `universal.rs` finds it, so `engine.rs` needed no change. Costs about one more copy of the weights (the 64 MiB cap still applies). Test in `nxm_compile_integration.rs`. |
| RRB-W2-05 | medium | fixed | R5 | A bare safetensors without `config.json` compiled with a guessed head count of 4 and failed at load ("matvec shape mismatch"). Now refused with a clear message. |
| RRB-W2-05b | medium | **fixed (follow-up)** | R5 | `composite-unpack` returns the weights and tokenizer but not `config.json`, `generation_config.json`, `tokenizer_config.json`, `special_tokens_map.json`: the composite was not lossless for a folder. Fix: folder import keeps small top-level JSON files as `data` components, so unpack returns them (driver R5-meta passes). |
| RRB-W2-06 | high | fixed | real TQ2_0 | A real BitNet b1.58 GGUF (`attn_sub_norm`, `ffn_sub_norm`) compiled and ran as plain llama and produced fluent garbage (". help. help."). Now refused with a named reason. |
| RRB-W2-07 | low | fixed | R6, R7 | Digest and "unrecognized format" errors carried the absolute file path (CWE-200). Now the file name only. |
| RRB-W2-08 | medium | **half fixed** | R6 | `.nexus` v1 loads zero-copy and only the manifest digest is checked: a flipped weight byte loads and runs. Follow-up: the manifest now records `payload_sha256` (compile writes it; old files report `NotRecorded`) and `NexusFile::verify_payload_digest` fails closed on a mismatch (test in `compiler_integration.rs`). Still open: the runtime must call it (W1's `verify_weights`); the driver case R6-flip-weights stays a known failure until then. |
| RRB-W2-09 | low | **fixed (follow-up)** | R6 | Bytes appended after the payload of a standalone `.nexus` are refused at open (an embedded `.nxm` range is page-padded and is not checked this way). |
| RRB-W2-10 | high | fixed | sandbox tests | An idle converter (or one flooding stderr) hung the runtime forever: `RLIMIT_CPU` does not bound idle time and the stderr pipe was no longer drained. Added a wall-clock limit (1800 s default) and a draining reader. |

## Not covered (be honest)

- Real Ollama store, ComfyUI/A1111/Optuna image stores, DDUF, ONNX and zip/tar on real files: only synthetic fixtures
  were run (no real samples are in the model cache yet).
- safetensors to GGUF to safetensors: there is no GGUF writer in the repository, so that round trip cannot run.
- GGUF to `.nxm` to GGUF and `.nxm` v2 to v2.1 upgrade: no command exists for the return direction or the upgrade; the
  composite path round-trips the original bytes instead.
- Quantization quality is measured as greedy-token agreement, not perplexity (the runtime CLI exposes no logits).
- A real pickle conversion in the sandbox: no converter ships; the tests use real stand-in converters.
- Windows and GPU: W7.
