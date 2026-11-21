# Validation and source audit: 20261120-154538

**Evidence status:** retrospective audit, not a release certification. See the [deep source follow-up](./20261120-deep-source-followup.md) for additional high-priority API, privacy and file-publication findings, and the [capability architecture and experiment roadmap](../track2/agent-capability-roadmap.md). The four latest model gates failed even though the other 33 gates passed. Scores and timing below are measurements of this particular dirty Windows checkout and workload, not a guarantee for the current branch.

## Scope, provenance and limitations

The locally supplied bundle `google_drive/20261120-154538.zip` has SHA-256 `6855cfd91fccc4586b42f279054f615415af00c9026c057c015ab40bc84dff73`; its archive has 496 file entries including 37 root gate logs, structured suite reports, per-model reports, command captures and scratch outputs. See `summary.json` for commands/times, `live-model/01`–`04/live-model-validation.json` for every check and the per-check files for actual outputs. It is not committed: it contains local paths and potentially sensitive prompt IDs, logs and outputs. Keep it access-controlled and review/redact before sharing. This report surveys gate outcomes, all 156 named model checks, relevant nested error/stream/telemetry evidence, passed-gate limitations, and the related implementation; it is not a line-by-line forensic proof that every artifact, transitive dependency, or possible defect has been found. The previous `20261120-045941.zip` was reviewed earlier but is not in this workspace; comparisons to it below rely on that earlier review, not a repeat inspection.

The recorded machine was Windows 11, 24 logical CPUs, about 102.998 GB installed and 76.598 GB available physical memory at the snapshot; output volume had about 696 GB free. Display inventory listed Radeon RX 580 2048SP and RX 7900 XT, with `AdapterRAM` values subject to Windows' reporting limitation. `gpu_probe` was unavailable. Display inventory establishes neither usable WGPU compute nor actual allocation, individual VRAM capacity, peer access, or combined memory.

The Windows checkout reported branch `main`, HEAD `1504eaf9fdb9fe3445056b37bae57a3a893d2ae7`, with a very large modified worktree and untracked files. Consequently HEAD does **not** identify the tested source tree and cannot establish whether any particular current-branch fix caused a result. The local audit is on branch based on `990527c834bede5113aee61857e639eebff27ea8` with subsequent uncommitted validation changes. Re-run from a clean pinned checkout, record status and exact binaries/hashes, and archive an explicit patch or source snapshot if a dirty tree is unavoidable. Bundle timestamps report 2026-11-20 UTC as captured by that host; they are not an independently verified clock.

## What succeeded, and what it does not mean

- Summary: **33/37 passed, 4/37 failed**; failures are the four live-model lanes. Full gate list and 39 checks per model appear below. Compiling, inspecting and `/api/tags` succeeded for each: these are not evidence that generation, parity, or model-supported tools work.
- Four-tier E2E reports **234/234**, but includes mock and synthetic workloads (e.g. T3-17–20 and T4-06–09); it is not a 234-case real-model correctness or hardware benchmark. `benchmarks/baseline-runner/src/runner.ts` hardcodes example latency, Track 2 speedup/active/memory numbers, and uses a character-based token estimator; its “live” label alone does not turn those values into measured inference. Do not cite those as product speedups. See [runner source](../../benchmarks/baseline-runner/src/runner.ts).
- Tier 5 report explicitly calls itself **initial subset; Gate H incomplete**. Node gateway tests include real local stdio and SSE servers; separate Rust↔gateway smoke records six passes including one call, a sequential workflow and denial of caller-authorized destructive actions. These are useful scoped integration results on the dirty checkout, not comprehensive adversarial, deployment, remote-server or production security certification. `npm ci` ran `--no-audit`; a green install is not an audit of dependency vulnerabilities.
- Workspace and all-target Cargo runs passed with four real-hardware tests ignored each: three runtime adapter/inference tests and one prepared-Q8 test. The Windows native-benchmark unit gate ran eight tests with one skipped because its subprocess fixture uses a Unix shebang; add a platform-neutral fixture before claiming this path is tested on Windows. The GPU validation *unit* gate tests the diagnostic wrapper, not a physical adapter. The printed `shard_buffer` panic/backtrace is deliberately caught by its unwind/drop test and the suite reports success; not a production crash. The `OFFLINE` CLI test output is a deliberate status in an otherwise passing test, not evidence a live proxy is operational. The E2E gate's console log itself says output truncated; the JSON report is the structured full-result record.
- The captured four live tests use Q8_0, not ternary. Their inference was CPU (`gpu_q8_matvecs=0` where generation succeeded); direct Ollama hardware placement is not established. No matched GPU, dual-GPU or ternary model benchmarks are present. Prior synthetic RoPE microbenchmark and toy router results are not end-to-end model results.

## Model results and issue analysis

Requested settings: temperature 0, `num_predict=64`, seed 42, top-k 40, top-p 0.9, repeat penalty 1.0, Ollama context 4096. Native and Ollama effective internals, token counting and stopping may differ. Middleware injects additional context; the direct client request is not the final prompt the middleware sends. Compare sources only under matched effective settings and token IDs.

Strict answer counts are out of six in order: **direct Ollama / middleware / native raw CLI / native chat CLI / native HTTP chat**.

| Model | Entire lane passed / failed (39 checks) | Strict six-question counts | Interpretation |
|---|---:|---|---|
| Llama 3.2 1B | 16 / 23 | 1 / 4 / 0 / 1 / 1 | Direct and native chat matched all six answer strings after whitespace trimming, including wrong answers; raw is not chat. Middleware differs in context and improved some items, not a matched proof of superiority. |
| Gemma 4 12B | 9 / 30 | 1 / 1 / 0 / 0 / 0 | Explicit unsupported native model semantics, including per-layer sliding/global attention geometry; HTTP 422. Direct/middleware five non-arithmetic requests exhausted 64 tokens in thinking with empty answer content. |
| Codestral 22B | 17 / 22 | 2 / 2 / 1 / 2 / 2 | Native chat and direct answer text match after trimming on these six; strict exact-match rejects verbose responses even when they contain an answer. Some stopped by length. Middleware changes results, including a false logical answer. |
| Qwen3-Coder 30B | 36 / 3 | 6 / 5 / 4 / 6 / 6 | Native chat matches direct on six small tests; raw fails two, middleware rejects quoted `'cba'`. CPU MoE expert counts observed; not broader parity or GPU execution. |

Reported prompt token **counts** match direct versus native chat for Llama, Codestral and Qwen on all six. This does not demonstrate identical prompt token IDs; independent Ollama token IDs were not captured. Generated-token counts differ even for matching answer text (e.g. stopping/special-token counting). The earlier bundle reported Llama 1/4/0/3/3, Gemma 1/1/0/0/0, Codestral 2/2/1/2/2 and Qwen 6/5/4/1/1. Qwen is better in this later observation, but changed checkout/settings and small sample prevent a causal or generalized conclusion.

### Prompt-level outcomes

Expected exact outputs are marker `NEXUS_LIVE_OK_7319`, arithmetic `42`, sum-of-squares `14`, box `coin`, syllogism `yes`, reverse string `cba`. A strict failure is not automatically a semantic failure: explanations, punctuation and quotation can be valid or partly valid while violating the requested output format. A bare wrong result remains wrong. Full captured strings and reasoning text are in the per-check bundle evidence.

| Model | Marker | Arithmetic | Python sum | Box | Logic | String |
|---|---|---|---|---|---|---|
| Llama direct/native chat | marker | `142` wrong | `-36` wrong | `penny` not exact | `no` wrong | `'abc'` wrong |
| Llama middleware | marker | `42` | `2` wrong | `coin` | `yes` | `abc[::-1]` wrong |
| Llama native raw | explanation around marker | `47.` wrong | explanation, length | `coin.` not exact | `yes.` not exact | explanation, length |
| Gemma direct/middleware | empty content, length | `42` | empty, length | empty, length | empty, length | empty, length |
| Gemma native raw/chat/HTTP | unsupported | unsupported | unsupported | unsupported | unsupported | unsupported |
| Codestral direct/native chat | marker | `42` | explanation, length | explanation containing coin | explanation containing yes | explanation containing cba |
| Codestral middleware | marker plus explanation, length | `42` | `14` plus explanation, length | `coin` | `No` plus explanation, length (wrong) | explanation containing cba, length |
| Codestral raw | marker | explanation with 42 | explanation, length | explanation containing coin | `No` plus explanation (wrong) | explanation containing cba, length |
| Qwen direct/native chat | marker | `42` | `14` | `coin` | `yes` | `cba` |
| Qwen middleware | marker | `42` | `14` | `coin` | `yes` | `'cba'` not exact |
| Qwen raw | marker | `42` | continuation/incorrect expression, length | `coin` | `yes` | continuation `cbadef` |

Native streaming passed for Llama, Codestral and Qwen; Gemma returned 422. Middleware streaming passed Llama and Qwen; Codestral returned additional text and failed the strict marker, and Gemma exhausted reasoning budget without the required nonempty answer. Streaming tests do not prove structured tools or cancellation behavior for all clients.

### Conversion storage and metrics

| Model | Source bytes | Q8 `.nexus` file bytes | Approx file GiB | Ternary tensors |
|---|---:|---:|---:|---:|
| Llama | 1,313,251,456 | 1,318,574,144 | 1.23 | 0 |
| Gemma | 7,365,558,464 | 12,665,962,560 | 11.80 | 0 |
| Codestral | 12,568,387,584 | 23,640,562,624 | 22.02 | 0 |
| Qwen | 18,550,716,416 | 32,452,836,992 | 30.22 | 0 |

Outputs total 70,077,936,320 bytes ≈65.27 GiB, excluding staging and source. Three compact source models expand substantially on conversion to Q8. The conversion report's source/target **tensor payload** ratio is approximately 0.582, 0.532 and 0.572 for Gemma, Codestral and Qwen respectively; do not confuse those with exact full-file ratios or savings. Tensor cosine is reconstruction versus decoded source tensor; high scores are useful numerical indicators, not behavioral accuracy, native execution proof, or equivalence to an original unquantized model. Source might already be quantized. `compiler.rs` computes the aggregate as an unweighted per-tensor mean, so also inspect worst tensors, per-role MSE and perplexity.

### Observed CPU timing, not a benchmark ranking

The native chat JSON reports generated count / total inference time (including prefill, excluding model loading and prompt tokenization). Its `ttft_ms` is time to the first sample, not necessarily first visible output; see the [GPU and timing addendum](20261120-gpu-timing-source-addendum.md). Across the six prompts Llama showed ~0.159–1.556 generated tokens/s and TTFT ~4.50–6.41 s; Codestral ~0.038–0.313 tokens/s and TTFT ~49.36–80.18 s; Qwen ~0.067–0.715 tokens/s and TTFT ~10.47–15.02 s. These are single trials with different prompts and output lengths (often 1–2 tokens), so they are **not** steady-state decode rates or fair cross-model speed comparisons. Gemma has no native timing. Example Qwen marker: 52,934 CPU matvecs, zero GPU matvecs; 14,592 experts evaluated and 218,880 skipped, aggregate over prefill and decode. The telemetry's `active_param_ratio` around 0.10984 is an estimate based on the plan, not a measured GPU occupancy or direct proof of quality. Compare repeated identical workloads, measured loading, prefill, decode and quality separately.

## GPU and hybrid support, per model

| Model | Observed native CPU | Observed native GPU / dual GPU | Current-source experimental single-Q8-tensor path |
|---|---|---|---|
| Llama | generates, strict 1/6 chat | zero GPU operations; no dual run | Potentially eligible **only** for a reached 2-D Q8_0 tensor meeting device/shape/budget limits; not hardware-tested for this model. |
| Gemma | load explicitly unsupported | none; no dual run | Blocked by native semantics even if a tensor is eligible; no inference claim. |
| Codestral | generates, strict 2/6 chat | zero GPU operations; no dual run | Same conditional eligibility; not tested for this model. |
| Qwen | generates, strict 6/6 chat on these cases; MoE routed | zero GPU operations; no dual run | Same conditional eligibility; choose a tensor actually reached; selected expert may not be hit. Not tested for this model. |

[GPU inference](../../crates/nexus-runtime/src/gpu_inference.rs) opts in to one 2-D Q8_0 matrix on one WGPU adapter; other operations are CPU, buffers are reused but input upload, synchronization and output readback occur per matvec. Invalid device, tensor, limits or execution fail explicitly; no silent fallback. Estimated buffer budget excludes driver/staging/total VRAM. The chosen tensor can be unreachable; use actual matvec counts. CLI `run` and `bench` accept the option; do not assume the HTTP server enables it. Advisory [tier planning](../../crates/nexus-runtime/src/hardware.rs) is not placement: its default 512 MiB proposed GPU budget is not measured VRAM and Windows RAM probe currently falls back to 4 GiB total/2 GiB available. `gpu-test` tests tiny kernels and `gpu-q8-model-test` can split rows of one real Q8 tensor across selected adapters with parity checks, but neither runs multi-GPU generation. Separate ternary WGPU may silently fall back to CPU on failure; explicitly strict diagnostics are needed to establish actual device execution. Adapter indices are transient; multiple APIs may expose the same physical GPU and even dissimilar identities do not prove independence.

## Three Nexus formats: implemented versus intended

A later request adds a proposed fourth, system-level [`nexus-evidence` mode](../track2/nexus-evidence-mode.md); it does not change the observed status of the three tensor-format tracks below.

| Requested path | Current implementation | Latest evidence / missing |
|---|---|---|
| **Nexus Safetensors / source** | Safetensors single/sharded import, sibling configuration/tokenizer parsing and conversion into native `.nexus` v1 exist in [reader](../../crates/nexus-ollama/src/safetensors.rs) and compiler. A small valid safetensors outer-file prototype holds one original F32 matrix plus metadata. | No full source-preserving safetensors-backed LLM executor or single-file three-mode v2 product. Latest real models came from Ollama/GGUF, not a full safetensors model conversion. Preserving weights and reproducing semantics are distinct. |
| **Nexus Safetensors ternary** | [Toy prototype](../../research/weight-compiler/prototype_unified_container.py) stores separate U8 2-bit codes, F32 grouped scales, graph and source matrix in a safetensors file. Research Python compiler separately creates ternary manifests. | Bounded toy tests only; not a full checkpoint converter, v2 schema, safe production graph store, runtime, or real-model quality benchmark. Standard safetensors knows physical tensor types, not ternary arithmetic. |
| **Nexus native ternary** | Existing native v1 compiler policies and grouped ternary CPU/SIMD kernels and runtime paths; separate global-scale WGPU primitive. | Synthetic integration coverage does not prove real-model ternary quality or native GPU use. Current four models were Q8, **zero ternary tensors**, and cannot support ternary speed/accuracy claims. |

Native `.nexus` v1 and safetensors are different wire formats. Grouped ternary uses 2 physical bits/weight plus F32 scales, padding and non-ternary layers; `log2(3)` ≈1.585 is information content, not whole-model file size. The toy separate codes/scales layout is not the v1 concatenated `[scales || codes]` layout without an explicit compatible adapter. The research `--calibrate` performs SVD analysis; it is not evidence of trained low-rank compensation or quality restoration. [Universal model design](../track2/universal-model-design.md) specifies the three proposed modes and source/ternary size tradeoffs.

## Findings and prioritized remediation

Priority is proposed engineering order, not an assigned person or a proven root cause. Named teams are suggested owners.

| ID | Priority / suggested owner | Evidence and risk | Next step / exit evidence |
|---|---|---|---|
| A1 | P0 Release engineering | Dirty, unidentified tested tree; 4 live gates fail. Cannot release on 234/234 alone. | Clean pinned revision, exact binary/model hashes, complete environment/effective options and archived reports. Keep failures visible. |
| A2 | P0 Runtime architecture | Gemma 4 is deliberately blocked, not a transient HTTP bug. | Capture layer-wise graph/attention/window, norms/rope, tokenizer and sampling; implement or continue explicit rejection; compare layer outputs/logits/long context against reference and rerun full lane. |
| A3 | P0 Inference + evaluation | Llama's shared wrong answers, Codestral strict vs semantic mismatch, Qwen raw continuation, middleware's changed context. | Separate exact contract, semantic correctness and parity tests; reference prompt IDs, logits/top-k and stopping; blinded larger held-out tasks with matched contexts. Do not normalize away wrong answers. |
| A4 | P1 Runtime + validation | Token counts alone differ from IDs; generated counts/termination differ; renderer coverage is specific and tool metadata incomplete. | Capture source and native rendered bytes, token IDs and special/EOS/stop decisions where available; test multilingual, Unicode, control-token injection, prefill, multi-turn and structured tools. Report unavailable IDs honestly. |
| A5 | P1 Validation | Gemma reasoning consumes output budget; strict scorer conflates empty/length and semantic/format failure. | Preserve thinking/finish and partial-stream evidence; separately run larger budget or explicit think-off if supported, compare behavior without claiming native support. |
| A6 | P1 GPU | No hardware-test evidence, single tensor is synchronous hybrid, dual generation absent. | Run ignored tests and strict diagnostics on identified real adapters; test actual Q8 tensor and multi-token forward, record device counters, CPU reference, failures, VRAM and measured speed. Never infer success from planner. |
| A7 | P1 Perf | No matched speed/quality/resource benchmark; baseline-runner uses fixed illustrative figures. | Label all mock numbers prominently; implement recorded actual comparative runs and confidence ranges, with end-to-end, prefill/decode, I/O and memory. |
| A8 | P1 Storage/integrity | v1 manifest SHA-256 verifies manifest, not tensor payload authenticity; source digest verification is optional for Ollama. | Add bounded chunk payload hashes, trusted signatures/keys, authenticated provenance and corruption tests; distinguish integrity from authenticity. Avoid describing v1 as fully cryptographically verified. |
| A9 | P1 Model formats | Only Q8 real-model evidence; safetensors-based three-mode v2 is a toy/proposal. Three models expand significantly. | Measure per-source, per-format bytes, tensor parity and held-out task quality; test safetensors ecosystem compatibility and native ternary separately before any product claim. |
| A10 | P1 Security + platform | MCP smoke and Gate H subset are limited; tool response and retrieved text are untrusted; static grants are not per-action user consent. | Threat-model, complete adversarial lanes, enforce independently trusted scopes and approval; isolate execution; test injection, schema drift, path races, egress and audit. |
| A11 | P1 Runtime | Windows memory fallback and advisory GPU/RAM tiering can mislead, mmap doesn't cap RSS; copied shard scrubbing doesn't clear source pages. | Implement real cross-platform resource telemetry and bounded accounting, test real peaks, pressure, page cache, allocations and OOM behavior. |
| A12 | P2 Documentation | [Format spec](../specs/nexus-format.md) describes broad native execution and cryptographic verification as goals; [MCP guide](../MCP-GATEWAY.md) says bridge uncompiled despite the later dirty-tree live smoke; [Track 2 README](../track2/README.md) says no inference runtime although F-23 exists; [ternary spec](../features/nexus-ternary-kernels.md) implies small loss and SVD compensation. | Reconcile each with implementation and scoped evidence, remove unqualified capability/security/performance claims. Dirty-tree smoke is not a clean-build verification of this branch. |
| A13 | P2 Compiler | Safetensors import and generic family mappings cannot prove full family/operator compatibility; a model can compile and list but fail generation. | Per-architecture required-operator compatibility report and fail closed; actual supported source-model tests with tokenizer/sidecars and no silent generic substitution. |
| A14 | P2 Research | Routed F32 SwiGLU uses caller-supplied router, borrowed full matrices and is not connected to inference; toy router uses synthetic data. | Prove held-out real layer/logit/task quality, count router/IO overhead, and integrate only behind explicit experimental flag. |
| A15 | P2 Observability/privacy | Prompt IDs, reasoning, local paths, traces and raw tool output can expose sensitive data; separate stdout/stderr cannot reconstruct ordering. | Opt-in capture, retention/redaction/access policy and provenance; collect time-correlated sanitized events if interleaving matters. |
| A16 | P2 Validation | The Windows native-benchmark suite skipped its Unix-shebang subprocess fixture, so a passing gate does not exercise that exact end-to-end report-writing path on Windows. | Replace with a portable Windows-compatible subprocess fixture and verify success, failure, timeout, interruption and atomic report behavior on both OS families. |

The updated local validation harness now preserves native CLI failure details, handles malformed telemetry, and documents privacy; these are uncommitted changes and were Python-tested locally, not part of the Windows evidence. A later source follow-up added warnings and corrected several of the documentation mismatches identified in A12, including the format, MCP, Track 2 and ternary pages; this does not resolve the underlying implementation or clean-revision verification. See the [deep source follow-up](./20261120-deep-source-followup.md) for additional findings B1–B14.

## Reproduction and next benchmark run

Use [Windows validation instructions](../../scripts/windows/README.md) as the source of command syntax; first check cached models, backups, disk, thermals and available memory. The last set of four Q8 outputs required ≈65.27 GiB on its own; leave significant extra for temporary staging, build and page cache. The documented 65,536 MiB planner input is not a hard cap. A safer sequence is one model at a time, a clean build, CPU baseline first, then the real-adapter ignored tests and `gpu-test`; see GPU model-tensor and explicit `--gpu-q8-tensor` examples there. If GPU diagnostic fails or reports no hardware, stop the GPU claim, not the audit.

Record cold and warm load, TTFT, prefill throughput, decode inter-token p50/p95 and throughput, end-to-end task time, output IDs/finish reason, quality, RSS/commit, KV bytes, per-device allocation/usage and power/thermals, I/O and disk space. For CPU vs single-GPU hybrid vs eventual two-device execution use the **same model bytes, prompt, tokenization, sampling, context, output length and number of repetitions**, and report device-resident operations and setup/transfer times. Compare full output correctness and tolerances before throughput; repeat and report median/range and failures. A dual-adapter tensor test is not a dual-GPU LLM benchmark. `scripts/benchmark-native.py` is currently CPU-only, starts a process per trial, requires complete fixed-length output for rate assessment, and its one-prompt variant signature is not broad quality evidence. The [companion roadmap](../track2/agent-capability-roadmap.md) defines the experiment matrix and stopping rules.

## Complete gate and check inventory

The following tables are transcribed programmatically from the archive's structured summaries; names and statuses preserve the original strict grading. See individual log files within the ZIP for command arguments and raw failure evidence. No raw prompt IDs or private local paths are copied here.

### Root gates

| # | Gate | Status | Exit | Bundle log |
|---:|---|---|---:|---|
| 01 | `git-branch` | passed | 0 | `01-git-branch.log` |
| 02 | `git-commit` | passed | 0 | `02-git-commit.log` |
| 03 | `node-version` | passed | 0 | `03-node-version.log` |
| 04 | `npm-version` | passed | 0 | `04-npm-version.log` |
| 05 | `rustc-version` | passed | 0 | `05-rustc-version.log` |
| 06 | `cargo-version` | passed | 0 | `06-cargo-version.log` |
| 07 | `python-version` | passed | 0 | `07-python-version.log` |
| 08 | `npm-ci` | passed | 0 | `08-npm-ci.log` |
| 09 | `npm-build` | passed | 0 | `09-npm-build.log` |
| 10 | `npm-typecheck` | passed | 0 | `10-npm-typecheck.log` |
| 11 | `npm-tests` | passed | 0 | `11-npm-tests.log` |
| 12 | `electron-desktop-tests` | passed | 0 | `12-electron-desktop-tests.log` |
| 13 | `rustfmt-check` | passed | 0 | `13-rustfmt-check.log` |
| 14 | `cargo-clippy` | passed | 0 | `14-cargo-clippy.log` |
| 15 | `cargo-release-build` | passed | 0 | `15-cargo-release-build.log` |
| 16 | `cargo-workspace-tests` | passed | 0 | `16-cargo-workspace-tests.log` |
| 17 | `cargo-all-target-tests` | passed | 0 | `17-cargo-all-target-tests.log` |
| 18 | `tier5-rust-policy` | passed | 0 | `18-tier5-rust-policy.log` |
| 19 | `python-compileall` | passed | 0 | `19-python-compileall.log` |
| 20 | `toy-learned-shard-router-tests` | passed | 0 | `20-toy-learned-shard-router-tests.log` |
| 21 | `live-model-validation-unit-tests` | passed | 0 | `21-live-model-validation-unit-tests.log` |
| 22 | `native-benchmark-unit-tests` | passed | 0 | `22-native-benchmark-unit-tests.log` |
| 23 | `gpu-kernel-validation-unit-tests` | passed | 0 | `23-gpu-kernel-validation-unit-tests.log` |
| 24 | `e2e-harness-regression-tests` | passed | 0 | `24-e2e-harness-regression-tests.log` |
| 25 | `coverage-audit` | passed | 0 | `25-coverage-audit.log` |
| 26 | `e2e-suite-structure` | passed | 0 | `26-e2e-suite-structure.log` |
| 27 | `gguf-converter-tests` | passed | 0 | `27-gguf-converter-tests.log` |
| 28 | `python-track2-dependencies` | passed | 0 | `28-python-track2-dependencies.log` |
| 29 | `weight-compiler-tests` | passed | 0 | `29-weight-compiler-tests.log` |
| 30 | `unified-container-prototype-tests` | passed | 0 | `30-unified-container-prototype-tests.log` |
| 31 | `tier5-adversarial` | passed | 0 | `31-tier5-adversarial.log` |
| 32 | `rust-gateway-live-integration` | passed | 0 | `32-rust-gateway-live-integration.log` |
| 33 | `e2e-four-tiers` | passed | 0 | `33-e2e-four-tiers.log` |
| 34 | `live-ollama-model-validation-01` | failed | 1 | `34-live-ollama-model-validation-01.log` |
| 35 | `live-ollama-model-validation-02` | failed | 1 | `35-live-ollama-model-validation-02.log` |
| 36 | `live-ollama-model-validation-03` | failed | 1 | `36-live-ollama-model-validation-03.log` |
| 37 | `live-ollama-model-validation-04` | failed | 1 | `37-live-ollama-model-validation-04.log` |

### 01: `llama3.2:1b` — 39 checks

| Check | Status |
|---|---|
| `ollama_daemon_and_cached_model` | passed |
| `ollama_direct_exact_marker` | passed |
| `ollama_direct_simple_arithmetic` | failed |
| `ollama_direct_python_code_reasoning` | failed |
| `ollama_direct_context_retrieval` | failed |
| `ollama_direct_logical_reasoning` | failed |
| `ollama_direct_code_string_result` | failed |
| `nexus_proxy_live_ollama_startup` | passed |
| `middleware_api_tags_upstream_connection` | passed |
| `middleware_chat_exact_marker` | passed |
| `middleware_chat_simple_arithmetic` | passed |
| `middleware_chat_python_code_reasoning` | failed |
| `middleware_chat_context_retrieval` | passed |
| `middleware_chat_logical_reasoning` | passed |
| `middleware_chat_code_string_result` | failed |
| `middleware_streaming_ndjson` | passed |
| `ollama_local_store_model_inspection` | passed |
| `ollama_model_to_nexus_compile` | passed |
| `converted_model_prompt_exact_marker` | failed |
| `converted_model_prompt_simple_arithmetic` | failed |
| `converted_model_prompt_python_code_reasoning` | failed |
| `converted_model_prompt_context_retrieval` | failed |
| `converted_model_prompt_logical_reasoning` | failed |
| `converted_model_prompt_code_string_result` | failed |
| `converted_model_chat_exact_marker` | passed |
| `converted_model_chat_simple_arithmetic` | failed |
| `converted_model_chat_python_code_reasoning` | failed |
| `converted_model_chat_context_retrieval` | failed |
| `converted_model_chat_logical_reasoning` | failed |
| `converted_model_chat_code_string_result` | failed |
| `converted_runtime_http_server_startup` | passed |
| `converted_runtime_api_tags` | passed |
| `converted_runtime_http_exact_marker` | passed |
| `converted_runtime_http_simple_arithmetic` | failed |
| `converted_runtime_http_python_code_reasoning` | failed |
| `converted_runtime_http_context_retrieval` | failed |
| `converted_runtime_http_logical_reasoning` | failed |
| `converted_runtime_http_code_string_result` | failed |
| `converted_runtime_http_streaming` | passed |

### 02: `gemma4:12b` — 39 checks

| Check | Status |
|---|---|
| `ollama_daemon_and_cached_model` | passed |
| `ollama_direct_exact_marker` | failed |
| `ollama_direct_simple_arithmetic` | passed |
| `ollama_direct_python_code_reasoning` | failed |
| `ollama_direct_context_retrieval` | failed |
| `ollama_direct_logical_reasoning` | failed |
| `ollama_direct_code_string_result` | failed |
| `nexus_proxy_live_ollama_startup` | passed |
| `middleware_api_tags_upstream_connection` | passed |
| `middleware_chat_exact_marker` | failed |
| `middleware_chat_simple_arithmetic` | passed |
| `middleware_chat_python_code_reasoning` | failed |
| `middleware_chat_context_retrieval` | failed |
| `middleware_chat_logical_reasoning` | failed |
| `middleware_chat_code_string_result` | failed |
| `middleware_streaming_ndjson` | failed |
| `ollama_local_store_model_inspection` | passed |
| `ollama_model_to_nexus_compile` | passed |
| `converted_model_prompt_exact_marker` | failed |
| `converted_model_prompt_simple_arithmetic` | failed |
| `converted_model_prompt_python_code_reasoning` | failed |
| `converted_model_prompt_context_retrieval` | failed |
| `converted_model_prompt_logical_reasoning` | failed |
| `converted_model_prompt_code_string_result` | failed |
| `converted_model_chat_exact_marker` | failed |
| `converted_model_chat_simple_arithmetic` | failed |
| `converted_model_chat_python_code_reasoning` | failed |
| `converted_model_chat_context_retrieval` | failed |
| `converted_model_chat_logical_reasoning` | failed |
| `converted_model_chat_code_string_result` | failed |
| `converted_runtime_http_server_startup` | passed |
| `converted_runtime_api_tags` | passed |
| `converted_runtime_http_exact_marker` | failed |
| `converted_runtime_http_simple_arithmetic` | failed |
| `converted_runtime_http_python_code_reasoning` | failed |
| `converted_runtime_http_context_retrieval` | failed |
| `converted_runtime_http_logical_reasoning` | failed |
| `converted_runtime_http_code_string_result` | failed |
| `converted_runtime_http_streaming` | failed |

### 03: `codestral:22b` — 39 checks

| Check | Status |
|---|---|
| `ollama_daemon_and_cached_model` | passed |
| `ollama_direct_exact_marker` | passed |
| `ollama_direct_simple_arithmetic` | passed |
| `ollama_direct_python_code_reasoning` | failed |
| `ollama_direct_context_retrieval` | failed |
| `ollama_direct_logical_reasoning` | failed |
| `ollama_direct_code_string_result` | failed |
| `nexus_proxy_live_ollama_startup` | passed |
| `middleware_api_tags_upstream_connection` | passed |
| `middleware_chat_exact_marker` | failed |
| `middleware_chat_simple_arithmetic` | passed |
| `middleware_chat_python_code_reasoning` | failed |
| `middleware_chat_context_retrieval` | passed |
| `middleware_chat_logical_reasoning` | failed |
| `middleware_chat_code_string_result` | failed |
| `middleware_streaming_ndjson` | failed |
| `ollama_local_store_model_inspection` | passed |
| `ollama_model_to_nexus_compile` | passed |
| `converted_model_prompt_exact_marker` | passed |
| `converted_model_prompt_simple_arithmetic` | failed |
| `converted_model_prompt_python_code_reasoning` | failed |
| `converted_model_prompt_context_retrieval` | failed |
| `converted_model_prompt_logical_reasoning` | failed |
| `converted_model_prompt_code_string_result` | failed |
| `converted_model_chat_exact_marker` | passed |
| `converted_model_chat_simple_arithmetic` | passed |
| `converted_model_chat_python_code_reasoning` | failed |
| `converted_model_chat_context_retrieval` | failed |
| `converted_model_chat_logical_reasoning` | failed |
| `converted_model_chat_code_string_result` | failed |
| `converted_runtime_http_server_startup` | passed |
| `converted_runtime_api_tags` | passed |
| `converted_runtime_http_exact_marker` | passed |
| `converted_runtime_http_simple_arithmetic` | passed |
| `converted_runtime_http_python_code_reasoning` | failed |
| `converted_runtime_http_context_retrieval` | failed |
| `converted_runtime_http_logical_reasoning` | failed |
| `converted_runtime_http_code_string_result` | failed |
| `converted_runtime_http_streaming` | passed |

### 04: `qwen3-coder:30b` — 39 checks

| Check | Status |
|---|---|
| `ollama_daemon_and_cached_model` | passed |
| `ollama_direct_exact_marker` | passed |
| `ollama_direct_simple_arithmetic` | passed |
| `ollama_direct_python_code_reasoning` | passed |
| `ollama_direct_context_retrieval` | passed |
| `ollama_direct_logical_reasoning` | passed |
| `ollama_direct_code_string_result` | passed |
| `nexus_proxy_live_ollama_startup` | passed |
| `middleware_api_tags_upstream_connection` | passed |
| `middleware_chat_exact_marker` | passed |
| `middleware_chat_simple_arithmetic` | passed |
| `middleware_chat_python_code_reasoning` | passed |
| `middleware_chat_context_retrieval` | passed |
| `middleware_chat_logical_reasoning` | passed |
| `middleware_chat_code_string_result` | failed |
| `middleware_streaming_ndjson` | passed |
| `ollama_local_store_model_inspection` | passed |
| `ollama_model_to_nexus_compile` | passed |
| `converted_model_prompt_exact_marker` | passed |
| `converted_model_prompt_simple_arithmetic` | passed |
| `converted_model_prompt_python_code_reasoning` | failed |
| `converted_model_prompt_context_retrieval` | passed |
| `converted_model_prompt_logical_reasoning` | passed |
| `converted_model_prompt_code_string_result` | failed |
| `converted_model_chat_exact_marker` | passed |
| `converted_model_chat_simple_arithmetic` | passed |
| `converted_model_chat_python_code_reasoning` | passed |
| `converted_model_chat_context_retrieval` | passed |
| `converted_model_chat_logical_reasoning` | passed |
| `converted_model_chat_code_string_result` | passed |
| `converted_runtime_http_server_startup` | passed |
| `converted_runtime_api_tags` | passed |
| `converted_runtime_http_exact_marker` | passed |
| `converted_runtime_http_simple_arithmetic` | passed |
| `converted_runtime_http_python_code_reasoning` | passed |
| `converted_runtime_http_context_retrieval` | passed |
| `converted_runtime_http_logical_reasoning` | passed |
| `converted_runtime_http_code_string_result` | passed |
| `converted_runtime_http_streaming` | passed |
