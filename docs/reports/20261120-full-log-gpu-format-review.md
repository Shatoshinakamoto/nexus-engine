# Full validation, failure, GPU and model-format review

**Decision:** not ready for a general release, shared deployment, or an advertised GPU/ternary speedup. This is an evidence-based review of the available artifacts, not proof that every possible bug or unlogged event has been found. The full failure ledgers below and linked audits are part of this report.

## 1. Evidence, provenance and how to read this report

- This review directly re-opened all nine dated Google Drive ZIPs, verified ZIP CRCs, parsed every `.json` entry, enumerated every root failure/block, examined historical failed-gate diagnostics, and re-read latest model check summaries plus relevant current source. JSON parsing proves syntax, not correctness or schema compliance. We did not manually adjudicate every line of all scratch logs, all dependencies, every historical model answer or unrecorded event; root summaries are inventory, not a substitute for raw logs.
- Main artifact: `20261120-154538.zip`, SHA-256 `6855cfd91fccc4586b42f279054f615415af00c9026c057c015ab40bc84dff73` (Drive MD5 `d95b534789175ba2192f27a348501479` matches downloaded bytes). All nine archives passed ZIP CRC testing; the four most recent also match their previously captured Drive MD5s. Checksums protect against accidental mismatch, not false reporting or malicious provenance. Bundle names/timestamps use the reporting machine's clock; the most recent declares completion `2026-11-20T22:11:52Z`, not independently verified time.
- Bundle tested Windows HEAD `1504eaf9fdb9fe3445056b37bae57a3a893d2ae7` with extensive modifications and untracked files. **Its actual code/binaries are not reproducible from HEAD.** Current source examined here is branch `arena/17eedca4-nexus-engine`, based on main `1e9eb2bf9efe3371021b7337decf13f58db2d081`. Statements about this source are not proof of what code ran in Windows. Prior audit statements that local harness changes were uncommitted describe the earlier audit, not current branch state: they were merged subsequently.
- Archives are private diagnostic evidence, not repository deliverables: they can contain user paths, prompts, token IDs, reasoning or outputs. References like `20261120-154538.zip:live-model/02/...` mean a member within that Drive ZIP; consult it privately, not a public URL. Do not publish without review and redaction.
- **Observed** = reported by a named artifact; **source risk** = plausible from current code, not automatically an observed incident; **planned** = not implemented/verified. Passing an assertion is not proof of all behavior it describes. Model placement under Ollama, physical WGPU readiness and GPU performance remain unverified.

## 2. Most important findings

1. Latest suite: **33 passed, 4 failed out of 37 root gates**. All four failures are live-model lanes, with **78 failed / 78 passed of 156 checks**, not one general failure. The synthetic/mixed E2E suite reports 234/234, which does not erase the live failures.
2. All four source models converted from Ollama/GGUF to Q8 native artifacts; **zero ternary tensors** were reported. Native CPU generation ran for Llama, Codestral and Qwen; Gemma native generation was intentionally rejected as unsupported. Compilation and `/api/tags` are not execution proof.
3. The current CLI has experimental one-tensor, one-adapter Q8 CPU/GPU hybrid execution; selected tensor must actually be reached and fit device limits. The archive's successful native runs had zero GPU Q8 matvecs. **No full-model GPU, dual-GPU model inference or real ternary model performance has been demonstrated.** Tiny multi-adapter row checks are diagnostics, not dual-GPU LLM inference.
4. Source indicates release-stopping security and correctness risks: proxy OpenAI output is scripted, client/tenant access boundaries are absent, caches/artifacts are insufficiently scoped, task-node ID collision can reassign records, model output publication is not atomic, and live side effects lack durable idempotency. These are source findings and suggested severity, not proof that a customer was exploited.
5. Baseline-runner's fixed illustrative figures are not measurements, even in its `live` report label. Captured internal CPU timing is real for specific runs but has narrow timing boundaries, tiny outputs and unmatched workloads. No defensible CPU/GPU, dual-GPU, or ternary speedup can be inferred.

**Immediate containment:** trusted single-user operation on loopback with separate stores and an authenticated external boundary; loopback does not isolate other local processes. Do not expose runtime/proxy or Docker socket to untrusted users, rely on the proxy OpenAI route for live answers, run unapproved live writes, or overwrite valuable models. Make and verify backups before conversion. A broker or firewall does not by itself fix storage authorization or side-effect semantics.

## 3. Model results and probable causes

Strict exact-format scores are six questions each, in order **direct Ollama / Nexus middleware / native raw CLI / native chat CLI / native HTTP chat**. Prompt, seed and settings were requested alike, but middleware adds context, tokenization/stop rules may differ, and full effective execution settings and Ollama prompt IDs are not proven identical. Each lane has 39 checks, including startup/conversion/streaming; the five six-question scores are subsets, not independent total counts.

| Model | Lane passed/failed | Scores / 6 | What was observed; next diagnostic |
|---|---:|---|---|
| `llama3.2:1b` | 16 / 23 | 1 / 4 / 0 / 1 / 1 | CPU native chat and direct returned same trimmed strings in this tiny set, including demonstrably wrong answers. Middleware changed context and some outputs. Do not claim converter caused model errors; compare rendered prompt IDs/logits/stop semantics and larger accuracy tests. |
| `gemma4:12b` | 9 / 30 | 1 / 1 / 0 / 0 / 0 | Native reports explicit unsupported per-layer sliding/global attention geometry/semantics, HTTP 422. Five direct and middleware examples have empty answer content after thinking/length; test a larger budget or supported think-off independently of native work. Implement architecture and reference parity or continue rejecting. |
| `codestral:22b` | 17 / 22 | 2 / 2 / 1 / 2 / 2 | Direct/native chat matched trimmed outputs in six; several strict failures include explanatory text containing an answer, some length-limited. Middleware sometimes changes meaning, including a wrong logical answer. Separate format failure, genuine wrong answer and incomplete result. |
| `qwen3-coder:30b` | 36 / 3 | 6 / 5 / 4 / 6 / 6 | Native CPU MoE ran and six chat strings matched direct; middleware quoted one answer and raw continuation failed two. Small smoke is not architecture-wide parity or a quality guarantee. Record expert identities/router outputs and compare real logits and larger tasks. |

All four compile and inspection checks passed; streaming passed native Llama/Codestral/Qwen, failed native Gemma, failed middleware Gemma and Codestral's strict marker. Full expected and observed six-question outputs and all 156 status rows are in the [validation audit](20261120-validation-audit.md#model-results-and-issue-analysis). The latest failed-check inventory appears below. Direct/native matching can show common behavior, **including matching wrong answers**; it does not prove either reference correctness or bit-for-bit computation. Differences can come from prompt rendering, raw vs chat, stop and special tokens, model reasoning budget, numerical precision, operator behavior or runtime settings; investigate rather than declaring any one a root cause without controlled reproduction.

Evidence: `...zip:live-model/01`–`04/live-model-validation.json`, corresponding per-check stdout/stderr, and latest `34`–`37` gate logs. A previous `045941` run has the same 33/4 root count but different Llama and Qwen chat scores; its dirty source/settings and small test set prevent attribution of the difference. Model names here are labels for the captured files, not universal guarantees for every derivative or revision.

## 4. Per-model GPU readiness and dual/hybrid architecture

| Model | Captured native execution | RX 7900 XT | RX 580 2048SP | Dual model generation | Practical next step |
|---|---|---|---|---|---|
| Llama 3.2 1B | CPU, strict chat 1/6 | Unknown | Unknown | Not implemented | CPU reference; test a reachable converted 2-D Q8 attention matrix on each identified physical adapter. |
| Gemma 4 12B | Native inference blocked | Unknown; architecture blocks model forward | Unknown; architecture blocks model forward | Not implemented | First implement and validate CPU model semantics; isolated kernel test alone does not remove the block. |
| Codestral 22B | CPU, strict chat 2/6 | Unknown | Unknown | Not implemented | Inspect target tensor name/shape/dtype; CPU/GPU row parity then actual hybrid inference. |
| Qwen3-Coder 30B | CPU MoE, strict chat 6/6 on six | Unknown | Unknown | Not implemented | Use a verified reached non-expert attention tensor first; an expert might never route. Verify router, full outputs and counters. |

The Windows inventory listed two Radeon display adapters and drivers `32.0.32015.7029` (7900 XT) and `31.0.21925.1001` (580 2048SP); `gpu_probe` was unavailable. Display discovery does not establish a usable compute backend, supported device limits, actual VRAM, peer access, independent physical WGPU devices or simultaneous execution. Device indices can change and virtual adapters can pass the hardware-class filter. Two adapter identity strings do not prove two physically independent cards. Don't add display-reported memory or assume shared VRAM.

**What exists in current code:** `crates/nexus-runtime/src/gpu_inference.rs` configures exactly one named 2-D Q8_0 matrix, one adapter and a logical buffer budget; `engine.rs` selects it only when that matrix is reached and increments actual GPU/CPU matvec counters. All other operations are CPU. `gpu_q8.rs` retains prepared weights, pipeline and buffers, but each call uploads inputs and synchronously waits for GPU readback, so hybrid can be slower even if numerically correct. Device setup is lazy on first reach. No silent CPU fallback on this path; errors fail. CLI `run` and `bench` support flags; native HTTP server does not expose the same offload configuration. Advisory tiering/shard plans are not actual placement or a hard VRAM/RAM budget.

**Dual diagnostics versus generation:** `gpu-q8-model-test` independently runs up to 1,024 selected rows of one Q8 tensor split across up to eight selected adapter entries, checks against CPU and reports setup/first/warm timings per shard. It isn't a full forward pass, has no physical-device proof, and one CPU total versus individual GPU shard time is not an equivalent speedup measurement. The separate ternary WGPU primitive may fall back to SIMD; synthetic E2E requested WGPU but did not attribute physical execution. True dual-GPU model placement, orchestration, transfers, synchronization, residency and end-to-end generation are **planned, not present**.

**Full tensor constraint:** default WGPU 0.20 device requests include a 128 MiB storage-binding limit and 256 MiB max buffer. Assuming source shapes survive conversion as Q8, the Llama tied embedding/head is ~266.16 MiB, Codestral output ~204 MiB, Qwen output ~315.30 MiB, so each would exceed the binding cap if selected in full. These are conditional estimates from source shapes, not target manifests or hardware tests. Example attention matrices ~4.25 / 38.25 / 8.5 / 15.94 MiB for Llama/Codestral/Qwen/Gemma fit that one size criterion only. Validate target names, shapes, reachability, real limits, allocations and parity. Proposed fix: bounded tiling or negotiated limits with overflow, boundary, error and hardware tests. See [GPU analysis](20261120-gpu-timing-source-addendum.md#e1--default-wgpu-storage-binding-limits-block-some-full-tensors-even-when-small-diagnostics-pass).

## 5. Benchmarks and resource evidence

| Category | What is available | What must not be claimed |
|---|---|---|
| Latest CPU native chat | Llama ~0.159–1.556 output tokens/s, internal first-sample ~4.50–6.41 s; Codestral ~0.038–0.313 and ~49.36–80.18 s; Qwen ~0.067–0.715 and ~10.47–15.02 s; Gemma no native timing. Single runs, different prompts and lengths. | Not a fair model ranking, steady-state decode rate, client-visible TTFT or GPU speedup. |
| Model activity | Qwen marker reports 52,934 CPU and zero GPU matvecs; 14,592 experts evaluated and 218,880 skipped across prefill/decode. | Counts are internally consistent with metadata, not proof router identities, correct logits, per-device utilization or quality. |
| Comparative baseline runner | Some routing/SQLite work occurs; performance example values in `benchmarks/baseline-runner/src/runner.ts` are fixed even when report says live. | No real inference performance comparison or proven thresholds from these figures. |
| `scripts/benchmark-native.py` | CPU-only repeated subprocess trials, raw prompt; verifies full requested length for target summary and uses a narrow token-ID signature for variants. | No GPU/hybrid comparison; fresh process per trial doesn't itself mean cold OS page cache; one prompt does not prove general quality. |
| GPU kernels / dual row diagnostic | Code and bounded synthetic tests exist; hardware-dependent tests were ignored in captured Cargo gates. | No target-machine GPU inference, speed, VRAM or dual-model claim. |
| Ternary | Synthetic/fixture kernels and toy quantization tests, no real converted ternary tensors in latest lanes. | No real-model quality/accuracy, compression or performance result. |

`engine.rs` starts the internal clock after prompt formatting/tokenization, and first-sample timing occurs before stop processing and before a visible callback. `tokens_per_sec` divides returned output tokens by prefill-inclusive internal total; it excludes loading/tokenization and is not decode-only. Stop substring buffering means output-associated IDs need not decode to the exact visible text without filtering. See [timing details](20261120-gpu-timing-source-addendum.md#e2--current-ttft-and-throughput-are-not-user-visible-latency-or-decode-rate).

**Required matched benchmark protocol:** (1) immutable binaries, source and model hashes, CPU/GPU/driver/backend/OS and effective model settings; (2) same workload, prompts, prompt IDs, context, sampling, seed, output length/stop, concurrency and warm/cold definition; (3) CPU first, then each adapter's diagnostics and one-tensor hybrid with positive GPU operation count; (4) compare per-layer numerical outputs, final tokens and held-out task quality before speed; (5) for planned dual mode, require actual per-device operation and synchronized end-to-end time versus single GPU and CPU, not row microbenchmarks; (6) report setup/load, tokenize, queue, prefill, first sample, client first visible byte, decode p50/p95, end-to-end, output, errors, CPU/RSS/commit, per-device VRAM/transfer, power and thermal conditions. Repeat with median/range, preserve timeouts/failures, and never substitute fixed illustrative numbers for missing data. For varied output lengths use both task completion time and per-phase metrics; a faster wrong answer is not an improvement.

KV-cache sizing for current f32 K/V implementation is analytical, not allocation: at 4,096 positions approximately 256 MiB Llama, 1.75 GiB Codestral and 768 MiB Qwen under uniform recorded geometry. At the reported maximum contexts these become 8, 14 and 48 GiB respectively, excluding weights, over-allocation, activations and concurrency. Real successful length and memory need measurement. Full derivation and caveats: [remediation plan](20261120-comprehensive-remediation-plan.md#long-context-kv-memory-analytical-sizing-not-benchmark-results).

## 6. Safetensors and ternary tracks

| User's track | Actual code | Actual evidence | Required before declaring support |
|---|---|---|---|
| Nexus Safetensors/source | Safetensors single/sharded reader plus metadata/tokenizer handling and conversion into native `.nexus` v1; a bounded toy safetensors container. | Latest real-model conversions use GGUF inputs, not a full safetensors-backed native model execution. | Real full-checkpoint import/round-trip, source precision policy, documented package spec, architecture/tokenizer parity, payload integrity and interoperability. |
| Nexus Safetensors ternary | Toy `research/weight-compiler/prototype_unified_container.py` stores source F32, packed U8 codes, grouped F32 scales and metadata in a valid safetensors outer file. | Toy bounded matrix/graph only; not an executable LLM or production graph store. | Streaming conversion of real checkpoints, defined code/scales/layout compatibility, runtime executor, independent kernel checks and quality/resource evaluations. |
| Nexus native ternary | Native v1 format, compiler policy and grouped ternary CPU/SIMD primitives/runtime paths; separate global-scale GPU primitive. | Real captured conversions used Q8 with zero ternary tensors; synthetic fixtures are not full-model evidence. | Real per-model ternary conversions and numerical/logit/task tests, explicit backend attribution, optional GPU implementation and measured quality/size/speed tradeoff. |
| Fourth `nexus-evidence` system mode | [Research proposal](../track2/nexus-evidence-mode.md), alongside—not replacing—the three tensor tracks. | No established implemented universal package or superior model. | Versioned evidence/permission model, sandboxed tools and provenance, controlled task benchmarks and opt-in governance. |

Ternary codes use 2 physical bits per weight plus scales, padding and unconverted layers; 1.585 bits is log₂(3), not the observed full-file size. Toy separate codes/scales and native concatenated grouped layout require an explicit compatible adapter. High average reconstructed-tensor cosine is neither full-model quality nor proof of original unquantized fidelity. Quantized GGUF→Q8 can expand storage. Latest conversion reports list:

| Model | Source tensor payload | Target `.nexus` whole file | Ternary tensors |
|---|---:|---:|---:|
| Llama | 1,313,251,456 B | 1,318,574,144 B (~1.23 GiB) | 0 |
| Gemma | 7,365,558,464 B | 12,665,962,560 B (~11.80 GiB) | 0 |
| Codestral | 12,568,387,584 B | 23,640,562,624 B (~22.02 GiB) | 0 |
| Qwen | 18,550,716,416 B | 32,452,836,992 B (~30.22 GiB) | 0 |

The two columns have different boundaries (source payload versus target whole file), so they are not exact file compression ratios. Total four target files: 70,077,936,320 bytes (~65.27 GiB), excluding staging/source. See [like-for-like source/target tensor payload metrics](20261120-tool-path-evidence-addendum.md#source-model-conversion-detail-from-the-captured-inspection).

## 7. Consolidated current-source defect and risk register

These entries summarize and link the detailed evidence and tests; priorities are proposed, and risk often depends on exposure. An issue's presence here is **not** a claim that it caused a captured model failure. Historical failed gates in the appendix are separate.

### Release, model and validation (A)

| ID | Risk / needed resolution |
|---|---|
| A1 P0 | Dirty Windows revision and four live failures: pin clean source, binaries, model digests and dependencies; preserve the failed checks. |
| A2 P0 | Gemma native architecture unsupported: implement full model-specific graph and reference parity or keep explicit rejection. |
| A3 P0 | Strict grading, semantic errors and parity are mixed: report separately; independently compare prompts, logits, held-out answers and contracts. |
| A4 P1 | Count equality is not token-ID equality; renderer/stop coverage incomplete: compare bytes, special IDs, Unicode, multi-turn and stop decisions. |
| A5 P1 | Reasoning budget/empty output conflated with wrong answer: record thinking and finish reasons; test appropriate budget. |
| A6 P1 | No real-model GPU proof; per-tensor hybrid only: test physical adapters and forward counters; dual inference requires new implementation. |
| A7 P1 | No matched benchmark; hardcoded runner metrics: prohibit unlabelled mock results, measure real workloads. |
| A8 P1 | v1 manifest integrity is not payload authenticity; Ollama digest verification optional by default: add bounded payload integrity and trusted provenance/signatures. |
| A9 P1 | Real model evidence is Q8, not requested new format modes; validate actual conversions, semantic behavior and cost. |
| A10 P1 | Tier 5 subset and gateway smoke do not prove complete safety; isolate tools, authorize independently, adversarially test injection, egress and grants. |
| A11 P1 | Windows memory fallback, advisory tiering and mmap are not hard memory caps; add actual telemetry and pressure/OOM tests. |
| A12 P2 | Documentation has historically overstated or lagged source; some pages were corrected, but re-audit all capability, integrity and benchmark claims. |
| A13 P2 | Compile/import success is not architecture/operator compatibility: fail closed and compare real family outputs. |
| A14 P2 | Structured routed F32 FFN and toy router are not integrated model inference; validate on real layers before adoption. |
| A15 P2 | Diagnostic paths, prompts, token IDs, reasoning and tool output may be sensitive; minimize, redact, authorize and expire. |
| A16 P2 | Captured Windows benchmark suite skipped Unix-shebang subprocess fixture; add a portable fixture and test success/failure/timeout on Windows. |

Details and per-check evidence: [A1–A16](20261120-validation-audit.md#findings-and-prioritized-remediation).

### Source security, reliability and compatibility (B)

| ID | Risk / needed resolution |
|---|---|
| B1 P0 | Proxy OpenAI chat is a fixed synthetic response even in live mode; implement real upstream or reject, prove with nonce and failure tests. Native server is a different endpoint. |
| B2 P0 | Session memory can fall back to store-wide recall and session identifiers are caller supplied; establish authenticated workspace scope and explicit authorized cross-session recall. |
| B3 P0 | Predictable staging and `File::create` output can truncate or race; reject source aliases, exclusive unique staging, lock, sync and atomic publish with controlled overwrite. |
| B4 P0 | Client auth absent on inspected routes; CORS headers are not access control. Protect local services and add authenticated per-principal authorization. |
| B5 P1 | Live embedding failure can silently become 64-D deterministic hash with requested model label; expose origin/dimension and fail closed for incompatible vectors. |
| B6 P1 | Tokenizer metadata/allocation and incomplete extraction risks: enforce limits and full tokenizer reference parity. |
| B7 P1 | Safetensors index assignments, overlaps/coverage and resolved path containment need stronger validation; reject adversarial fixtures. |
| B8 P1 | Architecture defaults/permissive metadata can silently guess semantics; require family-specific metadata and fail closed. |
| B9 P1 | Concurrent loads/cache/generation lack visible global bounds and eviction; single-flight, admission, cancellation and real memory budgets. |
| B10 P1 | Comparative benchmark fixed figures labeled live; remove or explicitly label simulation and implement measured path. Overlaps A7. |
| B11 P1 | Native request structs do not implement structured tool calls and may ignore unknown fields; implement or reject unsupported options, test each route/stream. |
| B12 P2 | Native server and MCP Gateway share default port 11436; configure distinct ports, document and test joint start. |
| B13 P2 | All non-finite logits may return token zero instead of error; reject invalid distributions and test extremes. |
| B14 P2 | No full backend attribution, pressure tests, or portable Windows subprocess fixture; capture and exercise them. |

Detailed source paths, scoped consequences and tests: [B1–B14](20261120-deep-source-followup.md#findings-evidence-and-tests-to-close-them).

### Tool paths and persistent state (C/D)

| ID | Risk / needed resolution |
|---|---|
| C1 P0 shared use | Readonly cache key lacks session/principal, so virtual `memory.recall` may return a different session's cached result; scope or disable cache and test A/B ordering and revocation. |
| C2 P1 | Cached `artifact.query` can bypass artifact TTL; reauthorize/recheck expiry on every hit. |
| C3 P0 shared use | Artifacts lack ownership, IDs depend on content and upsert can alter retention; add owner-scoped ACL/retention and do not promise secure erasure. |
| C4 P1 | Active-subgoal dedup key omits arguments/risk for mock/local pipeline; distinct calls can get earlier result. Bind scope/args and avoid unsafe write dedup. |
| C5 P1 | Live Gateway bypasses pipeline idempotency; mock pipeline uses unscoped in-memory keys and separate operations. Design durable reservation, conflict checks and remote reconciliation; don't promise exactly once. |
| C6 P1 | Airlock archival failure may return raw success, hiding provenance failure; report bounded partial/unknown outcome without automatic side-effect retry. |
| D1 P1 | Mock calculator can successfully output `1` for `1 + 2 * 3`, or numerical defaults for bad input/divide by zero; clearly label mock and use a bounded exact parser/service for real results. |
| D2 P1 | Proxy validates a JSON Schema subset, not full schemas; use a bounded pinned dialect validator and prove invalid calls never reach downstream. |
| D3 P0 shared use | Global task-node UPSERT can replace an existing ID's session/fields, and completion is multi-write non-atomic; scope identity/ownership and transact. Existing isolated SQLite reproduction confirms SQL behavior, not an HTTP exploit. |
| D4 P1 | Workflow IDs based on session/step can overwrite other runs, and graph write errors are dropped; unique run/attempt IDs and explicit persistence outcomes. |

Execution-path and reproducer details: [C1–C6](20261120-tool-path-evidence-addendum.md#additional-findings-and-proposed-regression-tests), [D1–D4](20261120-comprehensive-remediation-plan.md#new-findings-from-this-continuation). Live registered Gateway dispatch is not the same path as mock/virtual pipeline: do not assume a cache or idempotency test on the latter proves live safety.

### Device and telemetry (E)

- **E1 P1:** full Q8 matrix binds and device default limits can reject large matrices while a row diagnostic passes; preflight actual limits and implement/test tiling or negotiation.
- **E2 P1:** `ttft_ms` is internal first sample, not first client-visible byte; output/total is not decode-only throughput. Instrument distinct phases.
- **E3 P2:** stop-truncated text and output-associated token IDs have different semantics; define sampled/forwarded/visible and stop reason, test stop across tokens.

Detailed derivations: [E1–E3](20261120-gpu-timing-source-addendum.md). Avoid double-counting overlap among A6/A7 and B10/B14/E1–E3.

## 8. Resolution order and exit criteria

1. **Contain and reproduce:** clean build, archive hashes/source/driver, prevent destructive overwrites, keep failed/skipped/blocked distinct. Enable no privileged side effects pending policy, separate stores and secure broker.
2. **Trust and correctness:** B1–B4, C1–C6, D1–D4. Require two-principal adversarial tests, counting real side-effect fixture, changed-argument/retry/concurrent/restart tests, crash-injected atomic publication and graph persistence. Security remains a system property; one test suite cannot certify it.
3. **Model execution:** maintain unsupported Gemma rejection until genuine family support; match tokenizer/rendered inputs, layer/logit and stop behavior, run larger held-out semantic and exact-format suites for each. Preserve failures and independent reference conditions.
4. **Hardware:** independently identify physical adapters and APIs, run strict GPU diagnostics, inspect target tensor, single-row-to-full tests, opt-in single-tensor hybrid with counters and CPU parity; only then build real multi-device scheduling. Verify memory budgets, pressure, abort and no silent fallback. Keep failures visible.
5. **Formats:** compare source safetensors, safetensors ternary and native ternary on real models against unchanged source under matched tasks, validate interchange/integrity, exact file accounting, quality and hardware execution. No model-quality claim from toy SVD/cosine alone.
6. **Agent/research track:** calculator, structured coordinator, bounded working directory/persistent chat, permissioned MCP, sandboxed browser/Docker and opt-in desktop/RDP controls, with independent host authority and audit. Fourth-mode optional background training must be explicitly user-switchable off/idle/anytime with resource/privacy caps, review and rollback; these controls are proposals, not current capability. Guard against duplicate/recursive contamination and retain scoped secondary failure knowledge without exposing or retraining on sensitive rejected material. Compare retrieval, tools, ensemble and trained variants on held-out tasks and report failures/cost. See [brain/desktop/learning](../track2/nexus-brain-desktop-continuous-learning.md), [anti-degradation](../track2/nexus-anti-degradation-and-repair.md), [model-native research](../track2/nexus-native-model-research.md) and [agent roadmap](../track2/agent-capability-roadmap.md). Combining weights from unrelated safetensors does not automatically combine knowledge; authorized corpora and provenance are required.

## 9. Verification performed in this workspace

`python3 -m unittest discover -s tests -p 'test_*.py'`: **75 tests run: 70 passed, 5 skipped**; `python3 scripts/coverage-audit.py`: **31 features, 9 routes, 9 CLI commands covered**. Those are local Python/structural checks, not reruns of Windows model lanes, Cargo, physical GPU tests or production security validation. Cargo/rustc, original model weights, Windows target hardware and Radeon compute are not available in this sandbox. The diagnostics were not used to execute any user desktop commands or overwrite models.

## 10. Historical archive root-gate ledger

The next table is transcribed from each root `summary.json`; names with `blocked` were not executed successfully. The full commands and logs remain in the corresponding private ZIP. Pass/fail totals across runs are not directly comparable: suite sizes, source tree, code, environment and test coverage changed. A later pass means the later gate passed under its own conditions, **not** that every underlying issue is proven fixed in all deployments.

| Bundle | Pass / fail / blocked | Non-passing gates (status) |
|---|---:|---|
| `20261119-052209.zip` | 17 / 6 / 4 | `git-branch` (blocked), `git-commit` (blocked), `npm-build` (failed), `electron-desktop-tests` (failed), `rustfmt-check` (failed), `cargo-clippy` (failed), `tier5-adversarial` (failed), `rust-gateway-live-integration` (blocked), `e2e-four-tiers` (blocked), `live-ollama-model-validation` (failed) |
| `20261119-054402.zip` | 22 / 3 / 2 | `git-branch` (blocked), `git-commit` (blocked), `cargo-clippy` (failed), `e2e-four-tiers` (failed), `live-ollama-model-validation` (failed) |
| `20261119-063133.zip` | 23 / 3 / 2 | `git-branch` (blocked), `git-commit` (blocked), `cargo-clippy` (failed), `e2e-four-tiers` (failed), `live-ollama-model-validation` (failed) |
| `20261119-071940.zip` | 23 / 5 / 2 | `git-branch` (blocked), `git-commit` (blocked), `cargo-clippy` (failed), `live-model-validation-unit-tests` (failed), `e2e-harness-regression-tests` (failed), `e2e-four-tiers` (failed), `live-ollama-model-validation` (failed) |
| `20261119-074444.zip` | 25 / 6 / 2 | `git-branch` (blocked), `git-commit` (blocked), `cargo-clippy` (failed), `e2e-four-tiers` (failed), `live-ollama-model-validation-01` (failed), `live-ollama-model-validation-02` (failed), `live-ollama-model-validation-03` (failed), `live-ollama-model-validation-04` (failed) |
| `20261119-201718.zip` | 28 / 5 / 2 | `git-branch` (blocked), `git-commit` (blocked), `e2e-four-tiers` (failed), `live-ollama-model-validation-01` (failed), `live-ollama-model-validation-02` (failed), `live-ollama-model-validation-03` (failed), `live-ollama-model-validation-04` (failed) |
| `20261120-002521.zip` | 32 / 6 / 0 | `electron-desktop-tests` (failed), `cargo-clippy` (failed), `live-ollama-model-validation-01` (failed), `live-ollama-model-validation-02` (failed), `live-ollama-model-validation-03` (failed), `live-ollama-model-validation-04` (failed) |
| `20261120-045941.zip` | 33 / 4 / 0 | `live-ollama-model-validation-01` (failed), `live-ollama-model-validation-02` (failed), `live-ollama-model-validation-03` (failed), `live-ollama-model-validation-04` (failed) |
| `20261120-154538.zip` | 33 / 4 / 0 | `live-ollama-model-validation-01` (failed), `live-ollama-model-validation-02` (failed), `live-ollama-model-validation-03` (failed), `live-ollama-model-validation-04` (failed) |

### Historical failure interpretation

- `052209`: Windows `npm-build` used Unix `chmod ... || true`, which failed in cmd; desktop symlink-scan assertion failed, rustfmt found differences in proxy chat/tokenizer, clippy failed packer `collapsible_if`; Tier 5 gateway launch failed due quoted npm command, while Rust proxy policy subtest passed. Build prerequisite blocked live Gateway and E2E. The live-model gate failed. These are historical logs, not current-branch reproductions.
- `054402`: Git metadata was unavailable; proxy clippy failed on redundant closures, `filter_map`, `map_or` and too many arguments. E2E reported **199/234**, with repeated Windows `UnicodeDecodeError` / resulting `NoneType` exceptions and other assertion failures. This supports a harness decoding explanation for affected cases, not proof all 35 failures share that cause. Full case names below.
- `063133`: kernel clippy reported 11 lint errors; E2E **231/234**, remaining three Git/repository-sensitive cases. `071940`: clippy reported kernel and Ollama lints; two test harness fixtures failed on UTF-8 output assertions; E2E **231/234** with same Git-sensitive cases. `074444`: runtime clippy reported three `chunks_exact` lints; E2E **231/234**. In these runs Git metadata gates were blocked because the validation folder was not recognized as a worktree; this is a plausible common environmental factor for the Git-sensitive tests, not proof of all repo hygiene.
- `201718`: E2E **230/234**, the same three Git-sensitive cases plus a `gpu_q8.rs` security-header citation assertion; live model gates failed. Clippy passed in that run.
- `002521`: desktop preview/index equality assertion and four runtime clippy lint errors failed; E2E passed. `045941` and `154538` report those gates passed, with all four live model gates still failing. These are subsequent passing observations on their respective trees, not independent verification of fixes on all platforms. The historical preview failure's exact cause (actual content versus line endings or generation) has not been independently isolated.
- All eight nonlatest root summaries and all nine JSON collections were inspected at the inventory/syntax level. A root failure can represent many child failures; a child command exit inside scratch can be an intentional negative test. Do not add scratch nonzero exits to gate counts. Detailed per-run artifact content remains authoritative.

### All 35 E2E failures reported by `054402`

The following are the assertion names transcribed from `20261119-054402.zip:26-e2e-four-tiers.log`; diagnosis requires each traceback and the harness version. Some reported failures may be secondary effects of text decoding and unavailable Git metadata.

| Case | Reported failing assertion |
|---|---|
| `T1-F01-01` | Verify .gitignore exists and excludes .agents/, target/, node_modules/, .venv/, *.db*, and .env* |
| `T1-F03-04` | Verify task_nodes and task_edges transactional persistence and graph inspection |
| `T1-F03-05` | Verify tool_cards and tool_cards_fts persistence and hybrid routing via nexus-cli |
| `T1-F06-01` | Verify deterministic 6-section prompt ordering in ContextPacker::pack_prompt |
| `T1-F06-03` | Verify active Working Memory token/word budget enforcement on multi-turn history |
| `T1-F06-04` | Verify Context Packer preserves exact file paths, numbers, identifiers, and latest errors |
| `T1-F10-03` | Verify Working Memory Scrubber prunes intermediate ToolCall/Observation nodes on subgoal completion |
| `T1-F11-04` | Verify secret redaction (API_KEY, TOKEN, PASSWORD, SECRET, Bearer) during tool registration |
| `T1-F12-01` | Verify top-k hybrid routing over 20 registered MCP tools via nexus-cli tools route |
| `T1-F12-02` | Verify multi-domain hybrid tool routing accuracy across sql, git, web, and slack queries |
| `T1-F13-04` | Verify write tool bypasses readonly cache and deduplicates repeated idempotency_key |
| `T1-F14-03` | Verify persistence and CLI inspection of all 9 TaskNode types and all 6 TaskEdge relations |
| `T1-F15-04` | Verify pre-approved write step executes to completion in declarative workflow |
| `T1-F16-01` | Verify nexus-cli status --db reports exact row counts across all 5 core tables |
| `T1-F16-02` | Verify nexus-cli tools register and nexus-cli tools route end-to-end workflow |
| `T1-F16-03` | Verify nexus-cli graph inspect --session outputs session nodes and edges |
| `T1-F20-02` | Verify docs/features/*.md 7-section completeness and NIST/OWASP/STIG/CWE citations |
| `T1-F20-04` | Verify source file security headers, docstrings, and inline SECURITY |
| `T2-F01-01` | Verify zero .agents/, target/, node_modules/, .venv/, or .db/.env files are tracked in git ls-files |
| `T2-F02-02` | Verify baseline-runner --mode live handles unreachable Ollama server gracefully without hang |
| `T2-F04-05` | Verify custom localhost upstream forwarding (--ollama-url) receives packed prompt sections |
| `T2-F06-02` | Verify prefix_hash updates deterministically when Stable Task Graph Slice changes and then stabilizes |
| `T2-F06-05` | Verify strict session isolation of [STABLE_TASK_GRAPH_SLICE] across concurrent sessions |
| `T2-F12-01` | Verify top_k boundary values (top_k = 1 and top_k = 10 > total_tools = 3) |
| `T2-F12-03` | Verify zero-keyword-overlap query ('zxqv plugh klaatu barada') does not dump all 20 schemas |
| `T2-F12-04` | Verify FTS5 match syntax injection and unbalanced quotes are sanitized in tools route and /api/chat |
| `T2-F12-05` | Verify high-cardinality tool registry (200 tools) routes top-5 cleanly within latency bounds |
| `T2-F16-05` | Verify nexus-cli redacts embedded secrets in terminal output |
| `T3-01` | mcp-gateway tool compilation -> nexus-store (tool_cards + tool_cards_fts) -> nexus-cli tools route ranking |
| `T3-10` | nexus-proxy /nexus/tools/execute on write & destructive tools -> cache bypass, idempotency, and permission gate |
| `T3-15` | Full state lifecycle across all 5 tables -> GET /nexus/state/summary <-> nexus-cli status & graph inspect parity |
| `T4-01` | Multi-turn Software Engineering agent session with 20 MCP tools, Airlock slicing, and subgoal scrubbing |
| `T4-03` | Agent loop recovery & contradiction resolution |
| `T4-08` | DevOps operator full lifecycle via nexus-cli (status -> tools register -> tools route -> airlock query -> graph inspect -> benchmark) |
| `T4-10` | End-to-end security, compliance, and audit scenario (CLAUDE.md NIST/STIG/OWASP/CWE verification) |

### Most recent per-model failed checks

Transcribed from `20261120-154538.zip:live-model/{01,02,03,04}/live-model-validation.json`. Each lane contains 39 checks; status counts below are not additive with the four parent gate failures. Check names are preserved verbatim so the private JSON/log can be located; strict answer mismatch may mean formatting, incorrect content, missing response, length or unsupported execution. See section 3 before attributing cause.

| Model | Failed check names |
|---|---|
| `llama3.2:1b` | `ollama_direct_simple_arithmetic`<br>`ollama_direct_python_code_reasoning`<br>`ollama_direct_context_retrieval`<br>`ollama_direct_logical_reasoning`<br>`ollama_direct_code_string_result`<br>`middleware_chat_python_code_reasoning`<br>`middleware_chat_code_string_result`<br>`converted_model_prompt_exact_marker`<br>`converted_model_prompt_simple_arithmetic`<br>`converted_model_prompt_python_code_reasoning`<br>`converted_model_prompt_context_retrieval`<br>`converted_model_prompt_logical_reasoning`<br>`converted_model_prompt_code_string_result`<br>`converted_model_chat_simple_arithmetic`<br>`converted_model_chat_python_code_reasoning`<br>`converted_model_chat_context_retrieval`<br>`converted_model_chat_logical_reasoning`<br>`converted_model_chat_code_string_result`<br>`converted_runtime_http_simple_arithmetic`<br>`converted_runtime_http_python_code_reasoning`<br>`converted_runtime_http_context_retrieval`<br>`converted_runtime_http_logical_reasoning`<br>`converted_runtime_http_code_string_result` |
| `gemma4:12b` | `ollama_direct_exact_marker`<br>`ollama_direct_python_code_reasoning`<br>`ollama_direct_context_retrieval`<br>`ollama_direct_logical_reasoning`<br>`ollama_direct_code_string_result`<br>`middleware_chat_exact_marker`<br>`middleware_chat_python_code_reasoning`<br>`middleware_chat_context_retrieval`<br>`middleware_chat_logical_reasoning`<br>`middleware_chat_code_string_result`<br>`middleware_streaming_ndjson`<br>`converted_model_prompt_exact_marker`<br>`converted_model_prompt_simple_arithmetic`<br>`converted_model_prompt_python_code_reasoning`<br>`converted_model_prompt_context_retrieval`<br>`converted_model_prompt_logical_reasoning`<br>`converted_model_prompt_code_string_result`<br>`converted_model_chat_exact_marker`<br>`converted_model_chat_simple_arithmetic`<br>`converted_model_chat_python_code_reasoning`<br>`converted_model_chat_context_retrieval`<br>`converted_model_chat_logical_reasoning`<br>`converted_model_chat_code_string_result`<br>`converted_runtime_http_exact_marker`<br>`converted_runtime_http_simple_arithmetic`<br>`converted_runtime_http_python_code_reasoning`<br>`converted_runtime_http_context_retrieval`<br>`converted_runtime_http_logical_reasoning`<br>`converted_runtime_http_code_string_result`<br>`converted_runtime_http_streaming` |
| `codestral:22b` | `ollama_direct_python_code_reasoning`<br>`ollama_direct_context_retrieval`<br>`ollama_direct_logical_reasoning`<br>`ollama_direct_code_string_result`<br>`middleware_chat_exact_marker`<br>`middleware_chat_python_code_reasoning`<br>`middleware_chat_logical_reasoning`<br>`middleware_chat_code_string_result`<br>`middleware_streaming_ndjson`<br>`converted_model_prompt_simple_arithmetic`<br>`converted_model_prompt_python_code_reasoning`<br>`converted_model_prompt_context_retrieval`<br>`converted_model_prompt_logical_reasoning`<br>`converted_model_prompt_code_string_result`<br>`converted_model_chat_python_code_reasoning`<br>`converted_model_chat_context_retrieval`<br>`converted_model_chat_logical_reasoning`<br>`converted_model_chat_code_string_result`<br>`converted_runtime_http_python_code_reasoning`<br>`converted_runtime_http_context_retrieval`<br>`converted_runtime_http_logical_reasoning`<br>`converted_runtime_http_code_string_result` |
| `qwen3-coder:30b` | `middleware_chat_code_string_result`<br>`converted_model_prompt_python_code_reasoning`<br>`converted_model_prompt_code_string_result` |

### Complete ledgers and reproducibility

The [latest full audit](20261120-validation-audit.md#complete-gate-and-check-inventory) lists all 37 latest gates and all 156 latest check statuses, including passes. Exact gate command lines and settings are in each `summary.json`; detailed responses, errors and timings are in per-case logs and model JSON. Each archive has its own `summary.json`; use the table above to locate historical failures. Preserve original files privately, capture a clean source/binary snapshot and rerun before closing an issue.
