# Native `.nexus` Inference Runtime (F-23)

## Overview

Management routes (compose lifecycle, job control, production, policy and runtime configuration) refuse cross-origin calls with 403 and, when `NEXUS_MANAGEMENT_TOKEN` is set, unauthorised calls with 401 (`UNX-API-06`); OpenAI/Ollama-compatible inference routes are never management and keep working unchanged.

`crates/nexus-runtime` contains a local autoregressive runtime for `.nexus` model files, with CLI `run`, `serve` and `bench` commands, hardware-aware layer tiering, and OpenAI/Ollama-compatible HTTP/SSE endpoints on a separate loopback port. The implementation includes code paths for dense transformer, sparse MoE, Mamba/SSM and hybrid model graphs; the integration suite uses deterministic synthetic fixtures to exercise the supported paths.

This is implementation status, not a blanket quality or speed guarantee. The runtime still needs builds and tests with Cargo, real checkpoints across architecture/quantization families, output-quality comparisons, resource/long-context validation and matched performance reports. Hardware tier planning and a benchmark command do not yet provide the planned adaptive multi-round configuration tuner (N9/M9). The tier plan is advisory: `GpuCompute` assignments do not mean the native model forward path executes on a GPU, and the RAM planning budget is not a hard process-memory cap. Native inference defaults to CPU; an experimental explicit single-tensor Q8 GPU option provides hybrid forward execution, not full GPU or multi-GPU inference. It must be validated on real hardware and reports actual matvec counts and selected adapter. The standalone ternary WGPU path is not native multi-GPU model inference. `scripts/benchmark-native.py` provides opt-in repeated CPU measurements and a target-rate check for a fixed prompt and configuration. It can choose the fastest among user-supplied model files whose declared source and prompt/output token IDs match for that one test; it does not optimize runtime settings or validate general output quality. The opt-in `nexus-runtime gpu-test` compares small global-scale ternary and Q8_0 WGPU fixtures against a CPU reference. `gpu-q8-model-test` can dispatch Q8 rows from an actual `.nexus` tensor across explicitly selected adapters and compare each shard to CPU; neither diagnostic command performs model inference or guarantees distinct physical GPUs.

A successful row-slice GPU diagnostic does not establish that the full tensor fits the executor's default WGPU storage-binding limit. The current `ttft_ms` is measured to the first sample, excluding prompt tokenization and potentially preceding visible streamed text; `tokens_per_sec` includes prefill. See the [GPU and timing addendum](../reports/20261120-gpu-timing-source-addendum.md).

**Verification:** run `cargo test -p nexus-runtime`, then the full workspace and real-model test lane. Record model hash, workload, hardware, quality, client-visible first output, inter-token latency, throughput and peak memory before making comparisons. F-23 remains M6 in progress until those gates have evidence.


## How it works

The runtime loads either a `.nexus` v1 container or a compiled `.nxm` v2
container through `NexusEngine::load_universal` (`UniversalContainer::open`,
`UNX-FMT-02`), identifying the container from magic bytes, verifying the
`.nxm` v2 segment Merkle root (`UNX-SR-06`), zero-copy mapping `SEG 2` from the
same open file handle, tokenizing input, executing the model and sampling
generated tokens. `GET /api/tags`, `GET /nexus/models/list`, and
`GET /nexus/models/inspect` inspect `.nexus` v1 and `.nxm` v2 files in bounded
memory without reading multi-GB weight segments onto the heap, and
`POST /nexus/models/convert` accepts an optional `"format": "auto" | "nexus-v1" | "nxm-v2"`
field. Micro-cell `.nxm` v2 fixtures without an embedded `.nexus` weight
payload still return a structured diagnostic directing callers to sliced
execution (`POST /v1/nexus/slices/configure`). The HTTP chat endpoints first format message
turns; CLI `run` sends its prompt directly unless `--chat` is used. The sampler
applies a non-neutral repetition penalty once per distinct token in the full
prompt and output history, not an Ollama-compatible `repeat_last_n` window.
For stochastic sampling, top-p is computed over the probability mass retained
by top-k. Rotary position encoding computes each frequency angle once per call
and reuses it across heads, without changing the rotation equations. This is a
kernel-level optimization, not a measured end-to-end speedup. Matching these
settings alone does not establish output parity.

Paged attention bookkeeping (`N3`): `crates/nexus-runtime/src/paged_kv.rs` provides `PagedKvCache`, the block-table allocator the paged KV cache is built on. Fixed-size pages (1..=256 tokens) are owned by sequences; a forked sequence references its parent's whole pages through reference counts and copy-on-writes only the shared tail on its next append; `fork_prefix` shares complete prefix pages; `truncate` releases whole pages as a rejected-draft rollback; the free list is ascending and allocation is deterministic first-fit. Configuration is validated fail closed (`page_size` 1..=256, `max_pages` 1..=16384, `max_sequences` 1..=4096, sequence ids of at most 64 characters) and an append that does not fit is refused with a fixed message, never clamped or served partially (`CWE-20`, `CWE-400`, `CWE-190`). Seven unit tests cover append and page mapping, fork and copy-on-write, truncate, capacity refusal, sequence caps, the free-list statistics invariant and utilization. This is the allocator the scheduler (`CB-01`) drives and the decode-loop rehearsal (`DL-01`) seeds; it performs no batching of its own and makes no speed claim (the `N3` exit gate stays open).

Continuous batching (`CB-01`): `crates/nexus-runtime/src/batch.rs` provides `BatchScheduler`, a deterministic scheduler over `PagedKvCache` modelled on the vLLM V1 scheduler (per its public docs and source, Apache 2.0) and the PagedAttention paper (arXiv:2309.06180): requests wait in a FIFO queue and are admitted while the running set is below `max_running` and the free page count stays above a watermark with one decode-page of headroom; every step decodes one token per running sequence in arrival order; when the pool drains mid-decode, a victim is preempted by recompute (pages freed, full prompt re-queued at the front, per-request preemption count reported) with the victim chosen latest-arrival (FIFO policy) or largest priority value then latest arrival (priority policy); finished sequences release their pages in the same step. Configuration and requests are refused, never clamped (`CWE-20`, `CWE-400`); the schedule is fully deterministic for a given request stream. Ten unit tests cover admission order, the watermark gate, refusals, finish release, recompute preemption, the priority victim, the report counters and the decode-free `service` half-step; a Python differential oracle replayed every scenario before commit. It schedules cache pages and token slots only: no model runs behind it, so no throughput claim is made; it is wired into the decode-loop rehearsal (`DL-01`), not yet behind the engine's production decode path.

Paged attention reference kernel (`PA-01`): `crates/nexus-runtime/src/paged_attention.rs` defines the reference semantics a production paged-attention kernel must reproduce - the block-table gather (page id bounds-checked before any index, `CWE-125`), masking of positions beyond the table's `seq_len` (which keeps a forked page's parent tail out of the child), numerically stabilized softmax and the weighted V sum in fixed index order. Scalar f64 only: it is a semantic specification for tests and simulation, not the SIMD/GPU execution path, and it makes no performance claim. Nine unit tests cover gather addressing across page boundaries, unallocated-page refusal, masking, equal-weight splitting and the fork-prefix score-equivalence property; a Python differential oracle verified the same values.

Security event log (`UNX-SEC-10`): `crates/nexus-runtime/src/security_events.rs` records refusals, integrity failures, policy blocks, backend crashes and exposure changes as bounded, sanitised events (`{kind, at, component, cause, detail}`): ids reduced to a strict charset, details through `display_safe` and capped, an RFC 3339 UTC timestamp from a std-only formatter, a 512-event memory ring and an optional JSONL sink that stops appending at 16 MiB and reports the cap (`CWE-117`, `CWE-138`, `CWE-400`, `CWE-778`). It is wired at server startup and at the offline-policy, composite create/verify/mutate and dataset-import refusal points; six unit tests and a Python differential oracle (formatter against an independent implementation over 2,015 instants, sanitisation, JSONL shape). No viewer route or desktop surface yet.
Backend supervisor (`UNX-RUN-02`): `crates/nexus-runtime/src/supervisor.rs` runs backend and helper processes as children of the runtime so a crashing backend is a state, not an exception. The spec is validated before anything spawns (absolute executable path only - no shell, no PATH search, missing programs refused by name, `CWE-78`), children start with the sanitized environment from `OfflinePolicyState::sanitized_backend_env` (no inherited secrets), stdio is captured and every handle is `kill_on_drop`, so helpers end with their parent (`UNX-RUN-24` leg). A restart book counts crashes in a sliding window and respawns only inside the budget (3 within 60 s by default) with doubling backoff to a ceiling; past the budget the backend is left down with a named reason instead of being retried forever. A `backend.ping` health check over the `UNX-RUN-01` framing (fixed refusal reasons, the answer is never echoed) resets the book when the child answers. The orphan sweep at start terminates helpers recorded under a previous boot id from the state file next to the models dir, prunes dead entries and replaces a malformed file, never touching the current boot's own children (`UNX-RUN-24` leg). The memory limit is recorded and passed through the environment as `NEXUS_BACKEND_MEMORY_LIMIT_MB`; enforcement itself stays with the platform sandbox (`UNX-RUN-03`). Idle unload remains open on `UNX-RUN-24`. Four unit tests pin spec validation, the budget/backoff math, the real crash loop with a failing binary (respawn, budget spent, named reason) and the sweep; a static Python mirror reports 10/10 checks.
Capability router (`UNX-RUN-04`): `crates/nexus-runtime/src/capability_router.rs` routes a request - a task label plus media kinds from the fixed set `text`, `image`, `audio`, `video` - to the component that serves it, deterministic at every step: among the candidates whose task matches and which take every requested media kind, a loaded component is preferred, then the higher priority, then the lower id, ordered by `BTreeMap` and an internal operation counter rather than wall-clock time. Unknown tasks and media mismatches are `no-route` outcomes naming the missing capability; ids, tasks and media are validated against a strict bounded charset, so every value echoed back in a refusal or the state dump is display-safe (`CWE-20`, `CWE-117`), and the registry is capped at 64 components (`CWE-400`). The load policy - `lru`, `largest-first` or `priority-then-lru` over a byte budget with a `max_loaded` cap - plans evictions of unpinned residents only; a plan that cannot fit is refused with the policy named, an over-budget component is refused by name, and while no budget is configured every load is refused (fail closed). Applying a plan records bookkeeping only: no weights are loaded by the router - admission against the real memory ceiling stays with the memory arbiter (`UNX-RUN-03`) and process lifecycle with the supervisor (`UNX-RUN-02`). Routes: `POST /v1/nexus/router/components` (register, remove, pin), `POST /v1/nexus/router/policy`, `POST /v1/nexus/router/plan` (dry-run by default, `apply` records bookkeeping) and `GET /v1/nexus/router/state`; the three POSTs are management routes behind the `UNX-API-06` guard. Six unit tests and a live end-to-end route test pin the behavior; a static Python mirror reports 16/16 checks. The wiring of actual component loads behind this router remains open with the engine.
Template-rendering decision (`UNX-API-15`): who renders chat templates and parses tool calls is recorded in [`architecture/chat-template-and-tool-call-rendering.md`](../architecture/chat-template-and-tool-call-rendering.md) - the backend by default (declared as `backend.hello` handshake features over `UNX-RUN-01`), fixed renderers or none for native components (the inert `UNX-RUN-13` scan and the allowlisted, capped `nexus_runtime::tool_calls` scanner; no template engine exists in the workspace), and template text as untrusted input with a 1 MiB scan cap and a structural time limit. A hostile template is contained in tests on both arms, and `scripts/verify-api15-decision.py` pins every clause of the record to its source (12 checks).
Decode-loop rehearsal (`DL-01`): `crates/nexus-runtime/src/decode_loop.rs` wires the three paged-KV slices into one loop: the scheduler admits from its queue, the rehearsal seeds each admitted prompt into the page storage at the positions the cache already holds (admission appends the prompt tokens, so seeding writes rows without appending again), every step decodes one token per running sequence through the `paged_attention_kernel` execution kernel (`PA-02`, bit-identical to the reference) over that sequence's own block table, and a preemption frees the pages and re-seeds the whole prompt on re-admission (recompute), so preemption never changes the generated tokens - a tight pool and a roomy pool produce identical token streams, which a test asserts. The scorer is a fixed arithmetic function of position and token id (`kv_rows` builds K/V rows; `next_token` runs stabilized-softmax attention and a fixed affine map into a 256-token vocabulary), deterministic by construction. Prompts ≤ 512 tokens, `max_new` ≤ 64, ≤ 32 requests, ≤ 4096 steps; a run that outlives the step cap reports `incomplete` honestly instead of hanging (`CWE-20`, `CWE-400`). Four unit tests plus one scheduler test (`service`, the preempt-and-admit half-step external decoders drive); a full-stack Python differential oracle replayed admission, decode, preemption, finish and the tight-vs-roomy equivalence before commit. It proves the bookkeeping composes; it does not put a model behind the loop and makes no performance claim (the `N3` exit gate stays open).
Paged-attention execution kernel (`PA-02`): `crates/nexus-runtime/src/paged_attention_kernel.rs` defines the lane-blocked execution shape for attention over page tables - the flat row-major gather workspace, `lane_width` positions per pass with one accumulation chain per lane, the stabilized softmax in ascending position order, and the weighted V sum with one output chain per head-dim element. The contract is stated in the module header and proven by tests and a Python differential oracle: parallelizing across positions or lanes cannot reassociate any single chain, so the kernel is bit-identical to the `PA-01` reference kernel for any lane width (1..=64); masking is by non-gather, so a forked parent's tail beyond `seq_len` is never read (a test rewrites only the tail and asserts the output does not move), and every page id passes the audited bounds checks (`CWE-125`, `CWE-20`, `CWE-400`). Portable Rust only - no target-specific intrinsics - and no performance claim: the measured llama.cpp-baseline comparison remains the `N3` exit gate.



## How it is secure

Model and request inputs are bounded and the server defaults to loopback,
addressing CWE-20 and CWE-400 and supporting OWASP ASVS boundary principles.
Loopback binding is not a substitute for authentication on a shared machine.

## How to use it

Run `nexus-runtime run --help` or `nexus-runtime serve --help` for CLI options.

Since 2026-11-24, `serve` accepts the P2P-AI profile (`--profile p2p-ai`, `--p2p-token-file`, `--p2p-max-body-bytes`,
`--p2p-max-tokens`, `--p2p-max-concurrent`; see [`p2p-ai-profile.md`](./p2p-ai-profile.md)) and adds
`GET /api/version`, `GET /nexus/p2p/profile` (404 while the profile is off) and `POST /api/pull` (501
`pull_unavailable` in the profile, 404 otherwise). **Changed:** `--host` must be loopback unless the profile with its
token is on (NIST SC-7).

`GET /health` reports `version`, `api_version` and `build` (the `NEXUS_BUILD_COMMIT` set at compile time, else
`unknown`) beside the model counts, and `serve` stops gracefully on SIGTERM or Ctrl-C: it stops accepting
connections, lets in-flight requests finish and exits with status 0 (backend ideas 12 and 59, 2026-11-24;
`tests/graceful_shutdown.rs`).
HTTP management and configuration endpoints exposed on `nexus-runtime`:
- `GET /v1/nexus/runtime/config` & `POST /v1/nexus/runtime/config`: Inspect or live-update runtime mode, tier, threads, context window, batch size, RAM budget, GPU offload, lookahead horizon, sampling defaults, speculative decoding, and zero-skipping.
- `GET /nexus/models/explain?file=<relative path>` and `GET /v1/nexus/taxonomy` (2026-11-25, `UNX-API-01`): why a file got its tags, and the pinned tag vocabularies. Inspect gains `tag_record` and list gains `tag_summary`; see [`unx-tag-routes.md`](./unx-tag-routes.md).
- `GET`/`POST /v1/nexus/records/remote` (2026-11-26, `UNX-DET-16`): register and list **provider-declared** Tag Records for models whose bytes are not on disk (`subject.location = "remote"`, validated fail-closed, remote records never carry `derived` trust). The registry is bounded and in-memory; while Offline Mode (`DR-28`) is on, remote entries are hidden on `/nexus/models/list`, `/nexus/models/stores`, `/v1/models` and `/api/tags` (each reports `provider_declared_hidden_offline`) - see [`unx-tag-routes.md`](./unx-tag-routes.md).
- `GET /v1/nexus/jobs`, `GET /v1/nexus/jobs/:job_id`, `GET /v1/nexus/jobs/events?since=<seq>`, `POST /v1/nexus/jobs/scan`, `POST /v1/nexus/jobs/convert`, `POST /v1/nexus/jobs/:job_id/cancel`, `POST /v1/nexus/jobs/:job_id/resume`, `POST /v1/nexus/composites/operate` (`UNX-CMP-02`: create, add, remove, replace, rollback, compact, unpack, verify, check-links, pipeline export/import, one-step folder/Ollama import (`UNX-CMP-04`) and verified resumable downloads (`UNX-CMP-07`, chunk bytes as hex), integrity state (`UNX-CON-04`), ranged blob verification (`UNX-CON-05`), file-set components (`UNX-CON-14`, both modes) on `.nxm` v2.1 composites under `models_dir`, store at `models_dir/.nexus-composite-store`) (2026-11-26, `UNX-RUN-20`): long-running work as job records with progress events, cooperative cancel and resume after restart. Scans report real per-file progress and cancel between files; conversions run one at a time through the same compiler path as `/nexus/models/convert` (a cancel during the compile discards the output); a restart reports non-terminal jobs as `interrupted` from an atomic `0600` snapshot and resume re-runs them under the same id. The `download` kind is declared for `UNX-RUN-08`/`UNX-RUN-27` and refuses with a fixed message until a fetcher exists. Records, events and the snapshot carry counts and fixed messages only - never local paths.
- `POST /v1/nexus/runtime/config/reset`: Restore default runtime tuning parameters (preserving startup `ram_budget_mb` when configured) and persist Fourth Mode state.
- `POST /v1/nexus/auto-configure`: Auto-determine optimal settings across all 4 modes × 4 tiers (`Low`, `Medium`, `High`, `Ultra`) from probed RAM, CPU SIMD, WGPU adapter, and Storage type (`NVMe`/`SATA SSD`/`HDD`/`Ramdisk`).
- `POST /v1/nexus/tune-for-device` (N9/M9): Evaluate 16 candidate `(mode, tier)` combinations against an analytic memory/storage roofline model (`analytic_optimistic_tps_bound`, explicitly labeled theoretical—not measured benchmarks) and return `FEASIBLE` or `NOT_FEASIBLE_ON_THIS_PROFILE` with resource bottlenecks. Responses also emit `x-nexus-runtime-mode`, `x-nexus-quality-tier`, and `x-nexus-context-tokens` headers.
- `POST /v1/nexus/speculative/preview` (2026-11-26, `AG-02`): analytic replay of the model-free **prompt-lookup drafter** (`AG-01`, Saxena 2023 n-gram lookup in `crates/nexus-runtime/src/speculative.rs`) against a supplied reference continuation: `{prompt_token_ids, continuation_token_ids, ngram_n?, draft_m?}` in, per-step and total would-be-proposed / would-be-accepted counts out. No weights are loaded, so it works while Offline Mode is on; the answer is exact for the supplied ids only and no latency claim is made. Input is bounded (8192 prompt ids, 512 continuation ids, ids ≤ 500000; `CWE-400`) and config fails closed. The existing `N3` verifier (`verify_greedy_speculative_step`/`verify_stochastic_speculative_step`, exact Leviathan/Chen rejection sampling) accepts or rejects whatever the drafter proposes, so assisted output stays identical to plain decoding by construction.
- `GET /v1/nexus/quorums`, `POST /v1/nexus/quorums`, `DELETE /v1/nexus/quorums/:quorum_id`, & `POST /v1/nexus/quorums/evaluate`: List built-in and custom/community voting quorums (`majority`, `supermajority`, `unanimous`, `weighted_consensus`, `arbiter_veto`, `parallel_sweep`), create or update validated custom multi-slice role definitions (`QuorumRegistry`), refuse deleting immutable core quorums, evaluate deterministic consensus with VETO gates (`nxquorum_` receipts), and resolve optional `custom_quorum_id` on `POST /v1/nexus/slices/configure`.

Use `scripts/windows/run-all-validation.cmd` for the Windows evidence bundle.
For a targeted CLI diagnostic, `nexus-runtime run MODEL --prompt TEXT --chat
--json --include-prompt-token-ids` includes native chat prompt IDs in the JSON;
omit `--chat` for raw input. Prompt IDs can reveal sensitive text, and this
opt-in does not capture source-model or middleware IDs. Matching IDs still does
not prove matching inference. The CLI's `bench` command also reports raw IDs.

## Dependencies

Building requires Rust and the workspace dependencies; serving requires a
supported compiled `.nexus` model and sufficient memory.

## Limitations

Real-model correctness remains unproven: a recent `llama3.2:1b` conversion
passed tensor preservation checks but failed CLI and HTTP generation checks.
For newly converted Ollama models that explicitly declare the `qwen3-coder`
renderer, the runtime formats text chat with its control token IDs and applies
Qwen2 pre-tokenization when declared in GGUF. This covers ordinary messages and
text tool responses, not tool definitions or tool-call parsing. Older `.nexus`
files lack this metadata and must be recompiled to use it. The exact Codestral
Ollama template from the validation logs also has a text-chat handler: when
GGUF declares a leading SentencePiece space and supplies scores, the runtime
uses score-prioritized adjacent merges rather than greedy longest matching.
It handles the captured system/user/assistant template, not fill-in-the-middle
or general Mistral templates. SentencePiece merge candidates are capped at 256
UTF-8 bytes; byte fallback and special-token handling are not a complete
implementation of every SentencePiece variant. Other renderers and
pre-tokenizers are not generally implemented. The exact Llama 3.2 Ollama
template captured in the Windows logs has a text-chat handler that includes its
static system preamble, preserves message whitespace and handles assistant
prefill. Existing `.nexus` files containing that exact template can use it
without reconversion. Other Llama templates still use the generic fallback;
structured tool-call definitions are not implemented. Actual Llama, Qwen and
Codestral token and answer parity must still be measured against their source
models.

## Troubleshooting

Inspect the model and conversion reports, compare direct Ollama and runtime
responses, and retain prompt, model digest and sampling settings. A model listed
by `/api/tags` only confirms discovery, not inference correctness.
