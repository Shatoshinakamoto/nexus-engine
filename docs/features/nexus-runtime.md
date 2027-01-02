# Native `.nexus` Inference Runtime (F-23)

## Overview

Every route refuses requests of web pages with 403 ([who may call the local services](local-request-gate.md)). When `NEXUS_MANAGEMENT_TOKEN` is set, every write needs it (401 without, `UNX-API-06`), and so do the reads that show stored data. Model calls of the OpenAI and Ollama APIs, and calculations that store nothing, never need it.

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
field and an optional `"policy"` field. Without a policy the weights are stored
as `q8_0`; the ternary policies must be named, because they suit only models
that were trained for ternary weights. Micro-cell `.nxm` v2 fixtures without an embedded `.nexus` weight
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
- **Capability-graph executor (`UNX-RUN-18`)**: a saved `nexus-capability-graph-v1` graph runs through conformant backends only - the closed node vocabulary (`capability`/`component`/`output`) has no code fields, so nothing imported is ever executed as code; every node resolves through the router in deterministic topological order and one unresolvable node refuses the whole run with every refusal named and nothing applied. The workflow importer (`POST /v1/nexus/graphs/import`) maps the documented subset of ComfyUI API-format workflow JSON (`CheckpointLoaderSimple`, `KSampler`, `SaveImage`/`PreviewImage`), names every unmapped step with its class type and reason, and yields a graph only when every step mapped.
Sandboxed S2 converter (`UNX-SEC-03`): `crates/nexus-runtime/src/sandboxed_converter.rs` is the converter process the escape review specified, and the trusted runtime never parses a byte of the S2 input - it digests it (sha256 over the bytes; hashing is not parsing) and hands the pinned converter child the input as inherited stdin and a fresh 0600 output file as stdout, with diagnostics on captured stderr. The spawn is argv-vector only (fixed argv `<converter> --sandboxed-converter-v1`, no caller arguments, no paths in argv or env, `env_clear` plus a four-key allow-list environment, `CWE-78`/`CWE-200`); the binary is pinned via `NEXUS_SANDBOXED_CONVERTER_BIN` (one absolute path; plain spaces allowed, control characters refused) or, by default, is the bundled `nexus-s2-converter` next to the runtime (Linux falls back to the runtime itself): `--sandboxed-converter-v1` (`torch_convert.rs`, mock audit MA-10) reads the zip (PyTorch 1.6+) and legacy `torch.save` layouts with candle-core's data-only unpickler and writes safetensors; the flag is checked in `main` before the async runtime exists, so the child starts no threads. The request's `format` is `pickle` or `pytorch-bin`, and both mean such a `torch.save` file. TorchScript and Keras files cannot be read, so the labels `torchscript` and `keras-h5` are refused as `format-not-readable` before the file is opened, with a reason that names what the converter reads. Sources may sit in a sub-folder of models_dir (no symlinks, at most 8 plain components); sharded `pytorch_model.bin.index.json` sources give one output per shard plus a safetensors index. Real TinyLLama-v0 and GPT-2 checkpoints convert bit-exact (evidence `HistoryTest/runs/2026-11-29_061008Z_s2-converter-real_5194e00`). The Linux hardening runs in `pre_exec` before exec: `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_AS`/`RLIMIT_CPU`/`RLIMIT_FSIZE`/`RLIMIT_NOFILE`, a seccomp-bpf filter denying the network family, `ptrace`, `execveat`, `clone3` and `unshare` (foreign architectures never run; the filter pins are unit-tested), and a best-effort `unshare(CLONE_NEWUSER, CLONE_NEWNET)`. On Windows the profile is an AppContainer with no capabilities inside a Job Object (`sandbox_windows.rs`: kill-on-close, one process, memory/CPU limits, UI restrictions, handle list, child processes forbidden, output-size watch, per-run scratch folder; no admin or UAC), verified 26/26 on the owner's PC (`HistoryTest/runs/2026-11-29_065038Z_s2-converter-pc_2673d17`). The runner fails closed on other platforms (`unsupported-platform`), refuses non-S2 formats, sources/outputs outside models_dir and existing outputs, and accepts the output only after the safe-format sniff (safetensors framed-JSON header or GGUF magic) - a refused output is removed and every attempt is recorded in the security event log. Route: `POST /v1/nexus/converter/sandboxed`, a management route behind the `UNX-API-06` guard. The live test drives the route end to end; the escape review records the honest correction that `openat`/`execve` blocking needs target-side hardening (Landlock or child-side filter cooperation) and stays open - the escape value is unchanged.

Offline Mode default (owner decision 2026-12-20): the runtime **ships with Offline Mode ON** (`OfflinePolicyState::default()`: no outbound backends or Hub lookups, `HF_HUB_OFFLINE` / `TRANSFORMERS_OFFLINE` / `NEXUS_OFFLINE_MODE` set for supervised backends). Switch it off only for a session that needs the network, e.g. test runs: `POST /v1/nexus/offline` with `{"offline_mode": false}`. Pinned by `backend_protocol::tests::offline_mode_ships_on_by_default`. **Strict Offline Mode** (safeguard `offline_airgap_lockdown`, off by default) keeps Offline Mode on: it acts at once and after a restart, and a request to switch Offline Mode off then answers `409`. See [the safeguards page](../track2/fourth-mode-safeguards-architecture.md), which also says which of the other safeguards the runtime acts on and which it only records.

Backend health (`UNX-API-04`): `crates/nexus-runtime/src/backend_health.rs` evaluates every backend in the declared catalog and `GET /v1/nexus/backends` embeds the report as `backend_health`. The evaluation is a pure function of declared manifests, the current offline policy and host figures - no backend process is started, nothing is probed - and every check names its subject and verdict with fixed, display-safe reasons. Four checks: `policy-loopback` (an isolated backend is policy-blocked when Offline Mode is on and loopback backends are disallowed, `DR-28`), `host-gpu` (a GPU-requiring backend fails when no compute adapter was detected; an adapter without a VRAM figure reports `unknown` - the runtime never invents one), `host-memory` (the declared overhead must fit the configured arbiter ceiling; no ceiling is `unknown`), and `identity-digest` (an isolated backend without a pinned digest is `unknown`; the digest is pinned at install, `UNX-RUN-23`, so the built-in declarations honestly report isolated backends as not yet healthy). Statuses are `ready`, `policy-blocked`, `host-insufficient` and `unknown`; `healthy` means every check passed and an `unknown` verdict is a failure, never an assumption. The record carries `unlocks`, the capabilities the backend unlocks when usable. Four unit tests and the live route test pin the behavior; a static Python mirror re-implements the evaluation over the real catalog and reports 10/10 checks.

Embeddings, rerank and image parts in chat (`UNX-API-05`): the OpenAI-compatible surface grows additively and text-only clients keep byte-identical shapes. `POST /v1/embeddings` accepts a string or an array (batch cap 128, per-text cap 32 KiB) and returns the OpenAI `list` shape. An embedding model runs its full forward pass and its own pooling ([native-embeddings.md](native-embeddings.md)); a chat model answers with the mean of its token embedding rows, read-only through `embed_lookup`. Every vector is L2-normalised, and the answer carries the token-count usage and the `UNX-RUN-26` embedding-space descriptor (`nexus_embedding_space`); `prompt_variant` selects `query` or `passage` and a no-token input embeds as the honest zero vector. `POST /v1/rerank` (at most 127 documents) works in two ways. A reranker model reads the query and each document together and answers with its raw score, method `cross-encoder` ([native-rerank.md](native-rerank.md)). Any other model embeds the query in the `query` variant and the documents in the `passage` variant and scores by cosine, method `bi-encoder-cosine`, with a note that this model has no cross-encoder head. Both sort descending with stable ties and honour `top_n`. Chat accepts typed content parts: text parts join in order, `image_url` parts are counted (data URLs with declared MIME and byte totals; remote URLs are never fetched), and oversized parts and unknown part types are refused with fixed messages. A model with a vision encoder sees the data URL pictures (`nexus_vision.status: grounded`, [native-vision.md](native-vision.md)) and refuses remote URLs. For any other model the pictures are not decoded and the response says `received-not-grounded`. `nexus_vision` is present only when image parts were sent. Both routes sit in the CORS allow-list beside the other `/v1` routes. Two unit tests and the live test pin the behavior; a static Python mirror reports 14/14 checks.

Fit estimate versus measured load (`UNX-DET-13`, 2026-11-26): `NexusEngine::resident_bytes` reports what the runtime actually keeps on the heap after load - the pre-loaded 1D RMSNorm vectors, GGUF RoPE divisors and the owned sensitive SSM parameters - while the weight tensors themselves stay memory-mapped, so the container length is their honest figure. The live test drives the runtime's own fit route (always labelled `is_estimate` with named `assumptions`) and a real engine load on a compiled synthetic model, then records all three errors: weights (estimate vs container bytes - nil by construction, pinning the input linkage), runtime overhead (the estimate floors at 128 MiB; the measured residency of a tiny engine is orders of magnitude smaller, so the absolute error is printed and bounded at 160 MiB), and KV/state (the estimate's assumed 4096-token context vs the measured resident state, inside the estimate's stated cap). Every error is printed in the comparison line and bounded - recorded, never hidden. The recorded figures are synthetic-model figures; a published real-model comparison belongs to the phase-gate evidence.

Neutral generation-parameter schema (`UNX-API-13`, 2026-11-26): `registry/unx-generation-params.json` carries the neutral parameter names per task (`text-generation`, `text-to-image`, `text-to-speech`), the sampler and scheduler name registry with aliases (`nucleus` → `top_p`, `DPM++ 2M Karras` → `dpm++_2m_karras`, `euler_a` → `euler-ancestral`), the per-backend support statement (the native runtime's mapped parameters exactly match its `GenParams`; the isolated backends are declared, never bundled, per `UNX-D6`) and the stated OpenAI dialect subset. `GET /nexus/generation/schema` serves the schema and resolves one name against both registries (`?resolve=<name>`). The OpenAI routes map exactly the stated subset: unknown fields are captured with `serde(flatten)` and validated before any engine loads - output-affecting unmapped fields (`presence_penalty`, `frequency_penalty`, `logit_bias`, `best_of`, `echo`, `logprobs`, `top_logprobs`, `response_format`) are refused with the registry's named reasons, `n` is refused when it is not exactly 1, `presence_penalty` and `frequency_penalty` are accepted only at 0 (OpenAI's default, which changes nothing; chat apps such as NextChat always send them, `NTI-30`, 2026-12-12), and metadata-only fields (`user`, `stream_options`, `metadata`) are ignored as the schema states. The desktop form built from the schema is the remaining UI part of the row.

Adapter fit validation and the draft-model vocabulary check (`UNX-RUN-15`, 2026-11-26): `nexus_runtime::adapters` builds an adapter plan from paired `lora_A`/`lora_B` safetensors shapes (the rank from the A rows, dims from both shapes) and refuses a non-fitting adapter with a named reason - unpaired LoRA halves, disagreeing ranks, a rank above the target's dimensions or the 1024 workspace cap (CWE-400), a target module that does not exist in the loaded engine's tensor list, an input width that does not fit the base (`gate_proj`/`up_proj` check against `intermediate_size`, everything else against `hidden_size`), and a declared vocabulary that does not share the base's token space. `POST /v1/nexus/adapters/validate` runs the checks pure - nothing is loaded - and answers `refused: {field, reason}` for the desktop. The hot-swap state (`AdapterSet::attach`/`detach`/`snapshot`) swaps adapters atomically without reloading the engine (later adapters override earlier ones per target module), the pure LoRA delta core `apply_lora_delta` (`y = B(A x) * alpha/rank`) is unit-tested on a known case, and the decode-loop wiring of that delta lands with the `N3` speculative-decoding integration - the row stays Partial on that in-loop application, not on the validation or the swap state. `validate_draft_model` refuses a draft whose `vocab_size` differs from the base (draft and base emit token ids into the same logits space) and a draft without the `draft-model` role; a narrower draft width is allowed and recorded.

Hand-off of packed components to backends (`UNX-RUN-12`, 2026-11-26): `nexus_runtime::handoff` chooses, per platform and with the reason recorded, how a packed component reaches a backend - `RangedHandle` (path + segment extents; the backend opens and maps the container itself; the zero-copy default on Unix where the bundled engine already maps through `NexusFile`), `CloneToTemp` (a private `0700`/`0600` copy under a per-handoff temp folder - the default on Windows, where open mappings fight replace-on-verify renames and scanner locks, and the forced mode when the backend's sandbox may not read the store root), and `CachedCopy` (a digest-keyed copy in the runtime's handoff cache, reused across sessions). Every copy is content-addressed: the digest is computed while reading and re-verified after the write (TOCTOU, CWE-367) - a mismatch or truncation refuses the hand-off and deletes the partial copy; a corrupted cache entry is re-verified and replaced, never trusted. Clones are capped at 2 GiB (CWE-400) with the ranged handle forced above it; ranged extents are verified against the container length; temp copies are removed when the guard drops (the `UNX-RUN-24` helper-lifetime tie-in). `GET /v1/nexus/handoff/plan` answers the recorded decision for a component on this host without copying anything. It answers only for a file inside the models folder (CWE-22).

Helper lifetime (`UNX-RUN-24`, 2026-11-26): `nexus_runtime::helper_lifetime` manages helpers so they end with their parent - the registry's drop path and `stop_all` fire every helper's stop handle, thread-backed helpers poll the flag and child processes are terminated best-effort - and the orphan sweep at start reads the previous run's `helpers-state.json` (ids and pids only, never paths or arguments), attempts one bounded `kill`/`taskkill` per pid, marks the records swept and rewrites the file empty, so a `kill -9`'d runtime leaves nothing running. Health checks mark helpers healthy/unhealthy; the rolling restart budget allows 3 restarts inside 60 seconds and **retires** a helper beyond that (a crash loop is stopped, not fuelled); the idle sweep unloads helpers idle beyond 900 seconds and fires their stop handles. `RuntimeAppState` holds the registry, runs the sweep in its constructor, and `GET /v1/nexus/helpers` (with `?sweep=true`) reports records, config and the sweep result.

Backend distribution (`UNX-RUN-23`, 2026-11-26): `nexus_runtime::backend_distribution` keeps the install path honest end to end. The catalogue (`BackendPackageCatalog`) lists the isolated backends - llama-cpp, sd-cpp, whisper-piper - as `declared_without_package` (the platform support table's descriptor-pending rows: declared, not bundlable, `UNX-D6`), and `plan_install` is a pure plan, never an execution: it refuses without the user's approval (`UNX-D6`), refuses an unknown package or a catalogue entry without a digest (`catalog`), refuses an unsigned package unless `allow_unsigned` was set explicitly (`signature`), refuses a runtime older than the package's minimum (numeric comparison with the semver prerelease rule, `version_lt`), and refuses a downloaded artefact whose SHA-256 or size differs from the catalogue pin (`digest`/`size`) - every refusal names its field and reason. The installed registry (`installed-backends.json` under the backends root; ids, versions, digests, states - never absolute paths, CWE-200) commits an approved plan as the active record, demoting the previous active to `removed` and keeping its digest as the rollback pin; `verify_installed` re-checks the on-disk digest and size and **quarantines** a mismatch fail-closed (the state is persisted, so a corrupted install is never reported active); `rollback` refuses when there is no active install, no previous pin, or the on-disk previous artefact does not match the recorded pin before reactivating it. `GET /v1/nexus/backends/catalog` (support table included), `POST /v1/nexus/backends/install-plan` and `GET /v1/nexus/backends/installed` expose the three pieces; execution stays with user-installed isolated backends.

API surface discipline (`UNX-API-14`, 2026-11-26): `nexus_runtime::api_surface` declares the whole public surface as one table the runtime, the proxy and the desktop read via `GET /v1/nexus/api/surface` - every row carries its placement per modality (media routes live on the runtime only, so uploads never cross the proxy as base64-in-JSON; text compat is served by both surfaces; control lives wherever its surface lives), a per-route body limit (control 1 MiB, text 4 MiB - the historical global default, which unlisted POST paths keep - media 64 MiB, and 26 MiB for the two sweep routes `/v1/nexus/sweep/run` and `/v1/nexus/sweep/stream`, which carry a whole document), whether the upload is streamed and the output kind. Media parts cross text-only stages as opaque digest handles (`MediaPart` = mime + SHA-256 + length; `pass_media_through` is identity by type - a stage cannot re-encode bytes it was never given). `POST /v1/nexus/media/upload` consumes the body chunk-wise (`UploadStream` enforces the cap at the first over-cap chunk, buffers nothing, computes the digest while reading), stages the part file `0600` and renames it into the digest-keyed `media/uploads/<32hex>.<ext>` only after completion (idempotent for the same bytes), answering a file handle (`path`, `sha256`, `bytes`, `mime`) - never bytes; `GET /v1/nexus/media/fetch` validates the handle against the media root (`CWE-22`, no absolute paths, no traversal), hashes it fresh and streams the file with its content type and `x-nexus-media-sha256`. A per-route middleware enforces the declared caps on the declared Content-Length (413 naming `UNX-API-14`) while the transport backstop admits the largest declared class; engine-side media backends stay behind `UNX-RUN-05`/`UNX-RUN-16`/`UNX-RUN-17`.

Isolation profiles (`UNX-RUN-03`, 2026-11-26): `nexus_runtime::isolation` implements the platform matrix of the backend-protocol spec (§3.2, measured by the `UNX-RUN-21` spike) for the two profile targets - the CPU parser (read-only, one inherited handle, no network, no extra file access, no exec) and the GPU helper (network denied before any code runs, read-only model handles, scratch dir, GPU adapter access). On Linux x86_64 the layers are enforced, not declared: `PR_SET_NO_NEW_PRIVS`, `PR_SET_PDEATHSIG(SIGKILL)`, the target's `setrlimit` set (the parser read-only with `RLIMIT_FSIZE 0` and a 2 GiB address cap; the helper without an address cap - GPU mappings exceed it), a best-effort `unshare(CLONE_NEWUSER | CLONE_NEWNET)` and a deterministic seccomp-cBPF filter built from one list of call groups ([helper-sandbox-calls.md](../files/helper-sandbox-calls.md)). Both targets have a filter **before** `execve`: the GPU helper's refuses the network, io_uring and other processes, the parser's also every file change. The parser's full filter would block its own exec, so the child **self-imprisons** at startup via `isolation::self_imprison` before touching a byte of input; from then on only its memory, threads, clocks and open descriptors work. Every hardening failure aborts the child (fail closed: a helper that cannot be isolated does not run). For Windows and macOS the two profiles are a design only: the Job Object limits, the restricted-token and no-network layers and the `sandbox-exec` profile are shown as data on `GET /v1/nexus/isolation` with `enforced: false`, and no helper runs under them. What each helper really gets on this computer is in the `helpers` list of the same answer (since 2026-12-26): `confined`, `not-confined` or `refused`, with the mechanism. On Windows the PyTorch converter, the document converter and the helpers that change a store or an embodied memory run in an AppContainer of their own inside a Job Object; page OCR, the dream verifier, Piper, voice cloning and services with a profile are refused; `nxdb` reads stores and embodied memories without an operating-system sandbox. Table: [helper-sandbox-calls.md](../files/helper-sandbox-calls.md#which-helper-runs-where). The supervisor's `SupervisedSpec` carries an optional `isolation` profile applied at spawn (`pre_exec`), and the live self-probe test proves the row's guarantee on Linux x86_64: a re-invoked test binary under the GPU helper profile gets `EPERM` on `socket()` while file access stays honestly allowed; the same binary self-imprisoned as the CPU parser gets `EPERM` on `socket`, `open`, `unlink` and `execve` while the inherited stdin handle still reads - no network, no extra file access, measured.
First-backend contract (`UNX-RUN-05`, 2026-11-26): `nexus_runtime::backend_first` owns the contract the first external backend - `llama-cpp-isolated` from the catalog, a user-installed isolated worker per `UNX-D6` - must satisfy, as data the runtime serves and checks, not as decode. The **declared features** (`BR-17`, `BR-18`, `BR-36`) now ride the backend handshake itself (`BackendManifest.declared_features`, serde-defaulted; the other manifests stay empty until their rows): `gguf-sharded-loading`, `mmproj-projector-binding`, `schema-constrained-output`, `embeddings-space`, `rerank-score` and `streaming-chat`. The **conformance matrix** maps every claimed task (text-generation, chat, vision-qa, embeddings, reranking) to the `UNX-QA-03` suite that decides it with the honest "when it passes" wording, and the suite-kind table is served on `GET /v1/nexus/backends/conformance` - a Python mirror cross-checks that table against `scripts/conformance-suite.py` so the two can never drift. The **GGUF load plan** (`POST /v1/nexus/backends/load-plan`, the model confined inside the models directory, `CWE-22`) reads headers only through `nexus-detect`'s bounded readers (`UNX-FMT-03`, `UNX-FMT-08`): the architecture must be in the declared text set, split shard sets must be complete with no header disagreement, an `mmproj` sidecar is paired by name and its lineage must be proven (the `CWE-345` compat rule - a mismatched basename refuses the load, an unproven one is a note that keeps vision-qa ineligible); refusals are named findings (`no-gguf-text-model`, `unknown-architecture:<a>`, `shard-set-incomplete:missing-[..]`), never exceptions. The **schema-constraint descriptor** surfaces what the `UNX-API-13` registry already declares for the backend (mapped params, samplers, notes) plus today's honest `response_format` refusal read from the registry itself. The decode conformance itself - the generation-heavy suites - stays `blocked-without-model` until an engine actually runs; the row stays Partial on that, not on the contract, the matrix, the load plan or the descriptor. Module tests build GGUF header fixtures (complete and incomplete shard sets, mmproj pairing, lineage mismatch, unknown architecture) and two live route tests pin the served contract and the refusals; a static Python mirror reports 37/37 checks.
Documents, retrieval and memory recall (`UNX-RUN-14`, 2026-11-26): `nexus_runtime::documents` builds the retrieval half of the runtime - extraction, chunking, a vector index beside full-text search, citations and memory recall - as one bounded, in-memory index. Extraction is native for plain text and Markdown only and capped before any read (`UNX-SR-03`: 2 MiB per document, 2,048 characters per chunk, 4,096 chunks per document, 512 documents, 2,048 memories, 8,192 vectors, 4,096 dimensions - `CWE-400`); every structured binary format is refused natively with a named `helper-required:<ext>` reason because such parsers are not part of the Rust core and must run in the isolated helper process (`UNX-SR-07`), never inline. The chunker cuts at sentence-ish boundaries with a word-aligned overlap and records character ranges, and the chunk text is exactly the source slice over its range - the overlap prefix begins at a word boundary and injects no separators (pinned by test and mirror). Full-text search tokenizes both sides, weights distinct-term coverage with `1 + ln(tf)` and caps queries and results; vector search is cosine top-k over embeddings attached as data (`attach` routes; the index never computes a vector - the embedding backend supplies them, `UNX-RUN-05`/`BR-17`) with the dimension gate and the zero-vector gate refusing by name. Every result is a citation: chunk id, name, character range, snippet and score, so an answer over an ingested document names the passages it used. Memory recall (`BR-41`) is the same index under `scope=memories` (`remember`, then vector or full-text recall); the proxy's `/nexus/memories` store feeds it when wired. The `nx:ocr` gate (`BR-40`) is honest: an image page is refused `image-page-unreadable` until a backend serving `nx:ocr` exists, then it queues for recognition (`ocr-queued`) - recognition itself stays with the backend. Six routes on the runtime surface (`ingest`, `search`, `vector-search`, `attach`, `remember`, `stats`), declared in the `UNX-API-14` table as runtime-only. Six module tests and one live route test pin the behavior; a static+behavioral Python mirror re-implements the chunker and the cosine ranking over the same fixture and reports 41/41 checks. Since 2026-12-12 (`NTI-45`) the ingest route also takes a `document` field: office files, PDFs and e-books are converted to Markdown in the isolated `nexus-docconv` helper (still never parsed in the runtime process, `UNX-SR-07`) and indexed with `converted:anydoc-0.2.5` provenance (`anydoc-0.2.5-nexus-1` since NTI-72); see [document-conversion.md](document-conversion.md).
Optional dialect adapters (`UNX-API-10`, 2026-11-26): `nexus_runtime::dialects` adds the three optional dialect adapters of page 07 `BR-32`, each a pure request/response translation in front of the neutral surfaces with a **compatibility test per adapter** (the row's done-when): `anthropic-messages` (`PAR-B3` - Anthropic `/v1/messages`: `system` to a system message, text and base64 image blocks to neutral parts (`data:` URLs; remote sources refused - the media rules never fetch), `stop_sequences` to `stop`, `top_k` mapped, tool blocks and `tools` refused by name (lifted by `NTI-100` below), the answer mapped back into the `message` shape with `stop_reason` (`end_turn`/`max_tokens`/`tool_use`) and `input_tokens`/`output_tokens` usage), `responses` (`PAR-B4` - `instructions` to a system message, `input_text`/`input_image` items mapped, `max_output_tokens` to `max_tokens`, stateless notes recorded, remote image URLs refused, the answer mapped into the `response` shape with total usage) and `image-ui-txt2img` (page 06 `J1`, the AUTOMATIC1111 parameter set mapped onto the neutral `text-to-image` task of the `UNX-API-13` registry, unknown fields refused by name, batches over one refused). Every adapter is **off by default** and must be enabled by name (`POST /v1/nexus/dialects`; a disabled dialect answers the named `dialect-disabled` refusal, never a silent translation); the text adapters ride the real neutral chat handler (no copy of the pipeline - streaming was refused in adapter v1 with a named reason (streams since `NTI-100`), and the neutral refusal keeps its status as the dialect's error envelope), and the txt2img adapter reports the declared image backend honestly (`backend-unavailable`, `UNX-D6`) - the translated request is returned, never a fabricated image. The declared surface carries the five rows (`/v1/messages`, `/v1/responses`, `/sdapi/v1/txt2img`, `GET|POST /v1/nexus/dialects`) as runtime-only. Four module tests (one compatibility test per adapter plus the declaration test) and one live route test pin the behavior; a static+behavioral Python mirror re-implements the Anthropic translation and the response mapping over the same fixture and reports 35/35 checks.

Dialect adapters v2 and reply limits (`NTI-100`, 2026-12-13): the two text adapters now carry what coding-agent
clients send, so Claude Code and Codex can talk to the runtime without router9.
- **Anthropic `/v1/messages`.** It accepts custom `tools` (mapped to OpenAI function tools; Anthropic server tools
  such as `web_search_*` are left out with a `server-tool:ignored:<type>` note) and `tool_choice`. `tool_use`
  blocks in assistant turns become `tool_calls`, and `tool_result` blocks become `tool` messages placed before the
  user's text. `system` turns inside `messages` join the leading system message, or become a marked
  `[instructions]` user turn later in the conversation. `thinking` blocks and the `context_management` /
  `output_config` fields are noted as ignored. Of the `thinking` field, `budget_tokens` caps the model's thinking when
  the model has a thinking block (`BML-11`, 2026-12-22, see
  [mid-prompt extensions](mid-prompt-extensions.md)); the rest is noted as ignored. A gateway sends the same budget to
  `/v1/chat/completions` and `/api/chat` in the header `x-nexus-think-budget`. A refused request is now HTTP 400;
  it was 200. Answers with tool calls come back as `tool_use` blocks.
- **Responses `/v1/responses`.** The `developer` role maps like `system`. `function_call` and
  `function_call_output` items map to tool calls and tool results, `output_text` history is accepted, and
  `reasoning` items are noted as ignored. Function `tools` are mapped, while built-in tool types are noted and left
  out. Answers with tool calls come back as `function_call` output items.
- **Streaming.** `stream: true` now streams on both routes. The runtime's own OpenAI chat stream is parsed frame by
  frame and re-encoded with the same Anthropic and Responses SSE encoders that `nexus-router9` uses (workspace
  crate). A refusal before the stream starts keeps the JSON error envelope; a failure after it starts ends with the
  dialect's SSE error frame. Token counts reach the dialect's final event: the runtime's final stream chunk
  carries `nexus_usage` (now also on the buffered tool-call turn), which the re-encoder reads; before this Codex
  reported "tokens used 0". While the model reads a long prompt or writes a tool call, the client gets a keep-alive
  every 15 s (an SSE comment, on `/v1/messages` also a `ping` event). Until 2026-12-22 these were never sent
  (`BML-11`): the inner stream's own keep-alives restarted the timer.
- **Reply limit when a request sets none.** The default is now `DEFAULT_REPLY_TOKENS` = 2,048; it was 32, which
  cut off clients such as Aider that never send a limit. `POST /v1/nexus/runtime/config` can still change it.
  A runtime config saved earlier keeps its stored value.
- **Opt-in clamp.** With `NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1`, an ask above the 4,096-token safety cap is served
  with the cap instead of refused. Qwen Code asks for 32,768 and Claude Code for 32,000. The switch is off by
  default, and the cap itself never moves.
- Unknown roles, item types and block types are still refused by name. Item and tool counts are capped
  (4,096 / 256), and client-supplied words in notes are reduced to one short plain token (CWE-117).
- Gate (2026-12-13, cloud, Qwen2.5-Coder-1.5B Q4_K_M): Claude Code 2.1.337, Codex 0.177.3 (Responses wire) and
  Qwen Code each answered a chat cell straight from the runtime, with no proxy or router, using a short system
  prompt. Full-size agent prompts (about 14k tokens) take many minutes to read on a 4-core CPU, so they are a
  PC check (`NTI-PC-2`). Codex must run with stdin closed (`< /dev/null`) in scripts, or it waits for more input.
- Evidence and gate: see [NTI-100 in the plan](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md) and the run listed
  under Test evidence.

Stop on disconnect with continuous batching (`NTI-131`, 2026-12-14): with `NEXUS_BATCHING=1` the prompt is read on
the batch scheduler thread, which has no cancel probe, and the caller's thread waited for a token without looking at
its probe, so a dropped request kept being prefilled to the end. Now the waiting caller (`RunningRequest::wait`)
wakes every 25 ms and after every token, asks its probe, and sets the request's cancel flag; the scheduler ends a
running request at its next step and removes a still-queued one before admission (`BatchScheduler::withdraw`, counted
as `withdrawn` in the batching stats) so it never takes a slot or KV pages. Measured with
`scripts/research/nti131_batching_cancel_gate.sh` (Qwen2.5-1.5B Q4_K_M, 4 cloud cores): all 9 request kinds idle
within 1 s of the drop (`HistoryTest/runs/2026-12-14_042041Z_batching-cancel-nti131_30f5ce9`); the old build never
went idle and burned about 157 CPU-seconds after each drop
(`HistoryTest/runs/2026-12-14_042947Z_batching-cancel-nti131-before_30f5ce9`). CWE-400, NIST SC-5.

Stop on disconnect and prefill speed (`NTI-115`, 2026-12-13): a request whose client closes the connection no
longer keeps the CPU busy until its answer is done.
- How it works: `nexus_runtime::request_cancel` gives each generation worker thread a cancel probe for the length of
  one request (a thread-local `CancelGuard`). Streaming routes ask "is the stream's receiver gone?"
  (`tx.is_closed()`); one-shot routes hold an `AliveGuard` inside the handler's future, which the HTTP server drops
  when the client goes. Prompt reading (`GenSession::prefill`) checks the probe before each sub-chunk of
  `NEXUS_PREFILL_SUBCHUNK` tokens (default 64) and ends with the `client-disconnected` error; decoding checks it
  after each token. Covered: `/v1/chat/completions` (stream, plain, and the buffered tool turn), `/v1/completions`
  (stream, plain), the dialect routes that ride the chat handler (`/v1/messages`, `/v1/responses`), and Ollama
  `/api/chat` and `/api/generate`. `/health` shows `generations_stopped_on_disconnect` (a count only).
- Why it matters (CWE-400, NIST SC-5): an agent CLI that gives up on a slow request used to leave the work running,
  and the next retry stacked on top of it on the same cores.
- Measured (cloud, 4 cores, `scripts/research/nti115_cancel_gate.py`): Qwen2.5-Coder-1.5B Q4_K_M reads prompts at
  51-59 tokens/s (217-1,339 tokens) and every one of 9 request kinds went idle within 1 s of the client closing,
  about 4 s into a ~1,650-token prompt (about 30 s of 4-core work saved per drop). Qwen2.5-Coder-7B Q4_K_M reads at
  9-12 tokens/s, so a 14k-token agent prompt needs over 20 minutes cold on this machine; streamed, plain and tool
  requests went idle within 3-5 s (one 64-token sub-chunk). The runtime kept serving after every drop.
- Not covered yet: continuous batching (`NEXUS_BATCHING=1`, opt-in) runs requests in its scheduler without this probe
  (row `NTI-131`). Prefill on the owner's PC is a PC check (`NTI-PC-2`).
Vision-encoder contract (`UNX-RUN-16`, 2026-11-26): `nexus_runtime::vision` declares the vision-encoder backend's contract for `image-feature-extraction` and `zero-shot-image-classification` (the page-03 task ids the tagger already knows) with the honest decode status - the encoder backend is declared, not bundled (`UNX-D6`), and vectors arrive as data from the caller's encoder, the `UNX-RUN-14` rule. The pure half runs today: `zero_shot_classify` ranks candidate labels against one image embedding by softmax-normalised cosine (max-subtracted, temperature 1, ties broken by label order, ranks 1-based) under the named gates (1,024 labels, 4,096 dimensions, finite non-zero vectors, display-safe bounded label names, `CWE-400`), and `grounds_images` is the `DR-15` "cannot see" flip: a model record grounds images exactly when its task list carries a vision task, so the desktop indicator is a function of the record, never a guess. `GET /v1/nexus/vision/contract` serves the tasks, the flip rule and the caps; `POST /v1/nexus/vision/zero-shot` runs the scorer. Four module tests and one live route test pin the behavior; a static+behavioral Python mirror re-implements the softmax scorer over the same fixture and reports 27/27 checks. The decode conformance passes when a vision encoder backend is wired; the row stays Partial on that, stated on the page-09 row.
Speech backend contract (`UNX-RUN-06`, 2026-11-26): `nexus_runtime::speech` owns the speech contract for the catalog's `whisper-piper-isolated` worker (`UNX-D6`, user-installed and isolated) - the decode stays outside the bundled runtime like `UNX-RUN-05`. The **task contract** maps all five declared tasks to their conformance deciders with honest when-it-passes wording: `speech-to-text` and `audio-translation` to the `UNX-API-07` OpenAI-shape route contracts plus worker-dialect fixtures, `text-to-speech` to the `UNX-QA-03` `text-to-speech` suite (kind declared, passing today), `voice-activity-detection` to the worker dialect's `vad` field, and `voice-cloning` to the consent gate - refused without a written per-person per-purpose consent record even when a backend exists (`UNX-D10`, `UNX-SEC-15`). The **worker dialect** is declared, never executed: the whisper.cpp server conventions (`POST /inference`, multipart `file`/`language`/`response_format` json|text|srt|verbose_json|vtt/`temperature`/`vad`, the `{"text": ...}` answer, `GET /health`; verified against the public specification) and the Piper ONNX+JSON voice pair the wave-2 readers already parse (`UNX-FMT-10`); the worker binary itself is digest-pinned at install (`UNX-RUN-23`). The **published metrics** (`UNX-QA-04` shares the registry): WER and CER are computed - bounded Levenshtein over normalized word/character sequences with the substitution/insertion/deletion split by backtrace, case-insensitive, punctuation stripped, caps on tokens, characters and pairs - and RTF and time-to-first-audio are declared formulas measured when a backend and hardware exist; every publication must carry the sample set id, the hardware and the engine settings. Routes `GET /v1/nexus/speech/contract` and `POST /v1/nexus/speech/score` (declared runtime-only on the `UNX-API-14` surface). Four module tests and one live route test pin the behavior; a static+behavioral Python mirror re-implements the Levenshtein scorer over the same fixtures and reports 39/39 checks.
Transcription and speech routes (`UNX-API-07`, 2026-11-26): the runtime serves the OpenAI audio shapes existing clients already send - `POST /v1/audio/transcriptions` and `POST /v1/audio/translations` (multipart `file`+`model`+`language`+`response_format` in the OpenAI set json/text/srt/verbose_json/vtt, or the whisper.cpp raw `audio/*` body with the model defaulted; the 25 MiB file cap; a bounded hand-rolled multipart parser - part count, field size, filename size and total size decided before any allocation, no new parser dependency) and `POST /v1/audio/speech` (JSON `model`+`input`+`voice`+`response_format` mp3/opus/aac/flac/wav+`speed` 0.25..4.0). The audio container is sniffed from magic only (WAV/MP3/OGG/FLAC/WebM/MP4; a non-audio payload is the named `unknown-audio-format` refusal), the WAV duration is real header math (`data` size over `fmt ` byte rate, streamed-writer sizes clamped to what is present), and the decode answers the honest `backend-unavailable` refusal in the **client's own error envelope** (`error.message/type/param/code`) with the validated audio facts attached (`nexus_audio`/`nexus_speech`), so a conformant client renders it unchanged. The routes are declared runtime-only media rows on the `UNX-API-14` surface (audio bytes stay local, the API-14 rule); the engine-side decode stays with the `UNX-RUN-06` worker contract. Three shape tests in `speech.rs` plus one live route test pin the behavior; a static+behavioral Python mirror replicates the parser, the sniffer and the duration math over the same fixtures and reports 35/35 checks.
Cascade voice pipeline (`UNX-RUN-07`, 2026-11-26): `nexus_runtime::voice_cascade` plans the three-stage cascade - **transcribe** (the `UNX-RUN-06` speech-to-text worker, whisper.cpp dialect), **generate** (the native chat surface), **synthesize** (the `UNX-RUN-06` text-to-speech worker, the Piper voice pair `UNX-FMT-10` reads) - as a pure planner and recorder: every stage names where its artifact came from (`supplied` / `native-route` / `isolated-worker`) and what it awaits, and the run is refused - never silently degraded - when a stage has neither an artifact nor a wired backend. Supplied artifacts skip their stage (the dry-run step mode that proves the orchestration today); an ambiguous input (audio handle *and* transcript), a malformed media handle (the digest-keyed `media/uploads/<32hex>.<ext>` form is validated, never normalized), a missing voice (no speech out without naming it) and over-cap artifacts are named refusals; `complete` means every stage has its **final artifact now** - a stage awaiting a backend is planned but honestly unresolved. Voice cloning hits the consent gate at planning time, before any stage executes (`consent-required:voice-cloning`, `UNX-D10`/`UNX-SEC-15`). Routes `POST /v1/nexus/voice/cascade` (plan one run) and `GET /v1/nexus/voice/cascade` (the stage table, the request fields, the done-when), declared runtime-only on the `UNX-API-14` surface. Three module tests and one live route test pin the behavior; a static+behavioral Python mirror re-implements the planner over the same fixtures (and caught the `complete`-semantics gap before commit) and reports 31/31 checks. The done-when - speech in, speech out through a language model - completes when the isolated workers and a loaded model serve the stages. **Since 2026-12-07** `POST /v1/nexus/voice/cascade/run` executes the three stages with the served backends (native Whisper, the loaded text model, Piper or native VITS); see [`real-media-production.md`](real-media-production.md) section 6c.
Speech measurement protocol (`UNX-QA-04`, 2026-11-26): `nexus_runtime::speech_measure` owns the measurement protocol the `UNX-RUN-06` metrics registry promised: two **public sample sets** are declared with licence and scope - `librispeech-test-clean` (read English audiobooks, 2620 utterances, the standard WER/CER reference set) and `ljspeech-1.1` (13100 clips, the standard TTS set, scored by RTF/TTFA and round-trip WER) - and a publication must name one of them: numbers on a private set are not comparable and are refused (`sample-set-undeclared`). The acceptance - *published with hardware and settings* - is enforced by the record validation, not by discipline: a record without the machine that produced the number (`hardware-required`) or without the engine version, model, language and decode flags (`settings-required`) is refused, never stored, as are metric/task mismatches (`metric-mismatch:RTF not scored on librispeech-test-clean`), out-of-range values, malformed ISO 8601 run dates and control characters in either free-text field. Publications accumulate in a bounded in-memory store (`CWE-400`, 64 records) that starts **honestly empty** - no measurement run exists until the `UNX-D6` backend and target hardware run the protocol, and the routes say so rather than implying numbers. Routes `GET /v1/nexus/speech/protocol` (the sets, the record fields, the status), `GET`/`POST /v1/nexus/speech/reports` (the store), declared runtime-only on the `UNX-API-14` surface; scoring itself stays `POST /v1/nexus/speech/score` (`UNX-RUN-06`). Four module tests plus one live route test pin the behavior; a static+behavioral Python mirror re-implements the record validation over the same fixtures and reports 33/33 checks. Real numbers publish when the isolated backend runs on target hardware; the protocol, the record shape and every refusal are proven today.
Audio/video encoder contract (`UNX-RUN-17`, 2026-11-26): `nexus_runtime::av` contracts audio encoders and video frame sampling as inputs to a language model, in the page-05 §7.1 binding vocabulary: an **audio-text-to-text** run binds `audio-encoder.embeddings` to `llm.input-embeddings` with the named checks `width-equal` + `family-match` (the catalog's libmtmd two-file backend form - model plus `mmproj`-style projector, `UNX-D6`/`UNX-RUN-05`'s declared feature), and a **video-text-to-text** run inserts the frame sampler before the `UNX-RUN-16` vision encoder (`frame-sampler.frames` → `vision-encoder.frames` under `frame-cap`/`pixel-budget`, then the same embedding binding). The **sampling policy** takes a frame rate or a frame count, never both (the either-or rule the public multimodal processors state and enforce): fps is reconciled into a bounded frame count clamped to `[4, 128]` and floored to the pair factor 2, then the timestamps are the uniform linspace over the clip - deterministic pure math, no decoder run in the sandbox, mirror-checked. The request planner records where each artifact comes from and what it awaits (the `UNX-RUN-07` state vocabulary, the `ArtifactSource` enum reused), media arrive as digest-keyed handles (`UNX-API-14`: bytes never cross a text stage; handles validated, never normalized), one media kind per request, and every missing piece is a named refusal (`task-unknown:<t>`, `input-ambiguous:audio-and-video`, `audio-handle-invalid:<h>`, `duration-required-for-sampling`, `sampling-ambiguous:fps-and-nframes`, `question-too-long`, `mime-unsupported`). Routes `GET /v1/nexus/av/contract` (tasks, bindings, sampling, done-when) and `POST /v1/nexus/av/plan`, declared runtime-only on the `UNX-API-14` surface. Four module tests plus one live route test; a static+behavioral Python mirror re-implements the sampling reconciliation and the planner over the same fixtures and reports 56/56 checks. The decode half - an encoder actually answering about a clip, frames actually sampled - completes when a conformant backend serves the binding.
Media safeguard presets and consent records (`UNX-SEC-07`, 2026-11-26): `nexus_runtime::media_safeguards` extends the safeguard-registry pattern of `fourth_mode_safeguards` to image, voice and video, per page-08: nine declared rules, each citing the decision, standard row or law that fixes it, and **seven of them are the locked core** - voice-cloning consent (`UNX-D10`'s "consent for voice cloning"), face-identity consent (`UNX-SR-22`), the synthetic-provenance mark (the `UNX-SEC-15` legal read), the intimate-content block (TAKE IT DOWN Act), the child-safety block (absolute), bounded-decoders-only and output-checks-before-return (`UNX-SR-13`). **The locked core cannot be switched off** - not by a toggle (`locked-core:<id> cannot be switched off`), not by a preset (`apply_preset` re-enforces the core first and a preset's answer for a locked rule is always on), and the registry reports the invariant (`locked_core_intact`) so an evaluation never runs while a locked rule is off. Three presets (`safe-default` - the `UNX-D10` answer, `strict-local-only`, `research-lab` which relaxes only the configurable rules). **Consent records** carry the legal bar: written (a verbal yes is below the bar every source sets - page-08 §8.1), per-person, use-specific purpose, ISO 8601 date, the `consent-<32hex>` id form validated never normalized, duplicates refused, bounded (`CWE-400`); records stay local and only ids enter production records or exports (`UNX-SR-22`); revocation is dated and visible to every later check (the quarantine of outputs is `UNX-SEC-18`, built on this row). The **job gate** (`POST /v1/nexus/media/job-check`) refuses voice-cloning/voice-conversion/face-identity work without a valid, unrevoked, scope-matching record and lists the applied rules per media kind - the same gate `UNX-RUN-06`'s task contract and `UNX-RUN-07`'s planning gate name. Routes: `GET /v1/nexus/media/safeguards`, `POST /v1/nexus/media/safeguards/toggle` + `/preset`, `GET`/`POST /v1/nexus/media/consent`, `POST /v1/nexus/media/consent/revoke`, `POST /v1/nexus/media/job-check`, all runtime-only on the `UNX-API-14` surface. Four module tests plus one live route test (which attempts the switch-off over HTTP and sees the refusal); a static+behavioral Python mirror re-implements the registry, the consent store and the gate over the same fixtures and reports 59/59 checks - it caught the preset-wants-locked-off bug before commit.
Generation record format and provenance marking (`UNX-SEC-08`, 2026-11-26): `nexus_runtime::generation_record` lands the P4 split review F-G33 asked for - the record format and speech here, the image and video specifics in P5. The **record format** anchors on the SHA-256 of the produced bytes and carries the media kind, the producing task and producer, every contributing model digest (at most 16), the ordered pipeline steps, the bounded settings, the ISO 8601 UTC generation time, the explicit-label decision (`{required, surface, reason}` - the deployer setting, EU 50(4)), the edit-assist flag and the `UNX-SEC-07` consent ids (ids only, `UNX-SR-22`). The **marking decision is recorded data**, not prose: the machine-readable implicit layer rides the C2PA Content Credentials 2.4 profile (the candidate the `UNX-SEC-15` legal read converges on) in the layered shape the EU Code of Practice requires and the China/India implicit-label duties demand - metadata that must survive export, plus the explicit label as a deployer flag default-on for photoreal people content. **No strip feature ships**: enabling the modification, hiding or removal of provenance markers is its own violation (India's IT Rules amendment; China's platform verification duty) - there is no code path that removes a mark, and the surface test proves no strip route exists. The **merge decision** page-08 left to this row: the `UNX-D16` EU AI Act modification record and the generation record stay separate, cross-referenced by content digest only. The **edit-assist distinction** (EU 50(2) exception): a record claiming both an assistive edit and a generated marking is refused as a contradiction. Verification binds the record to the bytes (`record-mismatch:<recorded>!=<actual>` - provenance survives copying); the bounded store keeps one record per output digest and starts honestly empty until the `UNX-D6` backend produces its first output (the `UNX-RUN-06` speech tasks declare this record, so synthetic speech never ships unrecorded). Routes `GET`/`POST /v1/nexus/media/generation-record` + `POST /v1/nexus/media/generation-record/verify`, runtime-only on the `UNX-API-14` surface. Four module tests plus one live route test; a static+behavioral Python mirror re-implements the validation and verification over the same fixtures and reports 58/58 checks.
Memory arbiter (`UNX-RUN-25`, 2026-11-26): `nexus_runtime::memory_arbiter` is the memory budget across several loaded backends the `UNX-RUN-04` router row points at: it owns a **ceiling per device** (`cpu` and each `gpu:<n>`, configured separately), takes the `UNX-DET-13` header-derived estimate (always labelled an estimate, never a measured figure) as the reservation size, and runs the **pre-load fit check** the row's acceptance needs - a load that would not fit is **refused or evicts by policy, and the desktop is told why**: every plan and every refusal carries `explain` with the arithmetic (reserved of ceiling, requested, freed, and for a refusal the pinned bytes that block the way). The check is a pure dry run (`plan_fit`); applying a reservation (`reserve`) runs the same check, evicts the planned victims and records the winner. The eviction rule honors pins (a pinned reservation is never a victim) and the policy (`lru` by last-use order, `largest-first` by size - the `UNX-RUN-04` policy names), and the arbiter fails closed: `/plan` and `/reserve` are refused until a ceiling is configured for the device. A model that the server loads itself for a request is held to the `cpu` ceiling once one is set (it is refused, or idle models make room); without a ceiling it loads with no limit from the arbiter. The arbiter is process-local bookkeeping - no weights are loaded or freed here; the release travels with the supervisor's lifecycle (`UNX-RUN-02`) and the real ceiling is the host figure the `UNX-RUN-03` health evaluation reads. Routes `GET /v1/nexus/memory/state`, `POST /v1/nexus/memory/policy` + `/plan` + `/reserve` + `/release`, management-guarded like the router routes and declared runtime-only on the `UNX-API-14` surface. Four module tests plus one live route test; a static+behavioral Python mirror re-implements the fit check and the eviction rule over the same fixtures and reports 27/27 checks.
Memory arbiter wired into engine loads (`UNX-RUN-25`, 2026-12-08): once an operator sets a `cpu` ceiling with `POST /v1/nexus/memory/policy`, every real model load goes through the arbiter. **Before any weight is read**, `get_or_load_engine` runs the fit check with the model file size as the estimate (`.nexus`/`.nxm` or a direct GGUF/safetensors/Ollama/LM Studio file) and refuses with the arbiter's `explain` when the load cannot fit even after evicting every idle, unpinned reservation. **After the load**, under the engines write lock, the engine's own RAM estimate (`tier_plan().estimated_ram_footprint_bytes`) is reserved as owner `engine:<lower-cased name>:<8 hex of SHA-256 of the name>`; the arbiter's victims that are engines are **really unloaded** from the cache (LRU by last use; cache hits bump the order), other owners only lose their bookkeeping. An engine a request is using is pinned for the decision (on a copy for the dry run, restored afterwards), so it is never a victim and the new load is refused instead. Unloads (Ollama `keep_alive: 0`, re-converting a model under the same name, an RTM-9 residency eviction) release the reservation. Without a ceiling nothing changes (the arbiter stays bookkeeping and loads behave as before). The fit arithmetic now uses signed headroom, so a ceiling lowered below what is already reserved must pay off the overage before a new load counts as fitting. Lock order: engines, then the arbiter; the memory routes take only the arbiter. Test: `crates/nexus-runtime/tests/memory_arbiter_engine_loads.rs` (4 tests on real synthetic `.nexus` engines). Limitation: the pre-load estimate is the file size, which can be a little larger than the RAM estimate, so a load very close to the ceiling may be refused by the pre-check; GPU devices are not charged by engine loads yet (CPU engines only).
Image generation and edit as jobs (`UNX-API-08`, 2026-11-26): the long-work acceptance - **long work reports progress and can be cancelled** - is met by `POST /v1/nexus/jobs/image`: an image generation or edit request becomes a **job** (`JobKind::Image`, progress unit `renders`) on the `UNX-RUN-08` queue with the same bounded fields the `UNX-RUN-09` contract validates. The request is validated **before any record is created** (every refusal named, 400); the runner then reports progress per stage (plan, validate, render - `progress_total` 3) and honours a cancel at **every stage boundary**, including while the job waits **queued** behind a held lease (the cancel drains it from the FIFO queue and it never runs - the `release_and_promote` queued-drain rule). The render itself refuses honestly until a backend serves it (`UNX-D6`): a fixed message, never a fake image; the queue, the scheduling, the progress and the cancel are real. The route is management-guarded and declared runtime-only on the `UNX-API-14` surface. A live HTTP test proves all three behaviours (a free-slot job's honest refusal with `progress_total` 3; a bad request refused with named fields before any record; a real conversion holding the cpu lease while the queued image job is cancelled with `progress_done` 0 and then never runs - the conversion still completes); a static+behavioral Python mirror re-implements the stage machine (cancel at any boundary cancels; no cancel ends in the honest refusal; a queued cancel never runs) and reports 15/15 checks.
Video and audio generation as jobs (`UNX-API-09`, 2026-11-26): the video route and the realtime channel land on the `UNX-RUN-08` queue: `POST /v1/nexus/jobs/video` and `POST /v1/nexus/jobs/audio` turn the `UNX-RUN-10`-validated requests into **jobs** (`JobKind::Video`/`AudioGen`, progress unit `renders`) with the same stage discipline as the image job (plan, validate, render - `progress_total` 3, cancel honoured at every boundary, validation **before any record**, the `UNX-RUN-08` device lease). The completed artifact is a **digest-keyed file handle with its generation record** (`UNX-SEC-08`). Since 2026-12-08 an installed backend renders it: Text2Video-Zero on SD 2.1 for video ([native-video-generation.md](native-video-generation.md)) and MusicGen for audio, and the finished job names the stored output. Without a backend the job fails with a fixed refusal (`UNX-D6`), never a fake video or fake audio. The **realtime channel** carries the `UNX-RUN-11` contract (the event vocabulary, the server VAD, the barge-in flush budget, the **measured delay fields** - `first_audio_latency_ms` from `speech_stopped`, `roundtrip_ms` from barge-in speech, all measured by the session's own timestamps) and **refuses when no conformant backend is present** with the fixed honest message - never a fake conversation. Routes management-guarded, runtime-only on the `UNX-API-14` surface. A live HTTP test (the video job's honest refusal with `progress_total` 3 and the record note; the init-digest rule refusing before any record; the audio route's cross-task field refusal; the realtime refusal plus the delay contract); a static+behavioral Python mirror re-implements the stage machine and the cross-task rules and reports 19/19 checks.
Realtime voice transport (`UNX-RUN-11`, 2026-11-26): the realtime voice contract lands in `crates/nexus-runtime/src/realtime.rs`: the **declared event vocabulary** (the session's events in lifecycle order - `session.update`, `input_audio_buffer.append`/`commit`/`speech_started`/`speech_stopped`, `response.create`/`cancel`, `response.audio.delta`/`done`, `channel.closed`, `error` - the shapes the public realtime references record and the RTVI client events mirror), the **server voice-activity detection** settings (threshold 0.5, prefix padding 300 ms, silence 500 ms, `create_response`/`interrupt_response`), the **barge-in state machine** (`RealtimeSession`, pure - no sockets): a caller speaking over the response cancels it (`response.cancel`), flushes the buffered playback within the **50 ms budget**, and returns to listening - with the `interrupt_response=false` and `create_response=false` variants honoured; unknown events refused with the allowed list. The **delays are measured**: `first_audio_latency_ms` (speech_stopped to the first audio delta) and `roundtrip_ms` (barge-in speech to the next audio out) recorded by the session's own timestamps, plus the barge-in count and every flush time - the acceptance's **delay measured** half. Bounds declared (`CWE-400`): 64 KiB audio chunks, 8 in-flight channels. **The socket exists since 2026-12-08:** `GET /v1/nexus/realtime/ws?model=<chat model>` (`crates/nexus-runtime/src/realtime_ws.rs`, management token) carries speech both ways when a Whisper folder and a native voice (VITS or Parler) are in the models folder. `GET /v1/nexus/realtime/contract` serves the contract. `POST /v1/nexus/realtime/channel` answers with the path of the socket, the audio format and the client events; without the two speech models it refuses with a fixed message and handles no audio. The socket has its own page: [realtime-voice.md](realtime-voice.md). Two unit tests (the two-way loop with the mid-response barge-in and the budget check; the non-interrupting and no-auto-create variants plus the contract shape) plus a live HTTP test (the contract's events, VAD, budget and delays; the channel refusal without speech models); a static+behavioral Python mirror re-implements the state machine and reports 23/23 checks (it caught the missing Idle→Listening transition before merge).
Video and audio-generation contract (`UNX-RUN-10`, 2026-11-26): the page-03 generation tasks (section 4.1 and 9.2) land as the video/audio **contract** in `crates/nexus-runtime/src/video_audio_backend.rs`: the declared task table (`text-to-video`, `image-to-video`, `image-text-to-video`, `text-to-audio`) with each task's conformance decider (`UNX-QA-03` suites, declared) and an honest when-it-passes statement; the **bounded request schema** with named refusals (video: sides multiples of 64 in 64..=1920, frames 4..=1024, fps 1.0..=30.0, motion_bucket_id 0..=255, noise_aug_strength 0.0..=1.0, steps 1..=150, cfg 1.0..=10.0; audio: duration 0.5..=30.0, temperature 0.0..=2.0, top_k 1..=500; the video fields refused on audio tasks and the audio fields on video tasks; the init image **required** for image-to-video, refused for text-to-video, and always a 64-hex digest key from the `UNX-API-14` streamed upload); and the **limits, documented** from the public pipeline references (Stable Video Diffusion: one image 1024x576, num_frames 14 or 25, 25 inference steps and its do-not-reduce-below-25 note, fps 7, motion_bucket_id 127, noise_aug_strength 0.02, guidance 1.0/3.0; MusicGen: 30-second chunks at 32000 Hz with top_k 250, temperature 1.0, cfg_coef 3.0) - the acceptance's **limits documented** half. The **worker dialect** is declared, never executed: the Diffusers video pipelines and the AudioCraft/MusicGen worker (digest-pinned installs, `UNX-RUN-23`; ComfyUI as the workflow-graph alternative); the render answers a digest-keyed file handle plus its generation record (`UNX-SEC-08`), never raw bytes. The decode stays behind the engine boundary (`UNX-D6`): `GET /v1/nexus/video/contract` and `GET /v1/nexus/audio/contract` serve the contracts, and `POST /v1/nexus/video/generate` + `POST /v1/nexus/audio/generate` validate and then refuse the render honestly - never a fake video or fake audio; adapters ride the `UNX-RUN-09` G4 planner. Two unit tests (every schema refusal named incl. the cross-task field rules and the init-handle rules; the task table parity) plus a live HTTP test (both contracts' shape and limits, a valid request refused honestly, four named refusals on a broken audio request); a static+behavioral Python mirror reports 32/32 checks.
Memory arbitration under pressure (`UNX-QA-06`, 2026-11-26): the `UNX-RUN-25` memory arbiter is tested **across the engine's component kinds** (transformer, embedding, audio-encoder, image-diffusion, mmproj-projector - the arbiter is kind-agnostic, so a kind is an owner label plus its `UNX-DET-13` estimate) with a deterministic switching storm on two devices (5GB cpu, 3GB gpu:0): load and pin the chat transformer, join the embedder, switch the audio encoder in (the unpinned embedder is the only victim, the pin survives), load the image model and the projector on the gpu, try to switch the transformer to the gpu (refused with the arithmetic - it cannot fit even after every eviction), switch back (release, re-reserve, double release refused). Under both policies (`lru`, `largest-first`), after **every single operation**, the state must stay consistent (every device at or under its ceiling, no zero-byte reservations) and every answer must be definite (an `Ok` or a named refusal - `fit-refused:`, `reservation-unknown:`); a panic is the only way the test can fail. The same storm runs **over HTTP** against the `UNX-RUN-25` routes (every answer 200 with `ok` or a named `refused`, never a 500; the `GET /v1/nexus/memory/state` sums stay under the ceilings). A static+behavioral Python mirror re-implements the arbiter rules and replays the exact storm in Python - same evictions, same refusals, same final state (`cpu` 4.5GB, `gpu:0` 2.6GB) - and reports 17/17 checks.
Image backend contract (`UNX-RUN-09`, 2026-11-26): the page-07 rows G1-G4 land as the image backend **contract** in `crates/nexus-runtime/src/image_backend.rs`: the declared task table (`text-to-image`, `image-to-image`, `instruction-editing`, `image-adapters`) with each row's conformance decider and an honest when-it-passes statement; the **bounded request schema** (prompt at most 4096 chars and display-safe, width/height in 64..=2048 and multiples of 64, steps 1..=150, cfg 1.0..=30.0, seeds in the u32-engine range, denoising 0.0..=1.0 and image-to-image only) whose `validate_image_gen_request` names **every refusal**; the A1111-compatible sampler set; and the **G4 pipeline planner** that assembles base + adapters (LoRA, control, upscaler) with compatibility checks - only parts that fit the chosen base are offered, a part that declares no fit is a named refusal (`part-does-not-fit-base:`), weights bounded 0.0..=2.0, at most 16 parts, base always the first step. The **worker dialect** is declared, never executed: the stable-diffusion.cpp worker (digest-pinned at install, `UNX-RUN-23`) exposing the AUTOMATIC1111-compatible image API the catalog records (`POST /sdapi/v1/txt2img`, `/img2img`; ComfyUI as the workflow-graph alternative), and the seed note pointing at `UNX-QA-05`'s fixed-seed reproducibility contract. The decode stays behind the engine boundary (`UNX-D6`): `GET /v1/nexus/image/contract` serves the whole contract, and `POST /v1/nexus/image/generate` validates, plans and then refuses the render honestly - never a fake image; generation rides the `UNX-RUN-08` queue (the preview runner consumes the same refusal through `preview_refusal()`). Routes management-guarded, runtime-only on the `UNX-API-14` surface. Three unit tests (every schema refusal named; the planner's fit rule incl. role/weight/count bounds; the task table parity) plus a live HTTP test (contract shape, a valid request refused honestly, a broken request with four named refusals, a mixed-fit pipeline planned with the non-fitting part refused); a static+behavioral Python mirror re-implements the validation and the planner over the Rust test fixtures and reports 39/39 checks (it caught the missing plain-Karras samplers before merge).
Job queue, previews and arrays (`UNX-RUN-08`, 2026-11-26): the `UNX-RUN-20` job record gains the queue and the scheduling: **device leases** (`cpu`, `gpu:<n>`) with a configurable width (1..=8, default 1 - one job at a time per device), FIFO by creation order, and promotion when a slot frees (the promoted job's runner is spawned by the shared terminal bookkeeping); convert and preview jobs go through the lease, the caller-fed download jobs keep their transport role, and the array parent has no runner of its own. **Previews** (`POST /v1/nexus/jobs/preview`) are real jobs through the whole queue and record path whose render refuses honestly until a backend serves it (`UNX-D6`): a fixed message, never a fake preview. **Job arrays** (`POST /v1/nexus/jobs/array`, 1..=64 items) create one parent record driving N real child conversions - each child individually queryable and cancellable, the parent's progress counting terminal children, the parent completing `completed` when every child completed or `failed` with the count message otherwise, and a parent cancel cascading to its children. `POST /v1/nexus/jobs/queue/policy` sets a device's width. The restart survival is the `UNX-RUN-20` snapshot rule (a running job comes back `interrupted`, never lost silently). The routes are management-guarded under the `UNX-API-06` guard and declared runtime-only on the `UNX-API-14` surface. Two registry unit tests (FIFO + promotion + policy bounds; the array accounting incl. the failed-parent message) plus one live HTTP test (the honest preview refusal, the width-1 queue promoting the second preview, a real two-conversion array with outputs on disk, the over-cap refusal); a static+behavioral Python mirror re-implements the queue and the array accounting over the same fixtures and reports 33/33 checks.
Template-rendering decision (`UNX-API-15`): who renders chat templates and parses tool calls is recorded in [`architecture/chat-template-and-tool-call-rendering.md`](../architecture/chat-template-and-tool-call-rendering.md) - the backend by default (declared as `backend.hello` handshake features over `UNX-RUN-01`), fixed renderers or none for native components (the inert `UNX-RUN-13` scan and the allowlisted, capped `nexus_runtime::tool_calls` scanner; no template engine exists in the workspace), and template text as untrusted input with a 1 MiB scan cap and a structural time limit. A hostile template is contained in tests on both arms, and `scripts/verify-api15-decision.py` pins every clause of the record to its source (12 checks).
Decode-loop rehearsal (`DL-01`): `crates/nexus-runtime/src/decode_loop.rs` wires the three paged-KV slices into one loop: the scheduler admits from its queue, the rehearsal seeds each admitted prompt into the page storage at the positions the cache already holds (admission appends the prompt tokens, so seeding writes rows without appending again), every step decodes one token per running sequence through the `paged_attention_kernel` execution kernel (`PA-02`, bit-identical to the reference) over that sequence's own block table, and a preemption frees the pages and re-seeds the whole prompt on re-admission (recompute), so preemption never changes the generated tokens - a tight pool and a roomy pool produce identical token streams, which a test asserts. The scorer is a fixed arithmetic function of position and token id (`kv_rows` builds K/V rows; `next_token` runs stabilized-softmax attention and a fixed affine map into a 256-token vocabulary), deterministic by construction. Prompts ≤ 512 tokens, `max_new` ≤ 64, ≤ 32 requests, ≤ 4096 steps; a run that outlives the step cap reports `incomplete` honestly instead of hanging (`CWE-20`, `CWE-400`). Four unit tests plus one scheduler test (`service`, the preempt-and-admit half-step external decoders drive); a full-stack Python differential oracle replayed admission, decode, preemption, finish and the tight-vs-roomy equivalence before commit. It proves the bookkeeping composes; it does not put a model behind the loop and makes no performance claim (the `N3` exit gate stays open).
Paged-attention execution kernel (`PA-02`): `crates/nexus-runtime/src/paged_attention_kernel.rs` defines the lane-blocked execution shape for attention over page tables - the flat row-major gather workspace, `lane_width` positions per pass with one accumulation chain per lane, the stabilized softmax in ascending position order, and the weighted V sum with one output chain per head-dim element. The contract is stated in the module header and proven by tests and a Python differential oracle: parallelizing across positions or lanes cannot reassociate any single chain, so the kernel is bit-identical to the `PA-01` reference kernel for any lane width (1..=64); masking is by non-gather, so a forked parent's tail beyond `seq_len` is never read (a test rewrites only the tail and asserts the output does not move), and every page id passes the audited bounds checks (`CWE-125`, `CWE-20`, `CWE-400`). Portable Rust only - no target-specific intrinsics - and no performance claim: the measured llama.cpp-baseline comparison remains the `N3` exit gate.



## How it is secure

Model and request inputs are bounded and the server defaults to loopback,
addressing CWE-20 and CWE-400 and supporting OWASP ASVS boundary principles.
Loopback binding is not a substitute for authentication on a shared machine; set
`NEXUS_MANAGEMENT_TOKEN` there ([who may call the local services](local-request-gate.md)).

## How to use it

Run `nexus-runtime run --help` or `nexus-runtime serve --help` for CLI options. `run` asks the same content check as
the server, for the question and for the answer ([details](child-safety-broad-screen.md)); a refused text ends it with
`content-blocked:...` and an exit code other than 0. A streamed answer is printed a little behind the model. When a later
part is refused, the answer stops there; what was allowed before it is already on the screen. With `--json` the whole
answer is checked first and a refused one prints nothing.

Since 2026-11-24, `serve` accepts the P2P-AI profile (`--profile p2p-ai`, `--p2p-token-file`, `--p2p-max-body-bytes`,
`--p2p-max-tokens`, `--p2p-max-concurrent`, and `--p2p-media` for a node that takes media jobs; see
[`p2p-ai-profile.md`](./p2p-ai-profile.md)) and adds
`GET /api/version`, `GET /nexus/p2p/profile` (404 while the profile is off) and `POST /api/pull` (501
`pull_unavailable` in the profile, 404 otherwise). **Changed:** `--host` must be loopback unless the profile with its
token is on (NIST SC-7). Another address is refused at once: no folder is made and no background task starts. The line
`listening on http://...` is printed only when the port is open.

`GET /health` reports `version`, `api_version` and `build` (the first 12 digits of the Git
commit it was built from; `NEXUS_BUILD_COMMIT` names it for a build without a Git folder, such as the container image; else
`unknown`) beside the model counts, and `serve` stops gracefully on SIGTERM or Ctrl-C: it stops accepting
connections, lets in-flight requests finish and exits with status 0 (backend ideas 12 and 59, 2026-11-24;
`tests/graceful_shutdown.rs`).

### Zero-retention ephemeral mode

`nexus-runtime serve --ephemeral-zero-retention` (or `NEXUS_EPHEMERAL_ZERO_RETENTION=1`; in the desktop app
Settings › Services › NEXUS Runtime) starts a runtime that keeps nothing of a request after its answer. It counts for the whole
process and applies at the next start.

| What | In ephemeral mode |
|---|---|
| Routes | Only `/`, `/health`, `/api/version`, `/api/tags`, `/v1/models` and the generate, chat, completion and embedding routes. Every other route answers `403` with the code `ephemeral_mode`. |
| Prompt cache in memory | Off, whatever `NEXUS_PREFIX_CACHE` says. A second identical prompt is computed again in full, so repeated long prompts are slower. |
| Prompt cache on disk | Off, also when `NEXUS_PREFIX_DISK_DIR` is set. The folder is not created. Files from an earlier run are not read and not deleted. |
| Kept sessions (`nexus_linger_secs`, `nexus_resume`) | Nothing is kept. The request is answered as usual, without a `nexus_linger` id. |
| Picture, audio and embedding reuse (`NEXUS_NNS_REUSE`, `NEXUS_NNS_FRAME_REUSE`, `NEXUS_NNS_TOKEN_REUSE`) | Off, whatever the variables say. |
| Local log of run facts | Records nothing. |
| Answers | Carry the header `X-Nexus-Ephemeral: zero-retention`. |

What it does not do: the memory of a finished request is freed, but it is not overwritten, encrypted or locked, so the
operating system can still hold copies of it, for example in its swap file. The program that sent the prompt keeps
its own copy; the desktop app follows its own setting "Keep chat history". Files that were written before the mode was on stay on the
disk. Tests: `tests/ephemeral_keeps_no_prompt.rs`, `tests/fourth_mode_ix_x_ephemeral.rs`.

### Management routes

HTTP management and configuration endpoints exposed on `nexus-runtime`:
- `GET /v1/nexus/runtime/config` & `POST /v1/nexus/runtime/config`: Read or save the runtime's settings. A request with one bad value changes nothing. What a saved value does:
  - `default_max_tokens`, `default_temperature`, `default_top_k`, `default_top_p` and `default_repetition_penalty` fill in what a request leaves out, from the next request on. `auto-configure` and `tune-for-device` do not change the temperature, top-k and top-p (since 2026-12-26).
  - `speculative_decoding` turns prompt-lookup drafting on or off for greedy answers from the next request on, while `NEXUS_SPECULATIVE` is not set and continuous batching is off. The answer stays the same.
  - `threads` counts from the next start, when neither `--cpu-threads` nor `NEXUS_MATVEC_THREADS` or `NEXUS_ECO=1` sets the count. `threads_set` says whether a count was saved; the count 4 in older state files does not count.
  - `active_mode` and `quality_tier` are labels in answers, and `model_size_b_hint` is the size the suggestions are made for.
  - `compute_backend`, `kv_cache_dtype`, `context_tokens`, `batch_size`, `ram_budget_mb`, `gpu_offload_pct`, `mmap_lookahead_horizon_k` and `zero_skipping_enabled` are saved and **not used yet**. `serve --ram-budget-mb` is a planning value and does not limit memory; `NEXUS_RESIDENCY_BUDGET_MB` ([model residency budget](model-residency-budget.md)) limits what all loaded models use together.
  - Every answer with the settings has `effects`: `saved_not_used_yet` (the names above), `threads_in_use`, `threads_after_restart` and `speculative_decoding_in_use`. The desktop's Runtime › Overview shows the same split.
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

## Ollama and OpenAI requests

Changed on 2026-12-26, so that programs written for Ollama work without changes:

| Field | Rule |
|---|---|
| `stream` missing in `/api/chat` or `/api/generate` | The answer is a stream, as with Ollama. Send `"stream": false` for one JSON object. |
| `num_predict` below 0 | No limit of its own; the runtime's limit of 4,096 tokens still ends the answer. |
| `seed` missing or below 0 | A new random seed for each request. A fixed `seed` still gives the same answer again. |
| `stop` | One text or a list. |
| `content: null` beside `tool_calls` | Read as empty text. |

- The last chunk of a streamed `/v1/chat/completions` or `/v1/completions` carries `usage`.
- When a stream fails after its start, the last chunk has `finish_reason: "error"` and an `error` object with the reason.
- A closed connection also stops an answer whose text the content check still holds back.
- `POST /v1/embeddings` and `/api/embed` say in `nexus_truncated_inputs` how many inputs were longer than the model reads.
- The receipt of a quorum (version 2) covers every vote, weight and the threshold. Receipts of version 1 covered the result only.
- "listening on" is printed once the port is taken. A split model with a missing part is named once in the log.
- `tune-for-device` prefers the mode you ask for when it fits, and counts ternary models with their real size.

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

## HTTP route surface

Every route registered by `build_router` in `crates/nexus-runtime/src/server.rs`.
All of them refuse requests of web pages with 403. When `NEXUS_MANAGEMENT_TOKEN` is set, a
`POST`, `PUT`, `PATCH` or `DELETE` without it gets 401 (`UNX-API-06`), but for the routes in
`OPEN_WRITES`: model calls, and calculations that store nothing. This table is the `UNX-API-12` route documentation; the
coverage audit (`scripts/coverage-audit.py`) checks every row against the source.

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/health` | health |
| `GET` | `/api/version` | api version |
| `POST` | `/api/pull` | p2p pull |
| `GET` | `/api/tags` | api tags |
| `POST` | `/api/show` | api show |
| `POST` | `/api/embed` | api embed |
| `GET` | `/api/ps` | api ps |
| `POST` | `/api/chat` | api chat |
| `POST` | `/api/generate` | api generate; a missing or empty `prompt` only loads the model, and with `keep_alive: 0` unloads it (Ollama semantics). Both are open without the management token on purpose ([why](local-request-gate.md#6-limitations-and-known-risks)) |
| `POST` | `/sdapi/v1/txt2img` | v1 dialect txt2img |
| `GET` | `/nexus/p2p/profile` | profile |
| `GET` | `/nexus/models/list` | nexus models list |
| `GET` | `/nexus/models/inspect` | nexus models inspect |
| `POST` | `/nexus/models/convert` | nexus models convert |
| `GET` | `/nexus/models/explain` | nexus models explain |
| `GET` | `/nexus/models/fit` | nexus models fit |
| `POST` | `/nexus/models/label` | nexus models label |
| `GET` | `/nexus/models/stores` | nexus models stores |
| `GET` | `/nexus/generation/schema` | nexus generation schema |
| `GET` | `/nexus/hardware/profile` | nexus hardware profile |
| `GET` | `/v1/models` | v1 models |
| `POST` | `/v1/chat/completions` | v1 chat completions (streamed: optional `"nexus_timestamps": true` adds `nexus_clock` {seq, tokens, t_ms} to every chunk, OGEC-3) |
| `POST` | `/v1/nexus/sessions/{id}/inject` | add a user turn or text to a running streamed chat opened with `nexus_inject` ([Rubik's Cube runtime](rubiks-cube-runtime.md)); `when: "after_answer"`, `as: "context"` and `extend_tokens` queue a follow-up, add a context update or raise the budget ([mid-prompt extensions](mid-prompt-extensions.md)) |
| `POST` | `/v1/nexus/sessions/{id}/undo` | take back the last injection of that stream; the stream sends a `nexus_rollback` notice saying how much text to keep ([Rubik's Cube runtime](rubiks-cube-runtime.md)) |
| `POST` | `/v1/nexus/sessions/{id}/params` | change temperature, top-k/p, repetition penalty, stop strings or a logit bias of that stream from its next token on, adding no tokens (MPX-9, [mid-prompt extensions](mid-prompt-extensions.md)) |
| `POST` | `/v1/nexus/sessions/{id}/rewind` | restart that stream's answer for an edited prompt (`messages` or `prompt`), keeping the KV of the shared start (MPX-11, [mid-prompt extensions](mid-prompt-extensions.md)) |
| `POST` | `/v1/nexus/sessions/{id}/branch` | answer "what if this were added here" from the stream's current point without changing it; returns the branch's answer (MPX-11) |
| `POST`, `GET` | `/v1/nexus/sessions/{id}/authors` | the stream's owner adds an author or context feed (`label`, `feed`) and gets its own revocable id, or lists labels (MPX-12) |
| `DELETE` | `/v1/nexus/sessions/{id}/authors/{author}` | the owner revokes an author (MPX-12) |
| `POST` | `/v1/nexus/authors/{author}/inject` | an author adds a `[label]` turn or a feed a labelled context chunk; rate limited, 429 on a flood (MPX-12) |
| `POST` | `/v1/completions` | v1 completions; optional OpenAI `suffix` = fill-in-the-middle with the model's own FIM tokens (Qwen2.5, StarCoder/SmolLM, DeepSeek-Coder), 400 `fim-unsupported` otherwise (2026-12-07) |
| `POST` | `/v1/nexus/tokens/count` | token counts of up to 4,096 texts with a model's own tokenizer (`{model, texts, add_special}`; with `add_special: true` a count equals `/v1/completions` `usage.prompt_tokens` for that text); used by `nexus pack --tokenizer` (NTI-73, see [nexus-pack](nexus-pack.md)) |
| `POST` | `/v1/embeddings` | v1 embeddings |
| `POST` | `/v1/rerank` | v1 rerank |
| `POST` | `/v1/messages` | v1 dialect anthropic messages |
| `POST` | `/v1/responses` | v1 dialect responses |
| `POST` | `/v1/audio/transcriptions` | v1 audio transcriptions |
| `POST` | `/v1/audio/translations` | v1 audio translations |
| `POST` | `/v1/audio/speech` | v1 audio speech |
| `POST` | `/v1/nexus/adapters/validate` | v1 nexus adapters validate |
| `POST` | `/v1/nexus/adapters/bind` | v1 nexus adapter bind |
| `POST` | `/v1/nexus/adapters/merge` | v1 nexus adapter merge |
| `POST` | `/v1/nexus/adapters/bindings/remove` | v1 nexus adapter binding remove |
| `GET` | `/v1/nexus/backends/catalog` | v1 nexus backend catalog |
| `POST` | `/v1/nexus/backends/install-plan` | v1 nexus backend install plan |
| `GET` | `/v1/nexus/backends/installed` | v1 nexus backend installed |
| `GET` | `/v1/nexus/backends/conformance` | v1 nexus backend conformance get |
| `POST` | `/v1/nexus/backends/load-plan` | v1 nexus backend load plan post |
| `GET` | `/v1/nexus/backends` | v1 nexus backends get |
| `POST` | `/v1/nexus/documents/ingest` | v1 nexus documents ingest |
| `GET` | `/v1/nexus/documents/search` | v1 nexus documents search |
| `POST` | `/v1/nexus/documents/vector-search` | v1 nexus documents vector search |
| `POST` | `/v1/nexus/documents/attach` | v1 nexus documents attach |
| `POST` | `/v1/nexus/documents/remember` | v1 nexus documents remember |
| `POST` | `/v1/nexus/documents/embed` | queue an embedding job with the runtime's embedder; `reindex: true` when the embedder changed (UNX-RUN-14, UNX-RUN-26; see [document-embedding](document-embedding.md)) |
| `GET` | `/v1/nexus/documents/stats` | v1 nexus documents stats |
| `GET` | `/v1/nexus/dialects` | the optional dialect adapters and which ones are switched on |
| `POST` | `/v1/nexus/dialects` | switch an adapter on or off, `{"adapter": ..., "enable": true}`; needs the management token when one is set |
| `GET` | `/v1/nexus/media/safeguards` | v1 nexus media safeguards |
| `POST` | `/v1/nexus/media/safeguards/toggle` | v1 nexus media toggle |
| `POST` | `/v1/nexus/media/safeguards/preset` | v1 nexus media preset |
| `GET` | `/v1/nexus/media/consent` | v1 nexus media consent get |
| `POST` | `/v1/nexus/media/consent` | v1 nexus media consent post |
| `POST` | `/v1/nexus/media/consent/revoke` | v1 nexus media consent revoke |
| `POST` | `/v1/nexus/media/consent/spoken/start` | A sentence with random words that a person reads aloud to agree to a copy of their voice ([`media-tools.md`](./media-tools.md)). |
| `POST` | `/v1/nexus/media/consent/spoken/finish` | Listens to the recording and keeps the consent if the sentence was spoken. |
| `POST` | `/v1/nexus/media/consent/export` | The signed form of a consent, or of its revocation, for another computer. |
| `POST` | `/v1/nexus/media/consent/import` | Takes a signed consent or its revocation. |
| `GET` | `/v1/nexus/media/tools` | The media tools with their settings, and which are ready. |
| `POST` | `/v1/nexus/media/flow/check` | Checks a flow of media tools without running it. |
| `POST` | `/v1/nexus/media/flow/run` | Starts a flow as a job. |
| `GET` | `/v1/nexus/media/flow/jobs/:id` | State and results of a job. |
| `POST` | `/v1/nexus/media/flow/cancel` | Stops a job. |
| `POST` | `/v1/nexus/media/job-check` | v1 nexus media job check |
| `GET` | `/v1/nexus/media/generation-record` | v1 nexus generation record get |
| `POST` | `/v1/nexus/media/generation-record` | v1 nexus generation record post |
| `POST` | `/v1/nexus/media/generation-record/verify` | v1 nexus generation record verify |
| `POST` | `/v1/nexus/media/upload` | v1 nexus media upload |
| `GET` | `/v1/nexus/media/fetch` | v1 nexus media fetch |
| `POST` | `/v1/nexus/production/consent-check` | v1 nexus production consent check |
| `POST` | `/v1/nexus/production/consent/quarantine` | v1 nexus production consent quarantine |
| `POST` | `/v1/nexus/production/text` | Real text production with a loaded model: prompt gate, output gate, provenance mark, stored output ([`real-media-production.md`](./real-media-production.md)). |
| `GET` | `/v1/nexus/production/outputs` | Live and quarantined produced outputs. |
| `GET` | `/v1/nexus/production/outputs/:id` | Bytes of one live output (410 when quarantined). |
| `POST` | `/v1/nexus/production/safety-check` | Run the content gate on a text and answer allow or deny; generates nothing. |
| `GET` | `/v1/nexus/production/safety-status` | Installed content classifiers; the locked rule and fail-closed state. |
| `GET` | `/v1/nexus/production/modification-record` | v1 nexus modification record get |
| `POST` | `/v1/nexus/production/eval-report` | v1 nexus eval report post |
| `GET` | `/v1/nexus/production/eval-report/:output_digest` | v1 nexus eval report availability |
| `POST` | `/v1/nexus/production/datasets/import` | v1 nexus production dataset import |
| `GET` | `/v1/nexus/production/records` | v1 nexus production records get |
| `POST` | `/v1/nexus/production/eu-ai-act-export` | v1 nexus production eu export |
| `POST` | `/v1/nexus/production/components` | v1 nexus production component register |
| `GET` | `/v1/nexus/production/signing-key` | Public half (Ed25519 key id and public key) of this installation's signing key; it signs the provenance marks of outputs made here. Not a C2PA certificate. Management route. |
| `POST` | `/v1/nexus/production/verify-output` | Body `{"id":"out_..."}`: checks a stored output against its embedded mark, its sidecar and this installation's key; 410 when quarantined, 400 for a malformed id. |
| `POST` | `/v1/nexus/production/verify-file` | Raw bytes of an exported WAV, PNG or GIF file (at most 1 MiB, 1,048,576 bytes): reports whether a provenance mark is embedded and whether its signature is valid. A text file has no place for a mark, so for text `signature` is always `no-mark`. Empty body is refused. |
| `POST` | `/v1/nexus/production/components/decision` | v1 nexus production component decision |
| `GET` | `/v1/nexus/tools/review` | v1 nexus tools review get |
| `GET` | `/v1/nexus/tools/review/licence/:tool_id` | v1 nexus tools review licence |
| `POST` | `/v1/nexus/router/components` | v1 nexus router components |
| `POST` | `/v1/nexus/router/policy` | v1 nexus router policy |
| `POST` | `/v1/nexus/router/plan` | v1 nexus router plan |
| `POST` | `/v1/nexus/router/surface` | v1 nexus router surface |
| `GET` | `/v1/nexus/router/state` | v1 nexus router state |
| `POST` | `/v1/nexus/graphs/import` | v1 nexus graphs import |
| `POST` | `/v1/nexus/graphs/run` | v1 nexus graphs run |
| `POST` | `/v1/nexus/datasets/import` | v1 nexus datasets import |
| `POST` | `/v1/nexus/datasets/append` | v1 nexus datasets append |
| `GET` | `/v1/nexus/datasets/ledger` | v1 nexus datasets ledger |
| `POST` | `/v1/nexus/datasets/ledger-export` | v1 nexus datasets ledger export |
| `POST` | `/v1/nexus/datasets/ledger-export/withdraw` | v1 nexus datasets ledger export withdraw |
| `POST` | `/v1/nexus/datasets/ledger-export/output` | v1 nexus datasets ledger export output |
| `POST` | `/v1/nexus/datasets/unlearn` | v1 nexus datasets unlearn |
| `GET` | `/v1/nexus/memory/state` | v1 nexus memory state |
| `POST` | `/v1/nexus/memory/policy` | v1 nexus memory policy |
| `POST` | `/v1/nexus/memory/plan` | v1 nexus memory plan |
| `POST` | `/v1/nexus/memory/reserve` | v1 nexus memory reserve |
| `POST` | `/v1/nexus/memory/release` | v1 nexus memory release |
| `GET` | `/v1/nexus/jobs` | jobs list |
| `GET` | `/v1/nexus/jobs/events` | jobs events |
| `POST` | `/v1/nexus/jobs/scan` | jobs scan post |
| `POST` | `/v1/nexus/jobs/convert` | jobs convert post |
| `POST` | `/v1/nexus/jobs/production` | jobs production post |
| `POST` | `/v1/nexus/jobs/text-adapter` | jobs text adapter post |
| `POST` | `/v1/nexus/jobs/media-adapter` | jobs media adapter post |
| `POST` | `/v1/nexus/jobs/voice-finetune` | jobs voice finetune post |
| `POST` | `/v1/nexus/jobs/merge` | jobs merge post |
| `POST` | `/v1/nexus/jobs/quant-convert` | jobs quant convert post |
| `POST` | `/v1/nexus/jobs/:job_id/limits/check` | jobs limits check post |
| `POST` | `/v1/nexus/jobs/connector` | jobs connector post |
| `POST` | `/v1/nexus/jobs/download` | jobs download post |
| `POST` | `/v1/nexus/jobs/preview` | jobs preview post |
| `POST` | `/v1/nexus/jobs/image` | jobs image post; an edit names its picture with `init_output_id` (a stored output) |
| `POST` | `/v1/nexus/jobs/media-turn` | queue one media job of an assistant's message, opt-in `NEXUS_MEDIA_STUDIO=1` ([page](media-assistant-queue.md)) |
| `GET` | `/v1/nexus/jobs/media-turn` | the media jobs of one message by number, or one job with its file ([page](media-assistant-queue.md)) |
| `GET` | `/v1/nexus/media/recipes` | media recipes and what each one misses here, opt-in `NEXUS_MEDIA_STUDIO=1` ([page](media-recipes.md)) |
| `POST` | `/v1/nexus/media/recipes/resolve` | the route and body for a recipe and a prompt; runs nothing ([page](media-recipes.md)) |
| `POST` | `/v1/nexus/jobs/video` | jobs video post |
| `POST` | `/v1/nexus/jobs/audio` | jobs audio post |
| `POST` | `/v1/nexus/jobs/array` | jobs array post |
| `POST` | `/v1/nexus/jobs/queue/policy` | jobs queue policy post |
| `POST` | `/v1/nexus/jobs/native` | Starts a native production job (merge, LoRA merge, quantise, small CPU train, LoRA fine-tune) on the bundled backends after the same consent and recipe gates as other production jobs (`UNX-SR-24`, `UNX-SEC-19`); input files are re-hashed against `input_digests`. Poll the job, then read its result. Management route. |
| `GET` | `/v1/nexus/jobs/:job_id/result` | Measured report, quality-gate verdict and (for a passed job) the validated production record of a native job; 404 when there is none. Management route. |
| `GET` | `/v1/nexus/jobs/:job_id` | jobs get |
| `POST` | `/v1/nexus/jobs/:job_id/cancel` | jobs cancel |
| `POST` | `/v1/nexus/jobs/:job_id/resume` | jobs resume |
| `POST` | `/v1/nexus/shutdown` | Graceful stop: in-flight requests finish, then the process exits (202 `{"status":"shutting_down"}`). Management token and local Origin required, loopback bind (CWE-306, CWE-352). |
| `GET` | `/v1/nexus/supervisor` | Supervised helpers with pid, state, restarts, last exit code and health-probe counters; `enabled:false` without `NEXUS_SUPERVISOR_DIR`. Management route. See [serving-runtime.md](./serving-runtime.md). |
| `POST` | `/v1/nexus/supervisor/start` | Starts a helper by bare file name from the operator directory `NEXUS_SUPERVISOR_DIR` with a bounded restart policy and optional `health_probe`; 403 when disabled. Management route. |
| `POST` | `/v1/nexus/supervisor/stop` | Body `{"name":...}`: kills and forgets a supervised helper. Management route. |
| `POST` | `/v1/nexus/supervisor/sweep` | Kills helpers a previous run left behind, only when the live process still has the recorded identity (start tick and machine boot); answers `swept: {killed, pruned_dead, skipped_unverified}`. Also runs at start. Management route. See [serving-runtime.md](./serving-runtime.md) section 9. |
| `POST` | `/v1/nexus/composites/operate` | composites operate |
| `POST` | `/v1/nexus/composites/prompt-help/plan` | v1 nexus composites prompt help post |
| `POST` | `/v1/nexus/composites/create` | v1 nexus composites create |
| `POST` | `/v1/nexus/composites/verify` | v1 nexus composites verify |
| `POST` | `/v1/nexus/composites/add-component` | composites mutate add |
| `POST` | `/v1/nexus/composites/remove-component` | composites mutate remove |
| `POST` | `/v1/nexus/composites/relink` | composites mutate relink |
| `POST` | `/v1/nexus/composites/compact` | composites mutate compact |
| `POST` | `/v1/nexus/composites/rollback` | composites mutate rollback |
| `POST` | `/v1/nexus/state/fork` | v1 nexus state fork |
| `POST` | `/v1/nexus/state/revert` | v1 nexus state revert |
| `POST` | `/v1/nexus/state/diff` | v1 nexus state diff |
| `POST` | `/v1/nexus/state/merge` | v1 nexus state merge |
| `GET` | `/v1/nexus/state/commits` | v1 nexus state commits |
| `POST` | `/v1/nexus/state/persist` | v1 nexus state persist |
| `POST` | `/v1/nexus/distributed/cluster/configure` | v1 nexus distributed cluster configure |
| `GET` | `/v1/nexus/distributed/clusters` | v1 nexus distributed clusters |
| `POST` | `/v1/nexus/distributed/nodes/register` | v1 nexus distributed nodes register |
| `POST` | `/v1/nexus/distributed/schedule` | v1 nexus distributed schedule |
| `POST` | `/v1/nexus/distributed/prompt/execute` | v1 nexus distributed prompt execute |
| `POST` | `/v1/nexus/distributed/grow` | v1 nexus distributed grow |
| `GET` | `/v1/nexus/distributed/sweep/peers` | v1 nexus sweep peers get |
| `DELETE` | `/v1/nexus/distributed/sweep/peers/:peer_id` | v1 nexus sweep peer delete |
| `POST` | `/v1/nexus/distributed/sweep/plan` | v1 nexus sweep plan |
| `GET` | `/v1/nexus/safeguards` | v1 nexus safeguards get |
| `POST` | `/v1/nexus/safeguards/toggle` | v1 nexus safeguards toggle |
| `POST` | `/v1/nexus/safeguards/profile` | v1 nexus safeguards profile |
| `POST` | `/v1/nexus/safeguards/evaluate` | v1 nexus safeguards evaluate |
| `POST` | `/v1/nexus/capabilities/execute` | v1 nexus capabilities execute |
| `GET` | `/v1/nexus/capabilities/checklist` | v1 nexus capabilities checklist |
| `GET` | `/v1/nexus/contracts/trap` | fourth mode CAP-542: list registered custom compute traps |
| `POST` | `/v1/nexus/contracts/trap` | fourth mode CAP-542: register a custom compute trap (management token) |
| `POST` | `/v1/nexus/contracts/trap/invoke` | fourth mode CAP-542: run a registered trap, signed receipt (management token) |
| `POST` | `/v1/nexus/verify/proof` | fourth mode CAP-548: standalone verification oracle with signed receipt (management token) |
| `GET` | `/v1/nexus/verify/key` | fourth mode CAP-548: public key that signs oracle receipts |
| `GET` | `/v1/nexus/speech/contract` | v1 nexus speech contract |
| `POST` | `/v1/nexus/speech/score` | v1 nexus speech score |
| `GET` | `/v1/nexus/speech/protocol` | v1 nexus speech protocol |
| `GET` | `/v1/nexus/speech/reports` | v1 nexus speech reports get |
| `POST` | `/v1/nexus/speech/reports` | v1 nexus speech reports post |
| `POST` | `/v1/nexus/voice/cascade` | v1 nexus voice cascade post |
| `GET` | `/v1/nexus/voice/cascade` | v1 nexus voice cascade get |
| `POST` | `/v1/nexus/voice/cascade/run` | run one spoken turn: Whisper -> text model -> speech (`UNX-RUN-07`, 2026-12-07) |
| `GET` | `/v1/nexus/vision/contract` | v1 nexus vision contract |
| `POST` | `/v1/nexus/vision/zero-shot` | v1 nexus vision zero shot |
| `GET` | `/v1/nexus/av/contract` | v1 nexus av contract |
| `POST` | `/v1/nexus/av/plan` | v1 nexus av plan |
| `GET` | `/v1/nexus/realtime/contract` | realtime contract get |
| `POST` | `/v1/nexus/realtime/channel` | realtime channel post |
| `GET` | `/v1/nexus/realtime/ws` | realtime voice channel (WebSocket, management token; [realtime-voice.md](realtime-voice.md)) |
| `POST` | `/v1/nexus/p2p/flows/validate` | v1 nexus p2p flows validate |
| `GET` | `/v1/nexus/p2p/flows/traces` | v1 nexus p2p flows traces get |
| `POST` | `/v1/nexus/slices/configure` | v1 nexus slices configure |
| `POST` | `/v1/nexus/sweeps/start` | v1 nexus sweeps start |
| `POST` | `/v1/nexus/sweeps/step` | v1 nexus sweeps step |
| `GET` | `/v1/nexus/sweeps/certificates` | v1 nexus sweeps certificates |
| `POST` | `/v1/nexus/tuner/sla` | v1 nexus tuner sla |
| `POST` | `/v1/nexus/ports/evaluate` | v1 nexus ports evaluate |
| `POST` | `/v1/nexus/grow/determined-size` | v1 nexus grow determined size |
| `GET` | `/v1/nexus/quorums` | v1 nexus quorums get |
| `DELETE` | `/v1/nexus/quorums/:quorum_id` | v1 nexus quorums delete |
| `POST` | `/v1/nexus/quorums/evaluate` | v1 nexus quorums evaluate |
| `GET` | `/v1/nexus/governor/config` | v1 nexus governor config get |
| `POST` | `/v1/nexus/governor/evaluate` | v1 nexus governor evaluate |
| `POST` | `/v1/nexus/speculative/preview` | v1 nexus speculative preview |
| `POST` | `/v1/nexus/cogentic` | v1 nexus cogentic |
| `GET` | `/v1/nexus/runtime/config` | v1 nexus runtime config get |
| `POST` | `/v1/nexus/runtime/config/reset` | v1 nexus runtime config reset |
| `POST` | `/v1/nexus/format/verify` | v1 nexus format verify |
| `GET` | `/v1/nexus/isolation` | the two isolation profiles, and in `helpers` what each helper program gets on this computer (`confined`, `not-confined` or `refused`); `signals_stay_inside` says whether a helper can signal only what it started (Linux 6.12 and later) |
| `GET` | `/v1/nexus/api/surface` | v1 nexus api surface |
| `POST` | `/v1/nexus/hub/lookup` | v1 nexus hub lookup |
| `GET` | `/v1/nexus/taxonomy` | v1 nexus taxonomy |
| `GET` | `/v1/nexus/offline` | v1 nexus offline get |
| `GET` | `/v1/nexus/helpers` | v1 nexus helpers |
| `GET` | `/v1/nexus/handoff/plan` | v1 nexus handoff plan |
| `GET` | `/v1/nexus/conversions/lineage` | conversions lineage |
| `POST` | `/v1/nexus/dispatch` | v1 nexus dispatch |
| `POST` | `/v1/nexus/auto-configure` | v1 nexus auto configure |
| `GET` | `/v1/nexus/audio/contract` | audio contract get |
| `POST` | `/v1/nexus/audio/generate` | audio generate post |
| `POST` | `/v1/nexus/audio/generate/stream` | streamed text-to-music, NDJSON chunks with clip-clock timestamps (OGEC-3) |
| `POST` | `/v1/nexus/speech/generate/stream` | native streamed text-to-speech: VITS (`vits-ljs`, OGEC-6c) by default, Parler-TTS tiny for voice descriptions or `engine: parler`; NDJSON chunks with clip-clock timestamps (OGEC-6); `/v1/audio/speech` uses the same engines when no Piper worker is installed |
| `POST` | `/v1/nexus/converter/sandboxed` | Body `{"source", "output_name", "format"}`: converts a PyTorch `torch.save` file in the models folder to safetensors inside the sandbox. `format` is `pickle` or `pytorch-bin`; `torchscript` and `keras-h5` are refused as `format-not-readable`, and a TorchScript file under another label is refused by the converter, because only a part of its tensors could be read. Management route. |
| `POST` | `/v1/nexus/growth/unlearn` | v1 nexus datasets unlearn |
| `GET` | `/v1/nexus/training/passive` | passive training scheduler, policy limits and models, no paths ([feature](passive-training.md)) |
| `POST` | `/v1/nexus/training/passive` | turn a listed model's passive training on or off (management token) |
| `GET` | `/v1/nexus/training/lessons` | lessons between the models of this machine: level, limits, running lesson, last outcomes, no paths ([command page](../commands/distil-auto.md#inside-the-server)) |
| `POST` | `/v1/nexus/training/lessons` | change the level of lessons or take one step now (management token) |
| `GET` | `/v1/nexus/training/orders` | LoRA jobs for other machines: states, offers, outcomes, own key, exchange folder (management token; [feature page](lora-training-service.md#from-nexus-desktop)) |
| `POST` | `/v1/nexus/training/orders` | one change by `op`: `key`, `order`, `release` (needs `confirmed`), `check`, `forget` (management token). `order` and `check` answer 202 with a task |
| `GET` | `/v1/nexus/training/runs` | last 32 passive training outcomes |
| `GET` | `/v1/nexus/image/contract` | image contract get |
| `POST` | `/v1/nexus/image/generate` | image generate post (real SD-Turbo text-to-image when installed) |
| `POST` | `/v1/images/generations` | OpenAI-shaped image generation (real SD-Turbo text-to-image when installed; 501 otherwise) |
| `POST` | `/v1/nexus/metadata/sanitize` | v1 nexus metadata sanitize |
| `GET` | `/v1/nexus/records/remote` | v1 nexus records remote get |
| `POST` | `/v1/nexus/tune-for-device` | v1 nexus tune for device |
| `GET` | `/v1/nexus/video/contract` | video contract get |
| `POST` | `/v1/nexus/video/generate` | video generate post |

| `GET` | `/nexus/p2p/swarm` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/nexus/p2p/swarm/grant` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/nexus/p2p/swarm/revoke` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/nexus/p2p/swarm/generate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/options` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/args` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/join` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/node` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/node/prepare` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/node/start` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/node/stop` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/gateway` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/gateway/nodes` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/gateway/nodes/approve` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/gateway/nodes/revoke` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/gateway/keys` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/gateway/keys/create` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/gateway/keys/update` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/gateway/keys/delete` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/gateway/join-file` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/split` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/files` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/account` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/account/begin` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/account/cancel` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/account/sign-out` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/account/sessions` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/account/sessions/end` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/tool-share` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/p2p/control/tool-share/local-tools` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/tool-share/start` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/tool-share/stop` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/p2p/control/tool-share/decide` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/api/v1/models` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/api/v1/models/load` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/api/v1/models/unload` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/api/v1/models/download` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/api/v1/models/download/status/:job_id` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/api/v1/chat` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/llm` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/system` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/inject` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/undo` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/rewind` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/branch` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/authors` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/authors/:author/inject` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sessions/:id/params` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/media/:id/inject` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/adapters/draft` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/audio/vad` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/audio/voice-clone` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/vision/embed` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/ocr` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/vision/mirage` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/production/outputs/:id/c2pa` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/fit` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/media/plan` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/generators` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/jobs/fuse` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/jobs/lora-train` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/updates/verify` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/jobs/aggregate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/adapters/library` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/adapters/library/remove` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/adapters/generations` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/updates/inspect` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/grow/scan` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/jobs/grow` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/slices/plan` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/gpu/tensors` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/updates/pack` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/updates/unpack` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/tasks` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/slice-run` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/slice-fuse` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/slice-merge` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/gpu-check` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/gpu/adapters` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/gpu/inventory` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/gpu/placement` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/gpu-bench` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/nxu-sign` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/music` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/speech` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/image` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/tasks/:task_id` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tasks/:task_id/cancel` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/composites/licence-pool` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sweep/run` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sweep/stream` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/alternatives` | Up to eight answers to one prompt, read once ([page](alternatives.md)) |
| `POST` | `/v1/nexus/retrieval/model-defaults` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/direct-load` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/direct-load/models` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/retrieval/settings` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/retrieval/resolve` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/mesh/config` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/mesh/peers` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/mesh/sync` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/mesh/consult` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/mesh/tombstone` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/mesh/audit` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/skills/export` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/skills/import` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/skills/inspect` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/skills/preview` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/skills/approve` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/catdb/config` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/catdb/list` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/nxdb/config` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/nxdb/list` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/nxdb/context` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/nxdb/lessons/op` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/nxdb/notebook/op` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/nxdb/op` | Mounted in `crates/nexus-runtime/src/server.rs` (NXDB-52 store operations; see [nxdb-chat-context.md](nxdb-chat-context.md)) |
| `POST` | `/v1/nexus/catdb/op` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/public/catdb/:db/manifest` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/public/catdb/:db/extent/:id` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/public/catdb/:db/query` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/embodb/config` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/embodb/status` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/embodb/tools` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/embodb/tool` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/hands/presence` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/hands/presence` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/catdb/sites` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/catdb/sites/config` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/catdb/sites/settings` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/catdb/sites/op` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/models/carve` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/models/merge-delta` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/sweeps/:id/heatmap` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/sweeps/:id/certificate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/sweeps/:id/:action` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/state/checkout` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/state/workspace/enable` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/state/db/execute` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/state/db/query` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/state/context` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/latent/exchange` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/repro/pack` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/stream/state-patch` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/debug/breakpoint` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/debug/breakpoint/ws` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/tuner/profile` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/atlas/map` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/wire` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/assistants` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/assistants/:id` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/threads` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/threads/:id/messages` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/threads/:id/runs` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/threads/:id/runs/:run_id` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/mcp` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/telemetry/stream` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/telemetry/recent` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/telemetry/firing` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/telemetry/firing/stream` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/telemetry/firing/capture` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/epistemic/observe` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/epistemic/calibration` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/eval/canary` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/workspaces/create` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/workspaces/put` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/workspaces/get` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/daemon/subscribe` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/daemon/events` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/pipe/slices` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/pipe/execute` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/notify/devices` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/notify/revoke` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/notify/poll` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/growth/consolidate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/growth/schedules` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/growth/schedules/cancel` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/growth/respond` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/growth/stacktrace/:response_id` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/consolidate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/self-train/schedules` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/schedules/cancel` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/respond` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/self-train/stacktrace/:response_id` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/engrams/build` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/spans` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/metrics` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/stats` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/events` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/audit/verify` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/savepoints` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/openapi.json` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/ws` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/layer/api-shape/stats` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/skills/compose` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/slices/telemetry` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/datasets/export-eval` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/datasets/compact` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/chimera/align-vocab` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/state/registers` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/slices/resize-inflight` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/growth/compile-rules` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/compile-rules` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/contracts/grammar` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/convert/export-legacy` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/slices/pin` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/convert/linearize-ssm` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/harvest/multi-teacher` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/state/suspend-idle` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/models/manifest` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/models/verify-merkle` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/growth/mitosis` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/growth/apoptosis` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/growth/bisect` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/growth/certificate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/mitosis` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/apoptosis` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/bisect` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/self-train/certificate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/harvest/teacher` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/convert/stream` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/convert/:job_id/scorecard` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/chimera/graft` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/engrams/mount` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/engrams/unmount` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/engrams/query` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/self-train/unlearn` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/network/training` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/status` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/settings` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/kill` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/fetch` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/generate` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/status` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/seed` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/fetch` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/search` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/manifest` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/fit` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/fit` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/list` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/pack` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/installed` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/changes` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/publishers` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/publishers` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/publisher` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/votes` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/votes` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/vote` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/keep` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/keep` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/keep/stop` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/keepers` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/related` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/collection` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/hardware` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/report` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/needed` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/keep/help` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/space` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/proof` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/use` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/stop` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/remove` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/hub/status` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/hub/settings` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/hub/sync` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/hub/fetch` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/hub/publish` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/share/ipfs/status` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/ipfs/fetch` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/share/ipfs/pin` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/bench/status` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/bench/records` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/bench/records` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/bench/record` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/bench/pick` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/swarm/chat/completions` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/swarm/peers` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/growth/limits` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/self-train/limits` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/neuro` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/neuro/set` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/diagnostics` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/diagnostics/export` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/diagnostics/delete` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/storage/reports` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/auto-plan` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/uacl/policy` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/diagnostics/decentralized` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/jarvis/turn` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/physics/bandwidth-fit` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/privacy/broker-draft` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/staff/bots` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/open-knowledge/sources` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/open-knowledge/search` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `POST` | `/v1/nexus/open-knowledge/sql-check` | Mounted in `crates/nexus-runtime/src/server.rs` |
| `GET` | `/v1/nexus/waits` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `POST` | `/v1/nexus/waits` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `DELETE` | `/v1/nexus/waits/:id` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `POST` | `/v1/nexus/waits/event` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `POST` | `/v1/nexus/waits/ready` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `GET` | `/v1/nexus/waits/mcp-tools` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `POST` | `/v1/nexus/waits/mcp-call` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `GET` | `/v1/nexus/packs` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `POST` | `/v1/nexus/packs/validate-custom` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `POST` | `/v1/nexus/spec2proj/plan` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `POST` | `/v1/nexus/spec2proj/scaffold` | Mounted in `crates/nexus-runtime/src/server.rs` (`wait_pack_routes.rs`) |
| `GET` | `/v1/nexus/packs/llms-txt` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`) |
| `POST` | `/v1/nexus/packs/validate-contract` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`) |
| `POST` | `/v1/nexus/spec2proj/affected-tests` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`) |
| `POST` | `/v1/nexus/security/mcp-poison-scan` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`) |
| `POST` | `/v1/nexus/security/mpa-verify` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`) |
| `POST` | `/v1/nexus/security/anomaly-eval` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`) |
| `POST` | `/v1/nexus/tee/validate-profile` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch630_routes.rs`) |
| `GET` | `/v1/nexus/toolchains` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch631_routes.rs`) |
| `POST` | `/v1/nexus/toolchains/check-release` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch631_routes.rs`) |
| `POST` | `/v1/nexus/openlife/evaluate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch632_routes.rs`) |
| `POST` | `/v1/nexus/kv/stride-plan` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch632_routes.rs`) |
| `POST` | `/v1/nexus/kv/validate-receipt` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch632_routes.rs`) |
| `POST` | `/v1/nexus/swarm/validate-board` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch632_routes.rs`) |
| `GET` | `/v1/nexus/media-packs` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch632_routes.rs`) |
| `POST` | `/v1/nexus/umfs/validate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch633_routes.rs`) |
| `GET` | `/v1/nexus/heretic/descriptor` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch633_routes.rs`) |
| `POST` | `/v1/nexus/heretic/plan` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch633_routes.rs`) |
| `POST` | `/v1/nexus/hw/evaluate-placement` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch633_routes.rs`) |
| `POST` | `/v1/nexus/grants/recompute` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`) |
| `POST` | `/v1/nexus/model-yaml/validate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`) |
| `POST` | `/v1/nexus/prompts/frame` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`) |
| `GET` | `/v1/nexus/storage/audit-policy` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`) |
| `POST` | `/v1/nexus/black-hole/self-cost` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/fair-economics/check` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`, `<=16 KiB`) |
| `GET` | `/v1/nexus/kv-umfs/consent` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/kv-umfs/consent` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch634_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/bench/anti-goodhart-gate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch631_routes.rs`) |
| `POST` | `/v1/nexus/rattle/validate-contract` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch631_routes.rs`) |
| `POST` | `/v1/nexus/square-gate/evaluate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/engine/conformance` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/approval-surface/audit` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/diff-explain/outline` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/wait-dag/select` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/external-models/audit` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/conversion-fidelity/evaluate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/wait-dag/plan` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/wait-dag/validate-state` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `GET` | `/v1/nexus/engine/info` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, management read) |
| `POST` | `/v1/nexus/engine/benchmark-tag` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/gemini/translate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/openrouter/validate-catalog` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/safety/broad-screen-eval` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/frontmatter/ground-signers` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch637_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/wait-dag/live-step` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch639_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/wait-dag/live-wake` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch639_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/wait-dag/mcp-call` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch639_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/resilience/repro-capsule` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch639_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/resilience/canary-probe` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch639_routes.rs`, `<=16 KiB`) |
| `POST` | `/v1/nexus/openlife/controller-evaluate` | Mounted in `crates/nexus-runtime/src/server.rs` (`batch639_routes.rs`, `<=16 KiB`) |

## Troubleshooting

Inspect the model and conversion reports, compare direct Ollama and runtime
responses, and retain prompt, model digest and sampling settings. A model listed
by `/api/tags` only confirms discovery, not inference correctness.
