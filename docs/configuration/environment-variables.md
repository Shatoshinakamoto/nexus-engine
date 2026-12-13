# Configuration Reference: Environment Variables

This page documents environment variables read by the Rust proxy and its launchers.
Gateway security settings are constructor options, not process environment variables; see
[the MCP server configuration guide](./mcp-servers.md).

## Proxy environment variables

| Variable | Default | Description |
|---|---|---|
| `NEXUS_PROXY_HOST` | `127.0.0.1` | Address the proxy binds to. Keep loopback for local use. |
| `NEXUS_PROXY_PORT` | `11435` | TCP port for the proxy. |
| `NEXUS_PROXY_LESSONS_DB` | unset (off) | nexus-proxy: path of a catdb file; the Failure Memory loop blocker then records tool failures as lessons, shows the known fix on a blocked repeat call and verifies a lesson when the tool later succeeds ([experience memory](../features/experience-memory.md), LRN-3). Error text is scrubbed of secrets before storage; keep the file owner-only. The proxy refuses to start if the file cannot be opened. |
| `NEXUS_OLLAMA_URL` | `http://127.0.0.1:11434` | Upstream Ollama base URL. In Compose's Ollama profile, the service URL is `http://ollama:11434`. |
| `NEXUS_RUNTIME_URL` | unset | nexus-proxy: optional native NEXUS runtime base URL; chat for the models it lists is routed there ([command](../commands/nexus-proxy.md)). Loopback only unless `NEXUS_ALLOW_REMOTE_OLLAMA=1`. |
| `NEXUS_DB_PATH` | `./nexus_state.db` | SQLite state database path. |
| `NEXUS_FS_ROOT` | unset (host filesystem reads disabled) | Root for the mock-only local read/list adapter; also requires `NEXUS_MOCK_TOOLS=1`. Canonical checks are not a race-safe OS isolation boundary. |
| `NEXUS_MOCK_OLLAMA` | `0` (native) / `1` (Compose default) | Enables deterministic mock responses. Accepts `1/0`, `true/false`, `yes/no`, or `on/off`. Invalid values cause startup to fail. |
| `NEXUS_MOCK_TOOLS` | unset | Opts in to deterministic local mock tool adapters with `1` or `true`; independent of mock Ollama mode. Do not use their responses as proof of live tool behavior. |
| `NEXUS_TOKEN_BUDGET` | `2048` | Active prompt/working-memory token budget. |
| `NEXUS_AIRLOCK_THRESHOLD` | `250` | Tool output threshold above which the Airlock archives the payload. |
| `NEXUS_AIRLOCK_FOLD` | unset (off) | `1` turns on query-aware folding (`NTI-8`): an intercepted tool output is shown as the lines matching the ask (250-token budget) instead of the Concept Map; the raw output is still archived. See [nexus-airlock](../features/nexus-airlock.md#query-aware-folding-opt-in-nti-8-added-2026-12-12). |
| `NEXUS_RUNTIME_CLAMP_MAX_TOKENS` | unset (off) | `1` or `true`: `nexus-runtime` serves a request that asks for more than the 4,096-token safety cap with the cap instead of answering 400 (`NTI-100`; Qwen Code and Claude Code ask for 32,000+). Read per request. The cap never moves; leave it off when callers must learn that they got less than they asked for. See [nexus-runtime](../features/nexus-runtime.md). |
| `NEXUS_SAMPLER_ENTROPY_CAP` | unset (off) | ACC-5 "Focus" study switch (2026-12-13): a number of nats from `0.05` to `8`. On each sampled (temperature > 0) step, `nexus-runtime` lowers that step's temperature until the entropy of the top-k candidates (at most 256) is at or below the cap. Greedy steps never change. Read once at start; any other value is ignored with a warning. Off reproduces earlier answers token for token. **Measured worse** at cap 1.0 with Qwen2.5-Coder-1.5B (-7.5 points per sample, -11.25 best-of-4): leave it unset outside studies. Results: [accuracy retest](../research/accuracy-retest-dropped-items.md). |
| `NEXUS_TOP_K_TOOLS` | `5` | Maximum number of ToolCards routed per turn. |

Command-line flags take precedence over the corresponding host, port, upstream URL,
and database-path environment defaults. The launcher `scripts/run-proxy.sh` translates
these environment variables into explicit command-line flags.

## MCP Gateway security options

The MCP Gateway currently receives its security settings through the
`GatewaySecurityOptions` constructor argument, not through environment variables:

- `allowedServers` and `allowedTools` configure server/tool allow-lists.
- `rateLimitPerMinute` configures per-server/tool throttling.
- `redactSecrets` enables or disables secret scrubbing (enabled by default).

Do not assume variables such as `NEXUS_RATE_LIMIT_PER_MINUTE` or
`NEXUS_REDACT_SECRETS` are active. They are not wired as process environment
variables in this version.

## Added 2026-11-24 (desktop plan PR 6)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_PROFILE` | nexus-proxy, nexus-runtime `serve` | unset | `p2p-ai` turns on the P2P-AI profile | allows a non-loopback bind only with a token |
| `NEXUS_P2P_TOKEN_FILE` | same | unset | path to the profile's bearer-token file | the file, not the token, goes in the environment |
| `NEXUS_P2P_MAX_BODY_BYTES`, `NEXUS_P2P_MAX_TOKENS`, `NEXUS_P2P_MAX_CONCURRENT` | same | 4194304, 4096, 8 | the profile's limits | CWE-400 |
| `NEXUS_FS_ALLOWED_PARENTS` | nexus-proxy | unset (feature off) | OS path list of folders under which a per-session folder may be set | keep it narrow; never `/` or a whole home folder without need |
| `NEXUS_MCP_APPROVAL_TOOLS` | MCP gateway | unset | write/destructive tools that wait for the owner's approval | |
| `NEXUS_MCP_APPROVER_TOKEN` | MCP gateway | unset | the owner's app's secret for deciding approvals (at least 32 bytes, differs from the gateway token) | from a secret store; never in logs |

## Added 2026-11-28 (master roadmap review)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_HUB_TRANSPORT` | nexus-runtime `serve` (read once at start) | unset (no transport) | `https` turns on the live Hub lookup transport (`UNX-DET-10`); any other value, or none, keeps the fail-closed transport that sends nothing | Even with `https`, a request is made only for an explicit per-repository consent, with Offline Mode off and the owner on `.nexus-hub-allowlist.json` (`UNX-D7`). The transport talks only to `huggingface.co` over TLS, follows no redirects, stops after 15 s and caps the body (CWE-918, CWE-400). Recommended: leave unset unless the owner wants Hub lookups |
| `NEXUS_SANDBOXED_CONVERTER_BIN` | nexus-runtime `POST /v1/nexus/converter/sandboxed` | unset: the bundled `nexus-s2-converter[.exe]` in the runtime's own folder (canonical path, never PATH); on Linux, if it is missing, the runtime binary itself (`--sandboxed-converter-v1`); if the running binary is not `nexus-runtime`, the route refuses | one absolute path to another converter run under the sandbox profile for S2 (code-carrying) formats. Plain spaces are allowed (Windows `Program Files`); control characters and other whitespace are refused | the converter gets a fixed argv, a cleared environment, no network and rlimits; its output is accepted only if it is a safe format (CWE-78, CWE-502). Changed 2026-11-29 (MA-10): the default used to be "refuse". Recommended: leave unset |

## Added 2026-11-29 (supervisor isolation and orphan sweep)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_SUPERVISOR_DIR` | nexus-runtime server | unset (supervisor off) | absolute folder holding the helper executables the supervisor may start | operator-owned, not writable by group or others; programs are bare names inside it |
| `NEXUS_SUPERVISOR_SWEEP` | nexus-runtime server | `1` (on) | `0` turns off the start-up sweep of helpers a previous run left behind | the sweep kills only processes whose start tick and machine boot match the record, so leaving it on is the safe default |

## Added 2026-11-29 (voice cloning)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_PIPER_BIN` | nexus-runtime speech routes | unset (speech refuses honestly) | absolute path to the user-installed Piper executable (GPL-3.0-or-later, run as a separate isolated process) | must be an absolute regular file (CWE-426); started with a cleared environment under the `GpuHelper` profile |
| `NEXUS_VOICE_CLONE_BIN` | nexus-runtime `POST /v1/nexus/audio/voice-clone` | unset (route answers 503 `backend-unavailable`) | absolute path to the wrapper that starts `knnvc_worker.py` ([`commands/voice-clone-worker.md`](../commands/voice-clone-worker.md)) | absolute regular file, owned by the operator and not writable by others; started with a cleared environment, no shell, the `GpuHelper` isolation profile (no network) and a 300 s limit; Linux only (fail closed elsewhere) |

## Added 2026-11-29 (Phi-3/4 LongRoPE, LM Studio discovery)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_ROPE_LONG` | nexus-runtime engine, at model load | unset (short factors) | `1` makes a LongRoPE model (Phi-3 128K, Phi-4-mini) use its long-context factors for every sequence, so the full declared context is usable. Unset, the short factors are used and positions are limited to the original training context (4096 for Phi-4-mini), which matches the model's own behaviour on short chats | no security effect; a position past the active factors' context is refused, never computed with the wrong factors (CWE-754) |
| `LMSTUDIO_MODELS` | `nexus-ollama list-lmstudio`, `discover_lmstudio_dir` | unset (`~/.lmstudio/models`, then `~/.cache/lm-studio/models`) | the LM Studio models folder | read only; the scan is two levels deep, never follows links or junctions (CWE-59) and stops after 100 000 entries (CWE-400) |

## Added 2026-11-30 (growth limits)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_RETRIEVAL_SETTINGS_FILE` | `nexus-runtime sweep`, `retrieval-settings`, runtime server at start | unset (per-user `retrieval-settings.json`) | retrieval settings file ([`retrieval-settings.md`](retrieval-settings.md)) | regular file only, 64 KiB max, unknown keys refused; a broken file blocks sweeps (fail closed) |
| `NEXUS_GROWTH_LIMITS` | `nexus-runtime grow`, `growth-limits`, runtime server at start | unset (per-user `growth-limits.json`) | growth limits policy file ([`growth-limits.md`](growth-limits.md)) | regular file only, 64 KiB max, unknown keys refused; a broken file blocks growth (fail closed) |
| `NEXUS_GROWTH_MAX_PARAMS_B` | same | unset | parameter cap in billions; `none`/`0` clears | malformed values are errors (CWE-20) |
| `NEXUS_GROWTH_MAX_STORAGE_GIB` | same | unset | storage cap in GiB; `none`/`0` clears | CWE-400 |
| `NEXUS_GROWTH_MIN_FREE_GIB` | same | unset (10 GiB) | free space to keep on the output drive | `0` removes the disk-full guard |

## Added 2026-11-30 (passive training)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_PASSIVE_TRAINING` | `nexus-runtime passive`, runtime server loop | unset (per-user `passive-training.json`) | passive training policy ([`passive-training.md`](passive-training.md)) | nothing enabled by default; a broken file trains nothing (fail closed) |
| `NEXUS_UPDATE_KEY` | `nexus-runtime update sign`, `passive`, server loop | unset (`update-signing/ed25519.pk8` next to the growth limits) | Ed25519 key that signs `.nxu` updates | private key: keep the file private, never commit it |
| `NEXUS_PASSIVE_SCHEDULER` | runtime server at start | unset (loop on) | `0` turns the background training loop off | the loop trains only listed and enabled models anyway |
| `NEXUS_PASSIVE_TICK_SECONDS` | runtime server at start | `60` | loop tick, 5 to 3600 (other values fall back to 60) | one run at a time (CWE-400) |

## Added 2026-11-30 (direct model loading, `NFL-1`)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_DIRECT_LOAD` | nexus-runtime (`run`, `serve`) | on | `0` / `off` / `false` / `no` turn it off | Off limits the runtime to `.nexus` / `.nxm` files. A saved [`direct-load.json`](direct-load-json.md) wins over it in `serve`. |
| `NEXUS_DIRECT_TRANSCODE` | same | `q8_0` | `q8_0`, `q4_0`, `f16` | Memory versus accuracy for tensors re-encoded at load. |
| `NEXUS_DIRECT_MAX_RAM_MB` | same | unset (no cap) | positive MiB | Bounds memory used by re-encoded tensors (CWE-400). |

## Added 2026-12-01 (Neuro-Synaptic runtime, `NNS-1` and `NNS-4`)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_NNS_GATE` | nexus-runtime, when a model loads | `off` | `off`, `keep=<f>`, `tau=<f>`, `ekeep=<f>`, `sdown=<f>`, `sffn=<f>` ([gate page](../features/neuro-synaptic-gate.md)) | Lowers answer quality for speed; invalid values leave it off with one warning (fail safe). |
| `NEXUS_NNS_PROFILE` | same | unset | `1` | Records activation-energy counts only (no prompts or values). |
| `NEXUS_NNS_REUSE` | same | off | `on`, `off`, `1`, `0` ([reuse page](../features/neuro-synaptic-reuse-cache.md)) | Exact caches of image and text embeddings and of Voxtral 30 s audio windows (NNS-11), capped at 416 MiB together. Keep it off on a server shared between users: a cache hit is faster, which can reveal that the same input was sent recently (CWE-208). Unknown values leave it off. |
| `NEXUS_NNS_EXPERTS` | nexus-runtime, when a model loads | unset (off) | `off`, `mass=<f>` with f in 0.5..1 ([gate page](../features/neuro-synaptic-gate.md)) | MoE models only: skips the weakest routed experts per token, lowering answer quality for speed. Out-of-range or malformed values leave it off with one warning (fail safe). |
| `NEXUS_NNS_NXN` | nexus-runtime, when a `.nexus` / `.nxm` model loads | unset (off) | `off`, `auto` (the `<model file>.nxn` sidecar), or a path ([`.nxn` page](../features/neuro-synaptic-nxn.md)) | Loads a signed gate profile; untrusted, tampered or wrong-model files are refused with one warning and the model loads without it. Never turns the gate on. |
| `NEXUS_NNS_NXN_TRUST` | same | unset | comma-separated 16-hex-character key ids | Extra signers trusted for auto-loading, on top of this installation's update key (if its file exists). Widens trust (NIST AC-3): list only verified keys. One malformed entry ignores the whole list (fail closed). |
| `NEXUS_NNS_STEP_CACHE` | nexus-runtime, on each SD 2 multi-step picture | `off` | `off`, `every=<2..4>`, `adaptive=<0.01..1>`, `deep=<2..5>[:<1|2>]` ([step cache page](../features/neuro-synaptic-step-cache.md)) | Reuses the previous noise prediction on some denoising steps: about 2x faster, pictures change in detail. Invalid values leave it off with one warning (fail safe). |
| `NEXUS_SDXL` | nexus-runtime, per `/v1/nexus/image/generate` text-to-image request | unset (off) | `1` = on; anything else off | Lets the image route use an installed `sdxl*` folder (native SDXL, PRC-20) for plain text-to-image. A PC-sized load (~14 GB of f32 weights); off by default so it never starts by surprise (CWE-400). [Feature page](../features/native-sdxl.md). |
| `NEXUS_SDXL_LOW_MEMORY` | same, SDXL backend only | unset (off) | `1` = on; anything else off | Loads the SDXL text encoders, U-Net and VAE one after the other per request (peak ~10.5 GB instead of ~14 GB resident; slower). |
| `NEXUS_SDXL_FAST_KERNELS` | same, SDXL U-Net and VAE load | unset (on) | `0` = off; anything else on | `0` builds the SDXL U-Net and VAE with candle's CPU kernels instead of NEXUS's (`sd_blocks/fast.rs`: im2col conv, layout-preserving attention, fused GEGLU). Same maths up to rounding; about 2x slower. No security effect. [Feature page](../features/native-sdxl.md). |
| `NEXUS_MIRAGE_OFFICIAL` | nexus-runtime, per `POST /v1/nexus/vision/mirage` request | unset (off) | `1` = on; anything else off | Lets the Mirage route use `engine: official|both`, which starts Cactus Compute's operator-installed Python engine as a child process. Leave off unless that package is installed, pinned and reviewed ([feature page](../features/mirage-vision.md)). |
| `NEXUS_MIRAGE_PYTHON` | `nexus-mirage` and the Mirage route, official engine only | `python3` (`python` on Windows) from PATH | absolute path to an existing interpreter (relative paths ignored) | Interpreter for the official engine; always run in isolated mode `-I`. |
| `CACTUS_TELEMETRY` / `DO_NOT_TRACK` / `CACTUS_TELEMETRY_URL` | set by NEXUS for the Mirage official child process only | forced `0` / `1` / removed | not configurable | cactus-compute sends usage telemetry by default; NEXUS always turns it off for the children it starts (2026-12-12). |
| `NEXUS_NNS_ELASTIC` | nexus-runtime, when a model loads | unset (off) | `off`, or `budget=<GiB>` 0.001..4096 with optional `,bits=4` (default), `,bits=2` or `,bits=3` (`CQ3` copies, MRG-R1) ([plan 7.17](../roadmap/NEURO-SYNAPTIC-PLAN.md)) | MoE models with `Q8_0` or `Q4_0` experts: the most used routed experts stay full precision within half the budget; the others run from `Q4_0` copies (`bits=2`, or `Q4_0` experts: 2-bit `Q2A` copies) in RAM within the other half, and their file pages are handed back to the OS. Lowers resident memory, changes the answers slightly and runs slower when the budget is tight. Invalid values leave it off with one warning. |
| `NEXUS_NNS_ELASTIC_SIDECAR` | nexus-runtime, at the first cold expert | unset | path of a `.q2a` file from `nexus-runtime elastic sidecar` ([command](../commands/elastic.md)) | Only with `NEXUS_NNS_ELASTIC` on: cold experts read their 2-bit copy from this read-only file instead of building it in RAM. The file is checked (index SHA-256, model identity, every range); a refused file prints one warning and is not used. |
| `NEXUS_NNS_ELASTIC_COLD_START` | nexus-runtime, at the first cold expert | unset (off) | `1`, `on` or `true` turn it on; anything else is off | Only with `NEXUS_NNS_ELASTIC` and a sidecar: experts the sidecar holds start cold until the first rebalance, so the first tokens skip reading full-precision experts. Costs quality (Granite 2 GiB +14.9 % perplexity instead of +9.9 %); for models far larger than RAM. Secure default: off. |
| `NEXUS_NNS_FRAME_REUSE` | nexus-runtime, when a model loads | unset (off) | `off`, or a tolerance 0.5..32 ([plan 7.14](../roadmap/NEURO-SYNAPTIC-PLAN.md)) | Video frames that differ from one of the last 4 encoded frames by less than the tolerance in every 32 px patch reuse its picture tokens: faster, answers can change. Keeps low-resolution thumbnails of recent frames in RAM. Keep it off on a server shared between users (timing reveals a similar picture, CWE-208). Invalid values leave it off with one warning. |
| `NEXUS_NNS_TOKEN_REUSE` | nexus-runtime, when the vision encoder is built | unset (off) | `off` or a relative tolerance 0.001 to 1 | SigLIP encoders (Gemma 3, SmolVLM): recompute Q/K/V and MLP only for patches that changed since the last frame ([plan 7.21](../roadmap/NEURO-SYNAPTIC-PLAN.md)). Measured negative (small speed-up, captions change); keeps the last frame's activations in RAM (up to 4 GiB) and leaks by timing that a similar picture came before. Secure default: off. |
| `NEXUS_MATVEC_POOL` | nexus-runtime, first sharded matvec or long attention step | `spin` (since 2026-12-06, `LAT-5`) | `spin`; `epoch` (BSL-5, opt-in since 2026-12-13); `rayon` (also `on`/`1`); `off`/`0` | Which worker pool runs row-sharded matvecs and head-split attention. `spin`: workers spin up to `NEXUS_POOL_SPIN_US` after each job and the caller takes tasks too (dispatch in 2 to 3 µs); a busy or nested call falls back to `rayon`. `rayon`: the NNS-10 pool that parks between jobs (47 to 97 µs per dispatch measured). `off`: new threads per matvec. `epoch`: Basalt-style epoch-tagged claims (one 64-bit head word; a worker can only claim a job of the batch it woke for; the caller waits for the last job, not for workers to return) and spin-then-yield waits after 50 µs ([epoch claim pool](../features/epoch-claim-pool.md)). Results are identical in every mode; unknown values keep the default with one warning. See [latency fast paths](../features/latency-fast-paths.md). |
| `NEXUS_POOL_SPIN_US` | nexus-runtime, spin pool start | 2000 | 0..20000 (larger values are clamped) | Microseconds an idle spin-pool worker keeps polling for the next job before it parks. Lower saves idle CPU on battery; 0 parks at once (dispatch then costs a wake-up again). Security: bounded so a worker can never busy-wait without limit (CWE-400). |
| `NEXUS_POOL_YIELD` | nexus-runtime, spin pool (read once) | `all` (since 2026-12-13, BSL-OSUB) | `all`; `idle` (only idle workers yield); `0`/`off` (pure spin, the old behaviour) | Spin-pool waits spin for `NEXUS_POOL_YIELD_US`, then `yield_now` on every check, so a runtime sharing cores with another runtime no longer starves the thread it waits for. Measured on 4 vCPU: idle machine unchanged; two runtimes 19 -> 37 tok/s in total; beside busy non-NEXUS processes 11-13 -> 7 tok/s (those processes get the CPU; rayon 5). Results unchanged in every mode | allow-list, unknown values keep the default (CWE-20); bounded busy-wait (CWE-400) |
| `NEXUS_POOL_YIELD_US` | nexus-runtime, spin pool (read once) | 50 | 0..20000 (clamped) | Microseconds a wait spins before it starts yielding (sweep: 300 / 1000 / 3000 gave 27 / 23 / 18 tok/s with two runtimes) | bounded (CWE-400) |
| `NEXUS_POOL_AFFINITY` | nexus-runtime, spin and epoch pool start (read once) | off | `physical` | BSL-6: pins pool worker k to the first allowed hardware thread of physical core k (Linux `sched_setaffinity`, Windows `SetThreadGroupAffinity`; macOS: no pinning), so no two workers share an SMT core. Use with `NEXUS_MATVEC_THREADS=topology`. Results unchanged. Cloud (no SMT): no change; PC check BSL-PC-2 | allow-list (CWE-20); only narrows to CPUs the process may already use; a failed pin leaves the worker unpinned |
| `NEXUS_MATVEC_PARALLEL_MIN_ELEMS` | nexus-runtime, first matvec | 32768 with the `spin` pool, 524288 otherwise (`LAT-21`) | 4096..67108864 (clamped) | Weight-matrix size (rows x columns) from which one matvec is row-sharded over the pool. Smaller matrices run on the calling thread. With the spin pool, matrices under 512 Ki elements run inline when the pool is busy with another request. Results are identical either way. Security: bounded range (CWE-400). |
| `NEXUS_MLA_POOL` | nexus-runtime, first DeepSeek MLA attention step | on | `0`/`off` turns it off | `LAT-9`: DeepSeek MLA attention heads run on the persistent matvec pool instead of new scoped OS threads for every layer of every token. `0` restores the old threads (A/B). Identical results. Security: only chooses between two bit-identical paths. |
| `NEXUS_PREFILL_ATTN_ITEMS` | nexus-runtime, first batched prefill | on | `0`/`off` turns it off; anything else is on | `LAT-11`: prefill attention for all prompt items of a block at once, split over the pool by (KV head group, strided items). `0` keeps the item-by-item path (A/B). Identical results. Security: only chooses between two bit-identical paths. |
| `NEXUS_PREFIX_CACHE` | nexus-runtime, each engine at load | unset: the server uses 8 for the models it serves (0 with batching or `--profile p2p-ai`); library engines 0 | `0` (off) to `64` entries | `LC-40`: prompt-prefix KV cache; a chat turn reuses the earlier turns' prompt (turns 2-5 of a 5-turn chat: about 15x faster first token). Security: a hit is visible in the time to first token, so a runtime shared by several people keeps it off (CWE-208); identical answers. |
| `NEXUS_PREFIX_CACHE_TOKENS` | same | 16384 | 16..=1048576 | Cap on all cached prompt tokens (CWE-400). |
| `NEXUS_PREFIX_CACHE_MIB` | same | 512 | 16..=65536 (clamped) | `LC-40`: cap on the cached prefixes' bytes, counted as f32 keys and values; a prefix bigger than the cap is not cached (CWE-400, CWE-770). |
| `NEXUS_PREFIX_DISK_DIR` | nexus-runtime server, when a model with the prefix cache on is loaded | unset (off) | a folder path (created owner-only 0700; symlinks refused) | NXDB-32: keep reused prompt prefixes' KV on disk so the first request after a restart reads it instead of recomputing it ([prefix-disk-cache.md](../features/prefix-disk-cache.md)). Files hold prompt token ids and KV derived from prompts: no encryption at rest, use an encrypted volume (CWE-312). Refused in `--profile p2p-ai` (CWE-208). |
| `NEXUS_PREFIX_DISK_MIB` | same | 4096 | 64..=1048576 (clamped) | NXDB-32: cap on the folder's prefix files for one model; oldest file evicted first (CWE-400). |
| `NEXUS_PREFIX_DISK_MIN_TOKENS` | same | 256 | 16..=1048576 (clamped) | NXDB-32: shortest prefix written to disk. |
| `NEXUS_PREFIX_DISK_WRITE_MIB_DAY` | same | 4096 | 16..=1048576 (clamped) | NXDB-32: daily write budget (drive wear), tracked in `write-ledger.json` in the folder; over budget a write is skipped and counted (`skipped_budget`). |
| `NEXUS_PREFIX_DISK_ADMIT` | same | `reuse` | `always`; anything else = reuse | NXDB-32: `reuse` writes a prefix after the RAM cache served it once (one-off prompts never touch the disk); `always` writes at the first insert. |
| `NEXUS_PREFIX_DISK_CHAIN` | same | on | `0`/`off`/`false` = whole files only | BSL-14b: a prefix that extends one on disk stores only its new rows and names its parent (a growing chat writes each token once; -83 % bytes in an 8-turn test). Loads check every file of the chain | chained files hash-checked one by one, token and layout continuity checked (CWE-345); chain depth 64 (CWE-400) |
| `NEXUS_PREFIX_DISK_FLOOR_MIB` | same | 4096 | 0..=16777216 MiB | BSL-14a: skip a write when the volume would keep less than this free (`skipped_floor`) | keeps the drive from filling (CWE-400, NIST SC-5) |
| `NEXUS_ATTN_SHARED_TILES` | nexus-runtime, first batched attention call | on | `0`/`off` turns it off; anything else is on | Arena NX-15 shared-prefix tiles in the all-items attention path (items sharing KV pages read them once per 64-token tile). `0` keeps the per-item loop (A/B). Identical results. Security: chooses between two bit-identical paths; shared pages are checked to be the same slices before tiling. |
| `NEXUS_PREFILL_ATTN_ITEMS_MIN_WORK` | nexus-runtime, first batched prefill | the `NEXUS_ATTN_PARALLEL_MIN_WORK` value | 0..67108864 (clamped) | `LAT-11`: smallest estimated block attention work (`n*n*q_dim/2`) that takes the all-items path. Tests use 0. Security: bounded (CWE-400). |
| `NEXUS_ATTN_PARALLEL_MIN_WORK` | nexus-runtime, first long attention step | 16384 (`LAT-22`; was 262144) | 4096..16777216 (clamped) | Attended tokens x query width from which one attention step is split by head over the pool. Identical results. Security: bounded (CWE-400). |
| `NEXUS_PREFILL_SUBCHUNK` | nexus-runtime, first prefill | 64 (`LAT-19`) | 8..128 (clamped) | Prompt tokens per batched prefill pass. Identical results; for A/B timing. Security: bounded by `MAX_BATCH_ITEMS` (CWE-400). |
| `NEXUS_NEON_ATTENTION` | nexus-ternary-kernels attention, aarch64 only, read once | unset (off) | `1` turns on; anything else off | NEON bodies for attention scores and values (`LAT-15`), bit-identical to the scalar path; opt-in until timed on ARM. `NEXUS_CPU_KERNELS=classic` still forces scalar. Security: fail closed to the scalar path on any other value. |
| `NEXUS_GROUP_PROJECTIONS` | nexus-runtime, first layer | off (`LAT-8`) | `1`/`on` turns it on | Runs q/k/v and gate/up projections as one pool dispatch each instead of one per projection. Identical results (tested); off until a many-core run shows a gain. |
| `NEXUS_SCHED_PACE` | nexus-runtime, batching scheduler start | on (`LAT-23`) | `0`/`off` turns it off | Diagnostic A/B only. On: each scheduler tick waits (at most 20 ms) until every caller reading its request (`RunningRequest::wait`) has handled the tokens already sent, so an injection, undo or branch asked for from the callback of token n takes effect right after token n. Off: the scheduler may run ahead and such requests land late (or, for branches, are closed unanswered). Measured no throughput cost. Security: the wait is bounded (CWE-400, CWE-833). |
| `NEXUS_MATVEC_SHARDS_PER_THREAD` | nexus-runtime, first sharded matvec | 2 (since 2026-12-06, `LAT-A12`) | 1..64 (raised from 8 on 2026-12-07; other values keep the default) | Row shards per matvec thread. More, smaller shards let the worker pool even out cores that finish at different times; `1` is the split used before. Results are identical for every value (each row runs the same kernel). Cloud 4 vCPU 2026-12-07 with the faster exact kernel: 8 gives 1.13-1.21x on Qwen2.5 0.5B, Qwen3.5 0.8B and Granite 4 H 1B but 0.95x on SmolLM2 135M (default unchanged pending the PC check). Measured on a Ryzen 9 5900X: 2 gives +12-14 % sampled and long-context decode on Qwen2.5 0.5B, 4 is no better. Security: bounded shard count (CWE-400). |
| `NEXUS_PARALLEL_ATTENTION` | nexus-runtime, first attention step | on | `0`/`off` turns it off | Splits long attention steps (attended tokens x query width >= 2^18) by query head over the worker pool (`LAT-1`). Bit-identical; the switch exists for A/B runs. |
| `NEXUS_CPU_KERNELS` | nexus-runtime (any program using `nexus-ternary-kernels`), first Q8_0/F16 matvec | `exact` | `classic`, `exact`, `fast`, `int8` ([feature page](../features/cpu-kernel-modes.md), plan `RTM-5`) | Which CPU kernels run Q8_0 and F16 weights. `exact` gives bit-identical results to `classic` but faster (F16C conversions, each Q8_0 block decoded once per batch). `fast` (reassociated sums) and `int8` (activations quantised to 8 bits, llama.cpp-style, lossy) are faster opt-ins that can change answers. Needs AVX2+FMA+F16C, else `classic` is used. Unknown values use `exact` with one warning. Secure default: `exact`. |
| `NEXUS_EXACT_TRANSPOSED_HSUM` | nexus-runtime (any program using `nexus-ternary-kernels`), first `exact` Q8_0 matvec | `1` | `1` = batched passes sum 8 items at once and decode sums 8 blocks of one row; `rows` = decode sums 8 rows at once (fastest on the cloud VM, slower on a Ryzen 5900X); `0` = one sum per block; `auto` = time all three once at the first matvec (~0.1-0.3 s, 64 MiB) and keep the fastest if it beats `1` by at least 15 %. Bit-identical in every setting ([feature page](../features/cpu-kernel-modes.md)) | none; matched against an allow-list |
| `NEXUS_KQUANT_NATIVE` | nexus-ollama direct loader / `.nexus` compiler, at each load | off | `1` = on; anything else = off | Keeps GGUF `Q4_K`, `Q6_K` and `BF16` tensors in place and runs them on native kernels instead of transcoding them to Q8_0 at load ([feature page](../features/native-kquant-kernels.md), plan `NFL-2`). A `.nexus` written with it on uses dtypes older runtimes refuse. | off until the PC pass; exact match only |
| `NEXUS_KQUANT_MULTI` | nexus-runtime batched matvecs on native K-quant tensors (read once) | on | `0`/`off` = one matvec per input (A/B only) | BSL-7: with `NEXUS_KQUANT_NATIVE=1`, Q4_K and Q6_K rows are decoded once for up to 8 inputs (prefill chunks, speculative verify windows, batched decode); each input gets the bits of the one-input kernel. Kernel 1.35-2.2x; Qwen2.5-Coder-1.5B Q4_K_M prompt of 914 tokens 55 s -> 37 s on 4 vCPU | allow-list (CWE-20); inputs size-checked before any unsafe read (CWE-125) |
| `NEXUS_EXPERT_TIER` | nexus-runtime MoE routing (BSL-9) | off | `1`/`on`/`true` | Keeps a decaying set of hot experts per layer and hands back the pages of other experts after use (placement only, same results). Refused beside DRV-5 / NNS-9. [Feature page](../features/expert-tier.md) | allow-list (CWE-20); releases only file-backed pages (CWE-119) |
| `NEXUS_ROUTE_TAIL_SKIP` | nexus-runtime MoE routing, single-token decode steps (BSL-13) | off | `off`/`0`, `on` (drop only the last of the token's k experts), integer R 1..15 (drop ranks R..k-1) | **Lossy.** Leaves out a routed expert ranked R or lower by router weight when it is not resident (see `NEXUS_ROUTE_TAIL_RESIDENCY`); other weights unchanged. Never applied to prompts or multi-token chains. [Feature page](../features/route-tail-skip.md) | allow-list (CWE-20); fixed log text (CWE-117); secure default off |
| `NEXUS_ROUTE_TAIL_RESIDENCY` | same | `os` on Unix, `tier` elsewhere | `os` (OS page cache, `mincore`), `tier` (BSL-9 tier members; with the tier off nothing is missing), `none` (every expert missing: worst-case study) | Where "resident" comes from for `NEXUS_ROUTE_TAIL_SKIP` | `os` refused on non-Unix |
| `NEXUS_EXPERT_TIER_MB` | BSL-9 tier | a quarter of RAM | 64..=16777216 | Expert bytes kept across all MoE layers (split evenly per layer) | range-checked (CWE-400) |
| `NEXUS_EXPERT_TIER_PROMOTE` | BSL-9 tier | 1 | 1..=1000 | Uses that earn an expert a place (Basalt uses 12; the replay was best at 1) | range-checked |
| `NEXUS_EXPERT_TIER_HALF_LIFE` | BSL-9 tier | 32 | 0..=1000000 (0 = never) | Routing steps of a layer after which use counts halve | range-checked |
| `NEXUS_EXPERT_TIER_RELEASE` | BSL-9 tier | `cold` | `cold`, `0`/`off` | `0` keeps only the counters (A/B) | allow-list |
| `NEXUS_EXPERT_PROFILE` | BSL-10 | unset | path to a `nexus-expert-profile-v1` file | Seeds the tier with each layer's most routed experts at load (`scripts/research/bsl10_profile.py`) | 4 MiB cap, schema + id range checks (CWE-20, CWE-129) |
| `NEXUS_EXPERT_TRACE` | BSL-9/10 study | unset | path of a NEW file | Writes one line per MoE routing step (`layer e1 e2 ...`), at most 20 M lines | `create_new`, mode 0600 (CWE-73); ids only, no text (CWE-200) |
| `NEXUS_KQUANT_PORTABLE` | nexus-runtime (any program using `nexus-ternary-kernels`), each K-quant matvec | off | `1` = force the portable kernel | A/B timing switch: the portable and AVX2 K-quant kernels give the same bits. | none |
| `NEXUS_DIRECT_IDENTITY` | nexus-runtime, each direct GGUF / safetensors load | `off` | `off`, `digest`, `verify` | NFL-6: `digest` records a cached sha256 identity; `verify` re-reads the model and compares it with `<file>.sha256`, refusing without a pin or on a mismatch. Same as `identity` in `direct-load.json`. | `verify` = integrity check (NIST SI-7) |
| `NEXUS_FIT_ROUTE` | nexus-runtime server, each `GET /v1/nexus/fit` | off | `1`, `true`, `on` turn it on; anything else keeps it off | Read-only fit prediction for one listed model (`fits` / `tight` / `wont-fit` plus header facts) for the IDE context ring ([fit predictor](../features/fit-predictor.md)). Off = 404. Names resolve only through the server's listing; the answer holds no paths (CWE-22, CWE-200). |
| `NEXUS_BANDWIDTH_PROBE` | nexus-runtime, every `HardwareProfile::probe()` | off | `1`/`true`/`on` = measure memory read bandwidth once per process (64 MiB, about a second) and store it in the profile; Tune for my device then uses it instead of the formula guess ([feature page](../features/cpu-topology-and-bandwidth.md)) | none; allow-list match; buffer and threads capped (CWE-400) |
| `NEXUS_MATVEC_THREADS` | nexus-runtime, first matvec | min(CPUs, 8) | `1`..`64` = row-shard threads per matvec (`1` = no sharding); `topology` = physical cores, minus one on machines with more than 4 (MDC-2). Values outside the list fall back to the default. Results are identical for every value; more threads than CPUs is much slower (cloud: 8 threads on 4 vCPUs ran at 0.41-0.45x) | none; allow-list; capped at 64 (CWE-400) |
| `NEXUS_ECO` | nexus-runtime, first matvec | off | `1`/`true`/`on` = when `NEXUS_MATVEC_THREADS` is not set, use the measured bandwidth knee as the matvec thread count (fewest threads reaching 90 % of peak read bandwidth; one ~1 s sweep per process) (RTM-14) | none; allow-list |
| `NEXUS_RESIDENCY_BUDGET_MB` | nexus-runtime server, every model load | unset (no budget) | 64..16777216. Total estimated resident memory of all loaded models. A load that would exceed it first unloads the least recently used idle, unpinned models; if that cannot make room the load is refused with a message naming this variable (RTM-9, [feature page](../features/model-residency-budget.md)) | out-of-range values turn the budget off with a log line; bounds memory (CWE-400) |
| `NEXUS_RESIDENCY_PIN` | nexus-runtime server | empty | Comma list of model names never unloaded by the budget (at most 64; names outside `[A-Za-z0-9._:-]` are dropped) | allow-list (CWE-20) |
| `NEXUS_REALTIME_THALAMUS` | nexus-runtime server, first realtime socket | unset (off) | `1` gives each realtime voice socket one `ThalamusMux` session carrying its audio and barge-in signals (NNS-8, [feature page](../features/neuro-synaptic-thalamus.md)) | off by default; sessions capped at the realtime channel limit (CWE-400) |
| `NEXUS_DIRECT_DIRS` | nexus-runtime direct loader | unset | Up to 8 extra model folders in path-list syntax, listed as `dir--<name>` (NFL-5, [feature page](../features/direct-model-loading.md)) | entries must resolve inside their folder (CWE-22, CWE-59) |
| `NEXUS_DIRECT_HF_CACHE` | nexus-runtime direct loader | unset (off) | `1` lists Hugging Face hub snapshots (`HF_HUB_CACHE`, `HF_HOME/hub`, `~/.cache/huggingface/hub`) as `hf--<org>__<name>__<rev8>` (NFL-5) | blob links followed only inside the cache root (CWE-59) |
| `NEXUS_DIRECT_LIBRARY` | nexus-runtime direct loader | on | `0`/`false`/`off` stops listing the NEXUS library `~/.cache/nexus/models/<area>/<owner>/<name>/` (Discover downloads and `models.import`, NTI-128) as `<area>--<owner>--<name>` | entries must resolve inside the library; link folders skipped (CWE-59, CWE-22) |
| `NEXUS_LIBRARY_DIR` | nexus-runtime direct loader, `nexus get` | unset (`~/.cache/nexus/models`) | An absolute folder: the NEXUS model library (Discover downloads, imports). NEXUS Desktop sets it from Settings › Models › Model downloads folder (`modelLibraryDir`). Listed first; the default folder is still listed after it | a relative or `..` value is ignored by the runtime and refused by `nexus get` (exit 2) (CWE-22) |
| `NEXUS_DIRECT_LLAMAFILE` | nexus-runtime direct loader | unset (off) | `1`/`true`/`on` lists `*.llamafile` files in the models folder (and extra folders) as `<stem>`; their stored GGUF member is mapped in place (PRC-12b) | the program part is never executed; ZIP offsets bounds-checked (CWE-125) |
| `NEXUS_SPEC_ADAPTIVE` | nexus-runtime generation sessions with `NEXUS_SPECULATIVE=prompt-lookup` | off | `1`/`on`/`true` picks the draft length per round from live acceptance and measured pass time (`NEXUS_SPEC_DRAFT` is the upper bound); output unchanged ([serving runtime](../features/serving-runtime.md)) | none; compared with an allow-list, bounded table (CWE-20, CWE-129) |
| `NEXUS_SPECULATIVE=suffix` | nexus-runtime generation sessions (greedy requests only) | off | `suffix` (this value; `prompt-lookup`, `early-exit` are the older drafters) | BSL-1: drafts come from the indexed suffix drafter (trigram and 8-gram tables over the whole history, longest match wins, most recent on ties) instead of the fixed 6-gram scan. `NEXUS_SPEC_DRAFT` bounds the draft (default 10). Output unchanged; see [suffix drafter](../features/suffix-drafter.md) | history indexed up to 2^19 tokens, then no new entries (CWE-400) |
| `NEXUS_SPECULATIVE=mtp` | nexus-runtime generation sessions (greedy requests only) | off | `mtp` | BSL-4 step 2b: the model's own multi-token-prediction block drafts (Qwen3.5 GGUF with `nextn_predict_layers`); implies `NEXUS_MTP=1` and `NEXUS_SPEC_RECURRENT=1`. `NEXUS_SPEC_DRAFT` = guesses per round (default 2). Output unchanged. [Feature page](../features/mtp-drafter.md) | allow-list compare; drafts bounded (CWE-20, CWE-400) |
| `NEXUS_MTP` | GGUF load / compile (nexus-ollama) | off | `1` | Keeps the first `nextn` block as `mtp.*` tensors outside the layer list (needed by the MTP drafter) | fixed `mtp.` name space, plain tails <= 64 bytes (CWE-20) |
| `NEXUS_MTP_VOCAB` | MTP drafter | all rows | integer >= 1024 (smaller = ignored) | Scores only the first N LM-head rows per guess (draft vocabulary); output unchanged | row prefix bounds-checked (CWE-125) |
| `NEXUS_SPEC_RECURRENT` | nexus-runtime generation sessions | off | `1`/`on`/`true` | BSL-4 step 2a: lets drafters run on models whose only recurrent layers are Gated DeltaNet (Qwen3.5) by snapshotting the recurrent state per drafted position and restoring it on a rejection. Output unchanged | missing snapshot = error (fail closed, CWE-664); snapshots bounded by the draft length (CWE-400) |
| `NEXUS_SPEC_POLICY` | nexus-runtime sessions with `NEXUS_SPECULATIVE=suffix` | off | `bucket` | BSL-2: learns draft acceptance per match-length bucket (<6, <12, <24, longer; decayed counts with priors) and drafts only when the expected tokens per millisecond beat plain decode by 5 %, else decodes one token. Output unchanged | allow-list compare; fixed-size tables (CWE-20, CWE-129) |
| `NEXUS_STEP_CLOCK` | nexus-runtime, read once | off | `1`/`on`/`true` | BSL-8: splits each decode step's wall time into matvec, attention, head, sample, draft and other, shown in `GET /api/ps` under `nexus_serving.step_clock` ([step clock](../features/step-clock.md)) | numbers only (CWE-200); fixed-size per-thread stack (CWE-400) |
| `NEXUS_ASR_SKIP_SILENT` | nexus-runtime, when a Whisper model loads | unset | `1` | Skips 30-second windows with no speech; can drop very quiet speech, so opt-in. |

## Added 2026-12-05 (loader licence gate, LIC-6)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_LICENCE_ACCEPTED` | nexus-runtime server (`serve`), once at the first model load | unset (gate off) | comma-separated registry licence ids, at most 64 (`registry/unx-license-flags.json`), SPDX spellings accepted | When set, a model whose licence is not listed is refused before any weight is read (NIST AC-3, CWE-863). A non-registry id or `unknown` in the list refuses every load (fail closed). ([feature page](../features/licence-detection-and-pools.md) 2.5) |
| `NEXUS_LICENCE_ALLOW_UNKNOWN` | same | off | `1`, `true`, `yes` | Lets models with an unidentified or conflicting licence load while the gate is on. Leave off unless every model in the folder is known to you. |

## Added 2026-12-01 (image decoding, OGEC-1b)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_SD_DECODE` | nexus-runtime, when SD-Turbo loads | `banded` | `full` (candle's VAE decode), `tiny` (TAESD for every picture), anything else = banded | Both give identical pixels; banded needs 55-59% less memory (CWE-400). Unknown values fall back to banded, never fail open. `tiny` is lower quality (about 27 dB vs banded); one request can ask for it instead with `decode: "preview"`. ([feature page](../features/omnimodal-generative-cortex.md)) |
| `NEXUS_GEN_IDLE_SECS` | nexus-runtime server (`serve`), OGEC-7 release loop | `600` | whole seconds `0..=86400`; `0` = never release on idle alone | Frees idle image / music / speech engines (CWE-400). Invalid values keep 600 with one warning (value not echoed, CWE-117). |
| `NEXUS_GEN_FREE_FLOOR_MB` | same | `1024` | whole MB `0..=1048576`; `0` = no memory-pressure release | When available memory is below the floor, engines idle at least 30 s are released. Never releases an engine in use. |

## Added 2026-12-01 (peer swarm)

| Variable | Read by | Default | Meaning | Security note |
|---|---|---|---|---|
| `NEXUS_SWARM_PRIVATE_SERVERS` | runtime server (`serve`) swarm manager | unset (off) | `1` = on; anything else = off | **INSECURE — DEV ONLY** (SWM-13, 2026-12-07). Lets the key-pinned `rendezvous` and `relays` entries of `swarm.json` sit at private LAN addresses (RFC 1918, link-local, unique-local; never loopback) so two nodes behind different NATs of one machine or site can meet. Public STUN and peer dials stay public-only. Environment only (a `swarm.json` or route writer cannot turn it on, CWE-918); each start with it on logs the security event `private-servers-on` and status shows `private_servers: true`. Keep it unset in real use. |
| `NEXUS_SWARM_RING` | runtime server split routes (`/v1/nexus/swarm/generate`, `.../chat/completions`) | unset (off) | `1` = on; anything else = off | PRC-33 (`SWM-16`, 2026-12-12): every split run of this node joins one ring scheduler, so concurrent runs take turns tile by tile on shared stage peers (one tile per peer at a time, FIFO). Bounds: 256 sessions, 64 peers (CWE-400). Answers carry `ring` statistics (counts and times only). |
| `NEXUS_SWARM_RING_TILE` | same, with `NEXUS_SWARM_RING=1` | `64` | integer 1 to 512 (out of range or not a number = 64) | rows per tile: smaller tiles share peers more evenly during long prompts, larger tiles need fewer round trips. |
| `NEXUS_SWARM_NETWORK` | runtime server (`serve`) swarm manager | unset (follow `swarm.json`) | `0` = never start swarm networking | operator override that keeps the machine off the swarm whatever the settings say (NIST CM-7); any other value does nothing |
| `NEXUS_SWARM_SETTINGS` | `nexus-runtime swarm`, runtime server swarm routes | unset (per-user `swarm.json`) | peer swarm settings ([`swarm-json.md`](swarm-json.md)) | everything off until consent; a broken file means off (fail closed); the node key sits in `swarm/` next to it |

## Added 2026-12-06 (compressed KV pages, `RTM-8` / `AR-21`)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_KV_DTYPE` | nexus-runtime, when an engine loads (new sessions use it; `NexusEngine::set_kv_store` changes it at run time) | `f32` | `f32` (exact), `f16` (half the KV memory), `int8c` (about 27%, keys centered; [feature page](../features/kv-store.md)), `k8v5` (BSL-16: about 24%, Hadamard-rotated heads, keys Q8_0 and values Q5_1; layers whose head size is not a power of two of at least 32 use `f16`) | `f16`, `int8c` and `k8v5` change stored values, so answers can differ from `f32` (measured: f16 kept every greedy token on 12 real prompts; int8c kept long prompts, drifted on some short ones). Unknown values use `f32` with one fixed warning (the value is not echoed). Secure default: `f32`. |
| `NEXUS_PREFIX_FLIGHTS` | nexus-runtime serving loop (read once per process) | on | `0` = off; anything else on | AR-20: with the prefix cache on (`NEXUS_PREFIX_CACHE`), a cold request waits for an earlier request that is computing the same prompt prefix instead of computing it again (bounded wait; output unchanged). Measured 6.3-6.7x faster on an 8-request cold burst. Same single-tenant timing caveat as the prefix cache. [feature page](../features/serving-runtime.md) |
| `NEXUS_BATCH_ADMIT` | nexus-runtime batching scheduler (read when a scheduler is created) | `shortest` | `fifo` = arrival order; anything else shortest-first | R9: the next free running slot goes to the waiting request with the shortest prompt; preempted requests and requests passed over 8 times go first (no starvation). Short requests behind long prompts measured 6.5x sooner, long ones unchanged. [feature page](../features/serving-runtime.md) |
| `NEXUS_KV_SWA_RECLAIM` | nexus-runtime, when an engine loads (new sessions; `NexusEngine::set_swa_reclaim` changes it at run time) | off | `1`, `on`, `true` = on; anything else off | AR-07: sliding-window layers free KV pages older than window + 64 tokens (bit-identical output, measured 41% less KV on Gemma 4 E2B at 1.4K tokens). Rewinds deeper than 64 tokens then fail closed and freed sessions are not shared via the prefix cache. Secure default: off. [feature page](../features/kv-store.md) |
| `NEXUS_SPEC_AUTO_OFF` | nexus-runtime, per session when speculation is on | on | `0`, `off`, `false` turn it off; anything else keeps it on | When on, a session whose drafts are accepted less than 15% of the time (after 24 proposed) stops drafting; output tokens are unchanged. No security effect. ([serving-runtime](../features/serving-runtime.md)) |

## Added 2026-12-07 (sweep folder source, `SWP-C3`)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_SWEEP_ROOTS` | nexus-runtime `POST /v1/nexus/sweep/run` and `/v1/nexus/sweep/stream` (`source.folder`), and CLI `sweep --folder` | unset (folder sweeps refused) | Path list in the OS separator (`:` on Linux, `;` on Windows) of absolute folders; a request names `<folder name>/<relative path>` | Only these folders can be read by a folder sweep (NIST AC-3/AC-6, CWE-22). Requests with `..`, absolute paths or symlinks are refused; files over 512 KiB, more than 2000 files, 50,000 entries or depth 24 stop the walk (CWE-400). Do not list home or system folders: everything under a root can be shown to the model. [feature page](../features/sweep-modes.md) |

## Added 2026-12-12 (LM Studio-compatible API, `NTI-14`)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_LMSTUDIO_API` | nexus-runtime `/api/v1/*` routes and the `/llm`, `/embedding`, `/system` WebSocket namespaces (read on every request and upgrade) | unset (off: every route answers 404 `not_enabled`) | `1` = on; anything else off | Turns on LM Studio's REST shape and the LM Studio SDK WebSocket subset (NTI-79) next to the OpenAI and Ollama routes (NIST CM-7: off unless asked). On the sockets, a browser `Origin` that is not local is refused (CWE-1385) and, with `NEXUS_MANAGEMENT_TOKEN` set, the SDK must send it as `clientPasskey` or as an `sk-lm-<8>:<20>` `apiToken` (CWE-306). Load, unload and download stay management routes (token, local Host and same-origin checks, CWE-306); chat is inference like `/v1/chat/completions`. Client-named MCP servers are refused (CWE-918). Stateful chats are kept in memory only, bounded and expiring. Secure default: unset. [feature page](../features/lmstudio-api.md) |

## Added 2026-12-12 (site learning "render JavaScript", `NTI-11`)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_RENDER_BIN` | nexus-runtime site learning and `nexus-sitelearn` (when the learner opens) | unset: `nexus-render` next to the running program | absolute path of the `nexus-render` helper ([command](../commands/nexus-render.md)) | A relative value is ignored; `PATH` is never searched (CWE-426) |
| `NEXUS_CHROMIUM` | same | unset: "render JavaScript" unavailable (`render_unavailable`) | absolute path of Chromium, Chrome or chrome-headless-shell | The browser runs the site's scripts in its own sandbox, behind the broker's egress proxy (allow-list + public addresses only) with writes refused; point it only at a browser build you trust |
| `NEXUS_RENDER_NO_SANDBOX` | same | unset | `1` = ask for Chromium without its sandbox | SECURITY-WARNING: INSECURE — DEV ONLY. The helper honours it only when it runs as root (throw-away containers, where Chromium will not start otherwise); as any other user the render is refused (`render-no-sandbox-refused`) |

## Added 2026-12-13 (NEXUS Desktop browser agent, `NTI-78`)

Read by the NEXUS Desktop core (`claude-rust/core/src/browse_bridge.rs`) when Tools › Browser agent starts a run.
None of them reaches the `nexus-browse` program: it starts with a cleared environment and gets its values as flags.

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_BROWSE_BIN` | NEXUS Desktop, `browse.start` | unset: `nexus-browse` next to the app, in its `bin/` folder, or in absolute `PATH` folders | absolute path of `nexus-browse` | A relative value or a path that is not a file finds nothing (CWE-426); point it only at a build you trust, because the program gets the person's task and sites ([feature page](../features/browser-agent.md#desktop-tools--browser-agent-nti-78)) |
| `NEXUS_CHROMIUM` | NEXUS Desktop, `browse.start` (also `nexus-browse`, site learning; see above) | unset: `chromium`, `chromium-browser`, `google-chrome` or `chrome-headless-shell` in absolute `PATH` folders | absolute path of Chromium, Chrome or chrome-headless-shell | Set but unusable = no browser (the desktop does not fall back to `PATH`); use a current build, the browser is the main attack surface |
| `NEXUS_BROWSE_NO_SANDBOX` | NEXUS Desktop, `browse.start` | unset | `1` = pass `--insecure-no-sandbox` | SECURITY-WARNING: INSECURE — DEV ONLY. Honoured only when the desktop runs as root (a throw-away container, where Chromium will not start otherwise); ignored for any other user |

## Added 2026-12-13 (hybrid post-quantum signatures, `NTI-106`)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_REQUIRE_PQ` | every verifier of lesson bundles, `.dbar` archives, catdb snapshot manifests, site bundles and embodied packs (`nexus_pq_sign::Policy::from_env`, read on each verification): nexus-runtime, nexus-catdb, nexus-sitelearn, nexus-embodb | unset (off) | `1`, `true`, `yes`, `on` = on; unset, empty, `0`, `false`, `no`, `off` = off; **any other value = on** (fail closed) | On: Ed25519-only (v1) files are refused with `pq_required`, so only hybrid Ed25519 + ML-DSA-65 files are accepted (FIPS 204, CWE-757). Recommended: on once every peer runs a build from 2026-12-13 or later. A swarm peer that still sends v1 files is ignored, not struck. `.nxu` updates use their own `require_pq` setting ([post-quantum-tls](../features/post-quantum-tls.md)). [Feature page](../features/hybrid-signatures.md). |

## Added 2026-12-13 (child-safety broad screen switch)

| Variable | Read by | Default | Values | Security note |
|---|---|---|---|---|
| `NEXUS_CHILD_SAFETY_BROAD_SCREEN` | nexus-runtime, once at start (`MediaSafetyState::from_env`) | unset (broad screen **on**) | `off` (trimmed, any case) = the broad screen starts off; **anything else, including `0` or `false`, leaves it on** (fail safe) | Switches only the broad child-safety word screen (`ms-child-safety-broad-screen`), which still false-flags ordinary text. The always-on core (`ms-child-safety-block`: a clear minor word with a clear sexual word in one sentence) **cannot** be switched off by this or any other setting. Starting with it off writes one line with the disclaimer to the runtime log (NIST AU-2). The desktop card and `POST /v1/nexus/media/safeguards/toggle` change it while the runtime runs. Recommended: unset. [Feature page](../features/child-safety-broad-screen.md). |
