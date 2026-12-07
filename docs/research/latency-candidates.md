# Latency candidates (round 2 list, `LAT-16b`)

This is the cloud-side list. The PC session's source-wide audit, [`LATENCY-IDEAS.md`](../roadmap/LATENCY-IDEAS.md)
(`LAT-16`, 137 cited ideas with `LAT-A*`/`B*`/`C*`/`P*`/`DX*` ids), overlaps it; where both name the same idea the
measured result is recorded in both. Overlaps already measured there: RoPE table cache (LC-19 = `LAT-A3`, kept),
two shards per thread (LC-04 = `LAT-A12`, kept on the PC at default 2), `TCP_NODELAY` (LC-56 = `LAT-B7`, kept).

**Status:** working list, 2026-12-06. Owner rule (2026-12-06): list first, test, and build only the items whose
benchmarks show a real improvement. Items that ship get a `LAT-nn` row in
[`docs/roadmap/LATENCY-PLAN.md`](../roadmap/LATENCY-PLAN.md); this page keeps the whole list, including the ones
that were measured and dropped.

**How to read it.** `LC-nn` is a candidate id. *Kind*: **exact** (same bits, same tokens), **lossy** (numbers
change; opt-in only, quality must be measured), **UX** (perceived latency: first paint, streaming smoothness),
**ops** (build or platform setting). *Est.* is the expected gain before measuring, from the profile and the
round-1 results: **H** = more than 20 % on some benchmark row, **M** = 5-20 %, **L** = under 5 % or a rare path.
*Status*: `todo`, `testing`, `kept` (built, measured faster), `dropped` (measured, no gain), `deferred` (owned by
another plan or needs an owner choice).

Sources: a read of every crate under `crates/`, the desktop apps and the server path; the round-1 profile
(`NEXUS_LAYER_PROFILE=1`, run `2026-12-06_074610Z_runtime-latency_c6d322a`); the PC run
(`2026-12-06_080904Z_runtime-latency_fc5528c`). Public practice consulted: llama.cpp threadpool and
`ggml_graph_compute` (spin-then-sleep workers, fused QKV), the Rust Performance Book (allocation reuse,
`select_nth_unstable`), Intel/AMD optimisation guides (prefetching, huge pages), and web streaming practice
(batch UI updates per animation frame).

Safety rule for every item: no change to safety gates (the media stream gate's hold-back, the locked child-safety
rule, licence checks, SHA-256 load verification) is made for speed. Items that touch them are marked
`deferred (owner)`.

## A. Thread dispatch and parallel thresholds (native runtime)

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-01 | Lower the serial/parallel matvec threshold from 512 Ki to 32 Ki elements when the spinning pool is on (`lib.rs` `MATVEC_PARALLEL_MIN_ELEMS`); small attention projections of small models were serial. | exact | H | kept (`LAT-21`) |
| LC-02 | When the spin pool is busy (second request), run small matvecs inline instead of paying a rayon wake-up (`matvec_pool::run_shards_prefer_inline`). | exact | M | kept (`LAT-21`) |
| LC-03 | Lower `ATTN_PARALLEL_MIN_WORK` (1<<18) now that dispatch costs microseconds. | exact | M | kept (`LAT-22`, `1<<14`) |
| LC-04 | More row shards than threads (work stealing for preempted workers), `NEXUS_MATVEC_SHARDS_PER_THREAD`. | exact | M | kept as `LAT-A12` (default 2: no gain on 4 vCPU, 1.14x long decode on the 12-core PC) |
| LC-05 | Fuse the q, k and v projections into one pool dispatch (three matvecs, one fork/join). | exact | M | built, opt-in `NEXUS_GROUP_PROJECTIONS=1` (no gain on 4 vCPU; PC check open, `LAT-8`) |
| LC-06 | Fuse gate and up projections into one dispatch. | exact | M | built with LC-05, same switch |
| LC-07 | A spin pool that serves two concurrent requests (two job slots) instead of falling back to rayon. | exact | M | deferred: concurrent requests are batched into one forward by the batching scheduler (`NEXUS_BATCHING=1`); without it, one person rarely runs two at once, and the busy pool already runs small matvecs inline (`LAT-21`) |
| LC-08 | Pin pool workers to physical cores, one per core (skip SMT siblings) on big CPUs. | ops | M | todo (PC) |
| LC-09 | Raise worker thread priority while a job is queued (Windows `SetThreadPriority`, Linux nice unchanged). | ops | L | todo (PC) |
| LC-10 | Default thread count: physical cores rather than `min(cpus, 8)` on 12+ core machines. | exact | M | PC 2026-12-07: decode flat for 6/12; the "24" runs actually used the default 8 (setting capped at 16 before MDC-2), so the prefill gap was noise; re-run with MDC-2 on the PC (LATENCY-PLAN section 6), run `2026-12-07_203000Z_runtime-latency_badffeb` |
| LC-11 | MoE experts of one token in one dispatch (all selected experts' rows), not one dispatch per expert. | exact | M | kept (`LAT-9` MLA heads on the pool, +23 % DeepSeek-V2-Lite decode) |
| LC-12 | MLA attention split by head on the pool (DeepSeek path still serial). | exact | M | dropped (`LAT-9` MoE grouping: same tokens, no gain) |
| LC-13 | Prefill attention split across chunk items x heads (short prompts with few heads). | exact | M | kept (`LAT-11`) |
| LC-14 | LM head (vocab x hidden, the largest matvec) split into more shards than threads for better tail balance. | exact | L | kept (already so): the LM head uses the same 2 shards per thread as every matvec (`LAT-A12`) |
| LC-15 | Spin duration adapts to the measured gap between jobs (shorter spin when idle, saves power on laptops). | ops | L | no change: a power item, not latency (spin already stops after its window); revisit with a laptop power measurement |

## B. Kernels and memory traffic

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-16 | Batched-prefill Q8 kernel: `q8_exact_multi` is about 80 % of prefill (RTM-6). | exact | H | deferred (RTM thread) |
| LC-17 | Make `NEXUS_CPU_KERNELS=fast` default after a quality sweep (1.5-1.7x, same greedy tokens on 6 models). | lossy | H | deferred (RTM-D2) |
| LC-18 | GQA K/V reuse: score all query heads of one KV head per key row. | exact | M | dropped (`LAT-10`: no gain on the PC) |
| LC-19 | RoPE angle table per position cached across layers (powf + sin_cos per layer, per q and k). | exact | L | kept (`LAT-A3`, PC) |
| LC-20 | Software prefetch of the next weight rows in the Q8 row loop. | exact | L | deferred (RTM): the Q8 row loop is in `fast_kernels.rs`, owned by the runtime-methods thread |
| LC-21 | `madvise(MADV_HUGEPAGE)` / large pages for the mmapped weights to cut TLB misses. | ops | M | dropped 2026-12-07: transparent huge pages always vs madvise within noise on a transcoded model; the kernel formed none ([run](../../HistoryTest/runs/2026-12-07_083302Z_runtime-latency_8115f24/RUN.md)) |
| LC-22 | `MADV_WILLNEED` / `PrefetchVirtualMemory` on load so the first prompt does not page-fault the weights in. | ops | M | deferred to the PC pass: the cloud disk keeps a host cache, so cold loads cannot be measured here; must respect the drive-safety read guards ([run](../../HistoryTest/runs/2026-12-07_083302Z_runtime-latency_8115f24/RUN.md)) |
| LC-23 | Residual add, RMSNorm and the next matvec's input quantisation fused into one pass. | exact | L | no change: element-wise work is ~0.1 % of a layer's weights read on Qwen 0.5B (12 k elements vs 15 M weights per layer; estimate) |
| LC-24 | SwiGLU (silu x up) fused into the down-projection input pass. | exact | L | no change: same reasoning as LC-23 (estimate) |
| LC-25 | Vectorised `exp` in softmax and SiLU. | lossy | M | no change: softmax and SiLU are element-wise and ~0.1 % of a layer's work at chat lengths (same estimate as LC-23); a lossy switch is not worth its quality risk |
| LC-26 | f16 KV cache halves attention reads at long context. | lossy | M | deferred (RTM-8 / AR-21b) |
| LC-27 | NEON twin of the attention fast path. | exact | M | todo (`LAT-15`) |
| LC-28 | AVX-512 / VNNI path for the Q8 dot on CPUs that have it (PC is Zen 3: no AVX-512). | exact | M | deferred (RTM) |
| LC-29 | Ternary kernel: lookup-table dot (T-MAC style) for 2-bit models. | exact | M | done: AVX2 loop decodes 16 weights per 4-byte load, 1.24x on Qwen-0.5B FFN shapes, bit-identical (not T-MAC: the float table form was not needed; int8 tables would be lossy), run `HistoryTest/runs/2026-12-07_092048Z_ternary-kernels_55df329`; PC 1.18-1.20x, bit-identical |
| LC-30 | Output-row tiling so x stays in L1 across 4 rows (Q8 row kernel). | exact | L | deferred (RTM) |

## C. Allocation and copies per token

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-31 | Reuse per-layer scratch buffers in the session instead of `Vec` per call (q, k, v, attn out, ffn). | exact | L | measured, no change: all per-token allocations together < 1 % of a token (`alloc_lab`, run 065945Z) |
| LC-32 | `page_views()` builds a `Vec` per layer per step; keep one in the session. | exact | L | measured, no change: < 1 % (`alloc_lab`, run 065945Z) |
| LC-33 | Sampler greedy path: argmax on the borrowed logits without the sanitising copy when no penalty applies. | exact | L | no change: one vocab pass per token, same order as LC-38 (estimate, under 1 %) |
| LC-34 | Sampler: reuse the `seen` bitmap across steps for the repetition penalty. | exact | L | no change: only when a repetition penalty is set; estimate under 1 % |
| LC-35 | Logits buffer reused across steps (vocab-sized `Vec` per token). | exact | L | measured, no change: < 1 % (`alloc_lab`, run 065945Z) |
| LC-36 | Stop-sequence check on token ids before detokenising (string search per token). | exact | L | no change: estimate under 1 % (short tail search per token) |
| LC-37 | Incremental detokenisation keeps the byte buffer instead of re-decoding the tail each step. | exact | L | no change: estimate under 1 % (tail re-decode is a few bytes) |
| LC-38 | `is_stop_token` set built once per model, not per request. | exact | L | no change: a few hash lookups per token (~0.1 us) against ~10 ms per token |

## D. Prefill and scheduling

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-39 | Prefill sub-chunk size tuning, `NEXUS_PREFILL_SUBCHUNK` (8..128, default 64). | exact | M | swept in the cloud: no consistent winner (SmolLM2 prefers 128, Qwen 16, all inside noise), default 64 kept; PC re-check in LATENCY-PLAN section 6. Run `2026-12-07_093906Z_runtime-latency_ce583c6`; PC: Qwen 32 best in 2 of 3 rounds, SmolLM2 64/128, default kept |
| LC-40 | Prefix cache on by default for chat (system prompt reused across turns). | exact | H | kept 2026-12-07: the server turns the prefix cache on for served models (not with batching or `p2p-ai`); turns 2-5 first token 7.4-9.0 s to 0.44-0.56 s ([run](../../HistoryTest/runs/2026-12-07_082137Z_runtime-latency_f2a6568/RUN.md)) |
| LC-41 | Chunked prefill interleaved with decode of other requests (fairness, lower p99). | exact | M | kept (already so): the batching scheduler prefills in chunks (`prefill_chunk` 32) between decode steps, with an optional global budget (`AR-18`) |
| LC-42 | Start prefill while the request body is still being parsed for long prompts. | exact | L | no change: parsing a request body takes well under a millisecond against seconds of prefill (estimate) |
| LC-43 | Warm the model (load + one tiny forward) when the desktop app starts, behind the existing "keep loaded" switch. | UX | H (first token after start) | kept 2026-12-07: Chat asks the proxy to load its model once per model per app run (`modelWarm` -> `/api/generate` without a prompt); K-quant model through the proxy: first token 8.5-10.1 s to about 3 s ([run](../../HistoryTest/runs/2026-12-07_084608Z_proxy_d662fbd/RUN.md)) |
| LC-44 | Keep-alive default long enough that the second chat message does not reload the model. | UX | H | kept (already so): the runtime keeps a loaded chat model until it is unloaded (Ollama `keep_alive: 0`) or replaced; only UNX helpers unload after 900 s idle |
| LC-45 | Speculative decoding with a small draft model (same family) for greedy runs. | exact | H | deferred (RTM) |
| LC-46 | Prompt-lookup (n-gram) speculation for code edits and quotes, no draft model. | exact | M | deferred (built by the runtime-methods thread: prompt-lookup speculation, `RTM-6`) |
## E. Tokenizer and model load

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-47 | BPE merges on token-id pairs (hash map of `(u32,u32)` to rank) instead of `String` pairs. | exact | M (tokenize) | no change: tokenising 25 KB takes 7 ms (LATENCY-PLAN baseline) against seconds of prefill |
| LC-48 | Pre-tokenizer regex compiled once per model (check every path). | exact | L | done already: every pre-tokenizer regex is a `OnceLock` static (checked 2026-12-07) |
| LC-49 | Cache the verified SHA-256 of a model keyed by path, size and mtime so a reload skips re-hashing. | exact | H (load) | deferred (owner: must not weaken the check) |
| LC-50 | Hash with a SHA-NI capable implementation (check `sha2` features) and read in large blocks. | exact | M (load) | kept (already so): `sha2` 0.10.9 picks the SHA-NI instructions at run time (cloud CPU has `sha_ni`); load verification reads 64 KiB blocks |
| LC-51 | Verify the payload hash in parallel chunks (tree of SHA-256 digests) for new files. | exact | M (load) | deferred (format change) |
| LC-52 | Build the tensor index of a GGUF once and cache it next to the model. | exact | L | no change: header parse is part of the 0.5 s warm load measured for LC-43 (run 084608Z) |

## F. Server, streaming and proxy path

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-53 | Media stream gate: release every 32 bytes instead of 160 (`media_stream_gate.rs` `CHECK_EVERY`); hold-back of 96 unchanged. | UX | M (smoothness) | deferred (owner: shortens the gate's average look-ahead, `LAT-17`) |
| LC-54 | Hold-back size 96 bytes (delays visible text by ~20 tokens). | UX | M | deferred (owner: safety setting) |
| LC-55 | SSE: write a frame per token without an extra JSON round-trip through `serde_json::Value`. | exact | L | measured, no change: whole server hop ~3.7 us/token (`LAT_ONLY=sse`, run 065715Z) |
| LC-56 | Disable Nagle (`TCP_NODELAY`) on streaming sockets (check axum/hyper defaults). | ops | M (local) | kept (`LAT-B7`, PC) |
| LC-57 | Proxy hop: stream through without buffering whole chunks; measure the per-hop delay. | exact | M | dropped (`LAT-14`: about 3.7 us per token) |
| LC-58 | reqwest client reused (connection pool) instead of one client per request. | exact | M | kept (already so): the proxy builds one shared client at start; only tests build their own |
| LC-59 | 30 s total timeout on streamed upstream requests cuts long answers; use idle timeout instead. | exact | (correctness) | kept: fixed 2026-12-07, streamed requests get a 4 h cap + 300 s idle limit ([run](../../HistoryTest/runs/2026-12-07_073210Z_proxy_02dc556/RUN.md)) |
| LC-60 | SQLite `prepare_cached` for hot statements (24 `prepare`, 0 cached). | exact | L | no change: a few statements per request, microseconds each against model latency (estimate) |
| LC-61 | SQLite WAL mode and `synchronous=NORMAL` for chat history writes. | ops | L | done already: nexus-store opens with `journal_mode=WAL`, `synchronous=NORMAL` (checked 2026-12-07) |
| LC-62 | Write chat history after the stream ends, not per token. | exact | M | kept (already so): conversations are saved once, 600 ms after the reply ends or fails (`persist` in `claude-ui/src/lib/chat.ts`) |

## G. Desktop and UI

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-63 | Memoise finished chat messages (`React.memo`) so only the streaming one re-renders. | UX | H (long chats) | kept (`LAT-D1`: 159 to 40 ms per reply at 50 turns) |
| LC-64 | Batch streamed tokens per animation frame before setting state. | UX | M | kept 2026-12-07: `setStateDeferred`, script -30 % / layout -40 % per reply on fast streams ([run](../../HistoryTest/runs/2026-12-07_073904Z_claude-ui_9e11457/RUN.md)) |
| LC-65 | Incremental Markdown: re-parse only the last block of the streaming message. | UX | M | dropped 2026-12-07: parsing a 20 KB answer costs about 1.2 ms, at most once per frame since LC-64 ([run](../../HistoryTest/runs/2026-12-07_083656Z_claude-ui_8115f24/RUN.md)) |
| LC-66 | Virtualise long chat lists. | UX | M | kept 2026-12-07 as `content-visibility: auto` on finished messages (lighter than a virtual list): 200-turn chat, main-thread time per reply about -37 % ([run](../../HistoryTest/runs/2026-12-07_083656Z_claude-ui_8115f24/RUN.md)) |
| LC-67 | Replace status polling with pushed events (Tauri/Electron IPC). | UX | L | no change: reviewed as LAT-D2 (polls are visibility-gated; the shells have no event source to push from) |
| LC-68 | Batch Tauri `emit` calls per frame. | UX | L | no change: same review as LC-67; emits are per job update, not per token (estimate) |
| LC-69 | Lazy-load heavy tabs (Studio, Develop) and syntax highlighters. | UX | M (start-up) | kept (already so): every view is a lazy chunk (`React.lazy` in `claude-ui/src/App.tsx`) |

## H. Build and platform

| Id | Idea (where) | Kind | Est. | Status |
|---|---|---|---|---|
| LC-70 | Fat LTO + `codegen-units=1`. | ops | L | dropped (round 1, `LAT-7`) |
| LC-71 | `target-cpu=x86-64-v3` builds (AVX2/FMA everywhere) with runtime dispatch kept for old CPUs. | ops | L | dropped: no consistent gain (models disagree, all inside noise), same tokens; v3-only would drop pre-AVX2 CPUs. Run `2026-12-07_093512Z_runtime-latency_ce583c6` |
| LC-72 | PGO build of the runtime with a decode/prefill training run. | ops | M | dropped: same tokens, no gain beyond noise (Smol decode +6 % inside spread, Smol prefill slower, Qwen flat), run `2026-12-07_090952Z_runtime-latency_a0b97e2` |
| LC-73 | mimalloc as the global allocator. | ops | L | dropped: allocations < 1 % of a token (run 065945Z), not worth a new dependency |
| LC-74 | Windows power plan / timer resolution during generation. | ops | L | deferred (system setting) |

## Results so far

Filled in as items are measured; each row links its `HistoryTest/runs/...` folder.

| Id | Result | Evidence |
|---|---|---|
| LC-04 | 1, 2, 4 shards per thread: no difference outside noise (cloud 4 vCPU); on the 12-core PC 2 per thread gave 1.14x long decode, so the default is 2 (`LAT-A12`). | cloud sweep (not archived separately; same method as below) |
| LC-01/02 | SmolLM2 135M short decode 48.6 -> 82 tok/s (cloud 4 vCPU, medians of 5 interleaved), Qwen 0.5B unchanged (17.7 vs 17.9), 512-token prefill unchanged; same token ids. | [cloud A/B](../../HistoryTest/runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md) |
| LC-03 | Attention split from `1<<14`: SmolLM2 long decode 49.5 vs 43 tok/s, 1,578-token prefill 8.3 vs 9.2 s; Qwen 1,579-token prefill 17.4 vs 19.5 s (2 runs each, noisy box). | [cloud A/B](../../HistoryTest/runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md) |
| LC-05/06 | Grouped dispatch 87.8 vs 87.9 tok/s (SmolLM2), 18.0 vs 17.9 (Qwen): no gain on 4 vCPU; kept opt-in. | [cloud A/B](../../HistoryTest/runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md) |
| (found while testing) | Faster decode exposed a batched branch-request hang (MPX-11 race); fixed as `LAT-23`. | [suite with the hang](../../HistoryTest/runs/2026-12-06_085236Z_runtime-latency_66397c0/RUN.md) |
