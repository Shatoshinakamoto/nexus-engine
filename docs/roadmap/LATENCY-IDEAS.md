# Latency ideas: source-wide audit list (`LAT` follow-up, 2026-12-06)

The owner asked for a deep pass over the whole source for latency improvements: a list of 50 to 100 or more
ideas first, then prototypes, then only the changes that measure faster. This page is that list. It extends
[LATENCY-PLAN.md](LATENCY-PLAN.md) (`LAT-0`..`LAT-15`, `LAT-D1`, `LAT-D2`) and repeats none of its rows.

How it was made: five read-only audits of the source at `fc5528c6` (runtime hot path; runtime server, tokenizer
and gates; kernel and support crates; proxy, router, swarm and detect crates; desktop, packages and scripts).
Each item cites the code it is about. Nothing here is measured unless the **Status** column says so.

**Columns.** *Exact*: `yes` = bit-identical output or identical behaviour; `order` = same maths in another
summation order (last bits may change, so opt-in under `NEXUS_CPU_KERNELS=fast`); `no` = behaviour changes
(listed with what changes). *Impact*: H / M / L, with the phase (P = prefill / TTFT, D = decode, L = load,
S = server or request overhead, U = desktop UI). *Effort*: S / M / L.

**Rules kept.** No item weakens a safety gate, licence gate, consent step or integrity check (`LAT-SR-4`).
Items that would change a safety control's cadence are marked *owner decision* (`LAT-DEC4`). GPU items are
listed only; running them needs the owner's yes (GPU safety rules).

## A. Runtime hot path (`crates/nexus-runtime`, `nexus-ternary-kernels` math)

| Id | Idea | Where | Exact | Impact | Effort | Status |
|---|---|---|---|---|---|---|
| LAT-A1 | Skip the LM head on prompt tokens whose logits are thrown away (token-by-token path: hybrids, short prompts of models over RAM/2, `NEXUS_BATCHED_FORWARD=0`) | engine.rs `forward_chain`, `forward_batch` fallback | yes | H P | S | **done**: token-path prefill 1.18x SmolLM2 135M, 1.37x Qwen2.5 0.5B (PC, 512-token prompt) |
| LAT-A2 | Compute logits only at the end of the whole prompt, not at the end of every 64-token sub-chunk | engine.rs `GenSession::prefill` | yes | M P | S | **done**: within noise on the batched path (one LM head per 64 tokens is small there) |
| LAT-A3 | Cache the RoPE sin/cos table per position instead of f64 `powf` + `sin_cos` per layer, for q and k | ops.rs `rope_apply` | yes | M D | S | **done**: bit-identity test; the gain is below run-to-run noise on these two models |
| LAT-A4 | MLA `kv_b_proj`: work on Q8 rows directly instead of dequantising 67 MB per layer per token on the 671B | engine.rs MLA cache miss path | yes | H D (671B) | M | todo |
| LAT-A5 | Page the weights in with `PrefetchVirtualMemory` / `madvise(WILLNEED)` at load when the model fits in RAM | load path, nexus_format digest | yes | H L/P cold | S-M | todo (cold-cache test needs a standby-list flush) |
| LAT-A6 | Batched prefill for hybrid layers (ShortConv, Gated DeltaNet, Mamba-2): batch projections, run the recurrence per item in order | engine.rs `batched_forward_supported` | yes | H P (LFM2, Qwen3.5, Granite-H) | M-L | todo |
| LAT-A7 | Gated DeltaNet: fuse the four state sweeps into two; split heads over the pool; same for Mamba-2 heads | gated_delta.rs, ssm.rs | yes | M-H D | S-M | todo |
| LAT-A8 | Spin pool: put the spun-on and the contended atomics on separate cache lines | spin_pool.rs `Shared` | yes | M D | S | **done**: pool dispatch 1.75 -> 0.95 µs (PC, two runs) |
| LAT-A9 | Read `NEXUS_EXPERT_PREFETCH` / `NEXUS_BATCHED_FORWARD` and the model size once, not per layer / per token | engine.rs `prefetch_on`, `pass_rule` | yes | L-M D | S | **done** (matters on large MoE manifests; not measurable on small models) |
| LAT-A10 | Sampler: keep scratch buffers; exp over the vocabulary on the pool with the f64 sum kept serial | sampler.rs | yes | M D sampled | S-M | todo |
| LAT-A11 | MoE: resolve expert tensor names once at load (no `format!` + map lookups per expert per token) | engine.rs MoE loop | yes | M D MoE | S-M | todo |
| LAT-A12 | Plan 2-4 shards per thread, aligned to 16 rows, so the spin pool can balance uneven cores | engine.rs matvec sharding, sharding.rs | yes | M D | S | **done**, default 2 (`NEXUS_MATVEC_SHARDS_PER_THREAD`): Qwen 0.5B long decode 43.3 -> 49.2 tok/s, sampled 48.4 -> 54.0; SmolLM2 within noise; 16-row alignment not done |
| LAT-A13 | Gemma 2 soft-cap / Granite logit scale inside the LM-head row shards instead of one serial vocabulary pass | engine.rs `logits_from_hidden` | yes | M D (Gemma 2) | S-M | todo |
| LAT-A14 | GGUF direct load: transcode K-quants in parallel row blocks, not one tensor at a time through a full f32 copy | nexus-ollama compiler.rs | yes | H L | M | todo |
| LAT-A15 | Prefill sub-chunk 128 instead of 64 (the batch limit is already 128) | `prompt_blocks.rs` `SHORT_PASS` | yes | M P | S | **measured, not adopted** for models without experts: 1.00x SmolLM2, 0.98x Qwen (1,536-token prompt). Since 2026-12-26 (`BML-13`) models with experts, and all models larger than half the memory, take up to 512 tokens per pass ([how prompts are read](../features/prompt-blocks.md)) |
| LAT-A16 | Compressed KV (f16/int8): read pages in the attention kernel instead of rebuilding f32 copies every layer | engine.rs `page_views` | yes | H D long ctx (with `LAT-13`) | M | todo |
| LAT-A17 | Reuse page-pointer lists across tokens (4 Vecs per attention layer per token today) | engine.rs `page_views` | yes | L-M D long ctx | S | todo |
| LAT-A18 | Larger KV pages (64-256 tokens) | engine.rs `KV_PAGE_TOKENS`, kv_store.rs | yes | M D long ctx | S-M | todo (coarser prefix reuse) |
| LAT-A19 | `run_shards`: claim-once slots instead of two `Vec<Mutex<Option>>` per dispatch | matvec_pool.rs | yes | L-M D | S-M | todo |
| LAT-A20 | Router top-k: `select_nth_unstable` + sort k, group bitmask, reused buffers | ops.rs `moe_topk_select`, engine.rs `route_experts_with` | yes | L-M D MoE | S | todo |
| LAT-A21 | Per-layer plan with resolved tensor entries; no string hashing per projection | engine.rs `matvec_tensor`, `get_norm`, `require_role` | yes | L-M D | M | todo |
| LAT-A22 | Snapshot adapter / gate / mass once per token instead of RwLock per projection | engine.rs `linear`, `activation_gate` | yes | L D | S | todo |
| LAT-A23 | Repetition penalty: incremental distinct-token set, no vocabulary-sized Vec per token | sampler.rs | yes | L-M D | S | todo |
| LAT-A24 | MLA: store the latent once (K only); V is never read | engine.rs `kv_cache.append` | yes | L D, H memory | S | todo |
| LAT-A25 | Fuse residual add with the next RMSNorm's sum of squares; fuse Gemma post-norm | engine.rs, ops.rs | yes | L D | S-M | todo |
| LAT-A26 | RMSNorm / softmax sums with several f64 lanes | ops.rs | order | L-M D | S | todo (opt-in) |
| LAT-A27 | In-place per-head Q/K norm; static ones slice for the Gemma 4 V-norm | engine.rs | yes | L D | S | todo |
| LAT-A28 | Batched prefill scratch arenas (no `Vec<Vec>` per layer, no `dsts` Vec per row chunk) | engine.rs | yes | L P | S-M | todo |
| LAT-A29 | Tokenizer build: borrow the vocabulary, intern merge pairs as ids | tokenizer.rs | yes | L L | S | todo |
| LAT-A30 | LFM2 short-conv: channel-major state or ring index; reused buffers | engine.rs | yes | L D (LFM2) | S | todo |
| LAT-A31 | Default matvec threads: physical cores instead of `min(cpus, 8)` | lib.rs `matvec_threads` | yes | M D | S | **measured, not adopted**: 12 threads on the 12-core PC was slower than 8 (Qwen 0.5B decode 0.85-0.90x, prefill 0.78x) |

## B. Runtime server, tokenizer and gates (`crates/nexus-runtime`)

| Id | Idea | Where | Exact | Impact | Effort | Status |
|---|---|---|---|---|---|---|
| LAT-B1 | Prompt-prefix KV cache on by default (4-8 entries) | engine.rs `PrefixCache::from_env` | yes (more memory) | H P multi-turn | S | todo (memory decision) |
| LAT-B2 | Stream gate checks on every push and releases up to `checked - HOLD_BACK`, so the first frame comes after ~97 bytes, not 160 | media_stream_gate.rs | no: cadence only, more checks, never fewer | H client TTFT | M | *owner decision* (`LAT-DEC4`) |
| LAT-B3 | Run the DistilBERT stream check on a checker thread; release only checked text | media_stream_gate.rs, media_safety_models.rs | yes (nothing unchecked is sent) | H D when installed | M | *owner decision* (`LAT-DEC4`) |
| LAT-B4 | Tool-enabled streams: stream plain text, buffer only after a `<tool_call>` opener | server.rs | no: chunk layout | H TTFT (tool clients) | M | todo |
| LAT-B5 | Offer prompt + reply to the prefix cache when a session ends | engine.rs `GenSession::finish` | yes | H P chat loops | M | todo (needs B1) |
| LAT-B6 | Weight digest at load: read-ahead in front of the hasher; hash in parallel with the rest of the load | engine.rs, nexus_format.rs | yes (check kept) | H L | M | todo |
| LAT-B7 | `TCP_NODELAY` on the runtime listener | server.rs `axum::serve` | yes | M S | S | **done** (not measured: loopback has no Nagle delay worth seeing) |
| LAT-B8 | Prompt gate: one blocking hop for all messages; optional allow-only verdict cache | server.rs, media_produce.rs | yes | M-H P | S-M | todo |
| LAT-B9 | Picture and audio decoding off tokio workers | server.rs | yes | M S | S | todo |
| LAT-B10 | Seed the cached hardware profile with the startup probe (one wgpu probe, not two) | server.rs, hardware.rs | yes | M L | S | todo (touches GPU adapter listing only) |
| LAT-B11 | Cache `SpecOptions` and the batched-forward decision at load | engine.rs | yes | M D MoE | S | batched-forward decision done with A9; `SpecOptions` todo |
| LAT-B12 | Vision chats: size-check without tokenising the whole prompt twice | engine.rs `chat_prompt_with_images` | yes | M P | S | todo |
| LAT-B13 | DistilBERT windows scored in parallel (fail-closed on error) | media_safety_models.rs | yes | M P | S | todo |
| LAT-B14 | `/health`, `/v1/models` directory scans in `spawn_blocking` | server.rs, direct_load.rs | yes | M S | S | todo |
| LAT-B15 | Adapter generation: whole-file and payload digests in one pass | server.rs `apply_enabled_generation` | yes | M L | S-M | todo |
| LAT-B16 | Content classifiers: build the normalised views once per check; no `format!` per word pair | media_content_gate.rs, media_minor_detector.rs | yes | M P/D | S-M | todo |
| LAT-B17 | Cache encoded history messages (renderer, role, content hash) and the default system turn | tokenizer.rs | yes | M P long chats | M | todo |
| LAT-B18 | Bind the listener first and build the gate in the background (requests wait, gate stays fail-closed); opt-in preload | server.rs | no: startup order | M startup | M | todo |
| LAT-B19 | SSE chunk: pre-serialised prefix/suffix, escape only the content | server.rs `chat_chunk` | yes (byte-identical) | L-M S | S | todo |
| LAT-B20 | No `format_chat` string just for a length check | engine.rs | yes | L P | S | todo |
| LAT-B21 | Stop-token ids precomputed (no ~10 string hashes per token, twice) | tokenizer.rs `is_stop_token` | yes | L D | S | todo |
| LAT-B22 | Precomputed per-token output bytes for the stream decoder | tokenizer.rs | yes | L D | S | todo |
| LAT-B23 | Stream gate: running character count; window start from the end | media_stream_gate.rs | yes | L D | S | todo |
| LAT-B24 | Partial-stop check: only suffixes shorter than the longest stop | stream.rs | yes | L D | S | todo |
| LAT-B25 | Middleware: no per-request uppercase / path Strings; prefix map for routes; header values cached | server.rs, api_surface.rs | yes | L S | S | todo |
| LAT-B26 | Request parsing without serde's flatten/untagged buffering of multi-MB bodies | server.rs | yes | L-M P (images) | M | todo |
| LAT-B27 | Batching mode: the scheduler calls the request sink directly (one less thread hop per token) | serving.rs | yes | L-M D (batching) | M | todo |
| LAT-B28 | Security-event log: keep the file open or write from a background writer (same records) | security_events.rs | yes | L S | S | todo |

## C. Kernels and support crates (`nexus-ternary-kernels`, `-ir`, `-weightpack`, `-packer`, `-store`, build)

| Id | Idea | Where | Exact | Impact | Effort | Status |
|---|---|---|---|---|---|---|
| LAT-C1 | Ternary AVX2 kernel: split +/- accumulators, 2-4x unroll, 16 codes per load | simd.rs `matmul_grouped_ternary_avx2` | order (exact variant: wider load only) | H P/D ternary | S | todo (kernel, tell `RTM`) |
| LAT-C2 | Q4_0 fast path: F16C scale (exact); FMA vector accumulator (fast mode) | simd.rs `matvec_q4_0_avx2` | yes / order | H D Q4_0 | S-M | todo (kernel, tell `RTM`) |
| LAT-C3 | F32 matvec: dispatch once per matrix, not per row; 4-accumulator FMA kernel in fast mode | ops.rs, simd.rs | yes / order | H D F32 | S | todo (kernel, tell `RTM`) |
| LAT-C4 | Multi-input kernels for ternary and Q4_0 (decode each row once for up to 8 inputs) | engine.rs batch path | yes | H P | M | todo (kernel, tell `RTM`) |
| LAT-C5 | Mamba-1: precompute `-exp(A_log)` at load | ssm.rs `ssm_step` | yes | H D (Mamba-1) | S | todo (needs a Mamba-1 model to measure) |
| LAT-C6 | Shard threshold in weight bytes per shard, not elements | lib.rs `MATVEC_PARALLEL_MIN_ELEMS` | yes | M D small models | S | todo |
| LAT-C7 | Vectorised exp / sigmoid for SwiGLU, GeGLU, softmax | ops.rs | no (1-2 ULP) | M D | M | todo (= `LAT-13`, opt-in) |
| LAT-C8 | GQA: one K/V row read per KV head for all its query heads; caller-provided score scratch | ops.rs classic attention | yes | M D long ctx | M | todo (= `LAT-10`) |
| LAT-C9 | Opt-in `x86-64-v3` build profile | Cargo.toml / config | yes | M all | S | todo (needs A/B like `LAT-7`) |
| LAT-C10 | Per-token `vec!` scratch out of the decode path (77 sites) or a faster allocator | engine.rs, ssm.rs, ops.rs | yes | M D | M | todo (= `LAT-8`; allocator needs supply-chain review) |
| LAT-C11 | Store recall: borrow embeddings, backfill missing ones once, fetch schemas only for top-k | nexus-store | yes | M S | S | todo |
| LAT-C12 | Packer: one scoring pass for all intents, one `IN (...)` query, cached virtual-tools schema | nexus-packer | yes | M S | S | todo |
| LAT-C13 | Index on `episodic_memories.source_artifact_id` (FK scan on prune) | nexus-store schema | yes | M S | S | todo |
| LAT-C14 | `prepare_cached` for store queries; optional WAL read pool | nexus-store | yes | L-M S | S | todo |
| LAT-C15 | Weightpack: overlap read/hash with encode/decode; persistent workers | nexus-weightpack | yes (all digests kept) | M pack | M | todo |
| LAT-C16 | Weightpack tile decode: borrow raw streams, fill pre-sized buffers, hoist codec branch | nexus-weightpack | yes | M unpack | S | todo |
| LAT-C17 | rANS encoder: reciprocal instead of divide per symbol | rans.rs | yes | L-M pack | S | todo |
| LAT-C18 | Weightpack fallback DEFLATE level 9 -> 6 | weightpack lib.rs | no (size may grow a little) | L pack | S | todo |
| LAT-C19 | Aligned scale / F32 weights at load instead of copies per call | grouped.rs, engine.rs | yes | L D | S | todo (count hits first) |
| LAT-C20 | `moe_topk_select` with `select_nth_unstable` | ops.rs | yes | L D MoE | S | same as A20 |
| LAT-C21 | `TernaryMatrix::matmul_simd` really SIMD (route to the grouped kernel) | ternary-kernels lib.rs | yes / order | L | S | todo |
| LAT-C22 | nexus-ir: layer->tensor map built once (no O(layers x tensors) scan) | nexus-ir lib.rs | yes | L inspect | S | todo |
| LAT-C23 | CubeCL matvec: persistent input buffer, sync only before readback | nexus-gpu-backends | yes | GPU | M | GPU, needs owner yes |
| LAT-C24 | Prepared ternary GPU executor (no device per call) | ternary-kernels `matmul_wgpu` | yes | GPU | M | GPU, needs owner yes |

## P. Proxy, router, swarm, detect, airlock (`crates/nexus-proxy` and neighbours)

| Id | Idea | Where | Exact | Impact | Effort | Status |
|---|---|---|---|---|---|---|
| LAT-P1 | SQLite calls (airlock intercept, `pack_prompt`) in `spawn_blocking` | proxy routes/chat.rs | yes | H S concurrent | M | todo |
| LAT-P2 | `TCP_NODELAY` on the proxy and router9 listeners | proxy server.rs, router9 bin | yes | M-H S | S | **done** (not measured: loopback) |
| LAT-P3 | Build the forwarded body without deep-cloning the whole request (images) | proxy chat.rs | yes | H S vision | S | todo |
| LAT-P4 | Swarm: skip DEFLATE for chunks that do not compress (sample first) or level 1, off the async thread | swarm frame.rs | no (wire bytes; decoder accepts both) | H swarm | S-M | todo |
| LAT-P5 | Buffered reads in the GGUF / ONNX header parsers (hundreds of thousands of syscalls today) | detect gguf.rs, onnx.rs | yes | H scan | S-M | todo |
| LAT-P6 | Swarm slice download: 2-4 chunks in flight, hash still in order | swarm exchange.rs | yes | H WAN | M | todo |
| LAT-P7 | Router9: gather facts concurrently; reuse the `/api/ps` result | router9 server.rs | yes | M-H TTFT | S-M | todo |
| LAT-P8 | Proxy: connect timeout 5 s; streamed chats bounded by max + idle time, not the 30 s total | proxy server.rs | no: long streams finish | M | S | todo |
| LAT-P9 | `gate_upstream`: read lock on the normal path | proxy server.rs | yes | M S | S | todo |
| LAT-P10 | `runtime_models`: shared `Arc` list + name set; one refresher | proxy upstream.rs | yes | M S | S-M | todo |
| LAT-P11 | Tool list: no clone + `to_string` just to count tokens; move instead of clone | proxy chat.rs, p2p-profile | yes | M S | S | todo |
| LAT-P12 | Base64 images shared (`Arc<str>`) instead of copied 3-4 times | proxy chat.rs | yes | M S | M | todo |
| LAT-P13 | Line splitters keep a scan offset (no rescan + shift per chunk) | proxy inject.rs, router9 upstream.rs | yes | M S | S | todo |
| LAT-P14 | Router9: one timeout per chunk, heartbeat timer outside the loop, lazy label | router9 server.rs | yes | M S | S | todo |
| LAT-P15 | Swarm have-bitmap write off the lock and off the async thread | swarm exchange.rs | yes | M | S | todo |
| LAT-P16 | `get_blob`: pipeline 2-3 chunks; exponential Busy back-off from 25 ms | swarm topic.rs | yes | M | S-M | todo |
| LAT-P17 | Native inject: forward lines with no possible proxy keys as-is | proxy inject.rs | near (formatting) | M S | M | todo |
| LAT-P18 | Non-streaming OpenAI: validate, then forward the upstream bytes | proxy chat.rs | yes (semantics) | L-M S | S | todo |
| LAT-P19 | Airlock intercept: one pass for NUL + token estimate; key extraction without a DOM; borrowed payload | airlock lib.rs | yes | M S | M | todo |
| LAT-P20 | Detect rules: one `RegexSet` pass over tensor names | detect rules.rs | yes | M scan | M | todo |
| LAT-P21 | Router9 config behind `Arc` (no deep clone per request) | router9 server.rs | yes | L-M S | M | todo |
| LAT-P22 | Router9 token estimate with a counting writer | router9 ollama.rs | yes | L-M S | S | todo |
| LAT-P23 | Router9: move the OpenAI body instead of cloning | router9 server.rs | yes | L S | S | todo |
| LAT-P24 | Proxy `/api/tags`: Ollama and runtime catalog concurrently | proxy tags.rs | yes | L-M S | S | todo |
| LAT-P25 | Inject: `watch` channel instead of 50 ms polling | proxy inject.rs | yes | L-M | S | todo |
| LAT-P26 | Exchange workers: `Notify` instead of 20 ms polling | swarm exchange.rs | yes | L-M | S | todo |
| LAT-P27 | Relay writer: drain queued records, flush once | swarm relay.rs | yes | L-M | S | todo |
| LAT-P28 | Tool policies parsed once (fail closed kept); schemas cached by hash | proxy verifier.rs | yes | L S | S | todo |
| LAT-P29 | Licence fingerprints with one Aho-Corasick pass | detect licence_detect.rs | yes | L scan | S | todo |
| LAT-P30 | `compile_nxm_v2`: mmap + streaming hash, no whole-model copies (digest check kept) | nexus-ollama compile_nxm_v2.rs | yes | H compile | M | todo |

## D. Desktop, bridge, packages, site

| Id | Idea | Where | Exact | Impact | Effort | Status |
|---|---|---|---|---|---|---|
| LAT-DX1 | Short loopback connect timeout (refused connects take ~1-2 s on Windows) | claude-rust core http.rs | near | H U | S | todo (PC timing check) |
| LAT-DX2 | Bridge: answer "unavailable" at once for services the supervisor knows are down | core bridge.rs | no (External/Unhealthy still dial) | H U | S | todo |
| LAT-DX3 | Coalesce chat deltas in Rust (~16 ms or 4 KiB) before the Tauri emit | core chat.rs | yes (text) | H U | M | todo (pairs with `LAT-D1`) |
| LAT-DX4 | Log lines batched per frame into a ring buffer | claude-ui store.ts | yes | H U | S | todo |
| LAT-DX5 | Log views: incremental merge, stable keys, visible rows only | claude-ui Activity.tsx, Home.tsx | yes | H U | M | todo |
| LAT-DX6 | Skip the conversation vault write when nothing changed | claude-ui chat.ts, core vault.rs | yes | H U | M | todo |
| LAT-DX7 | Command palette mounts only when open | claude-ui CommandPalette.tsx | yes | M U | S | todo |
| LAT-DX8 | Delta handler: no full-string slice and no map over all conversations per token | claude-ui chat.ts | yes | M U | S | todo |
| LAT-DX9 | Cheaper store selectors (audit count memoised, `showReceipts` passed down) | claude-ui store.ts, Shell.tsx, Chat.tsx | yes | M U | S | todo |
| LAT-DX10 | Apply startup results as they arrive, not after the slowest vault read | claude-ui App.tsx | near | M U | S | todo |
| LAT-DX11 | Bridge: measure size without serialising; move values; encode the body once | core bridge.rs, http.rs | yes | M U | S | todo |
| LAT-DX12 | Develop: return the view from `act`; cache the parsed board | claude-ui Develop.tsx, core develop.rs | yes | M U | M | todo |
| LAT-DX13 | Streaming Markdown: re-parse only the tail after the last closed block | claude-ui markdown.tsx | yes | M U | M | todo |
| LAT-DX14 | Composer in its own component (typing does not re-render the chat) | claude-ui Chat.tsx | yes | M U | S | todo |
| LAT-DX15 | MCP gateway connects its servers concurrently | packages/mcp-gateway service.ts | near (error order) | M startup | S | todo |
| LAT-DX16 | Supervisor probes the services concurrently at start | core supervisor.rs | yes | M startup | S | todo |
| LAT-DX17 | Auto-scroll only when near the bottom, once per frame | claude-ui Chat.tsx | no (UX fix) | L U | S | todo |
| LAT-DX18 | Audit log: read only the last entry at startup | core audit_log.rs | yes | L startup | M | todo |
| LAT-DX19 | Keep-alive pool for bridge calls | core http.rs | no (reverses a documented choice) | L U | M | todo (security review) |
| LAT-DX20 | Debounce the token-savings ledger write | claude-ui store.ts | near | L U | S | todo |
| LAT-DX21 | Load the two Tauri modules together | claude-ui transport.ts | yes | L startup | S | todo |
| LAT-DX22 | Site history explorer: 90 ms input debounce | site history-explorer.js | yes | L | S | todo |
| LAT-DX23 | `nexus-cli tools route`: scoring columns only, prepared once, embeddings saved | packages mcp-gateway sqlite-store.ts | yes | L | S | todo |
| LAT-DX24 | Bypass countdown in its own small component | claude-ui DevelopThreads.tsx | yes | L U | S | todo |

137 ideas in total (A 31, B 28, C 24, P 30, D 24).

## Measured on the owner's PC (2026-12-06, round 1)

Machine: Ryzen 9 5900X (12 cores / 24 threads), 96 GB RAM, Windows 11, rustc 1.99.1, CPU only. Harness
[`latency_lab`](../commands/latency-lab.md), models Qwen2.5 0.5B Instruct Q8_0 and SmolLM2 135M Instruct Q8_0,
3 repetitions per run, medians; one benchmark at a time, never during a build. Baseline `fc5528c6`.

| Change | Result | Decision |
|---|---|---|
| `LAT-A1` + `LAT-A2` LM head only where logits are read | Token-by-token prefill of 512 tokens: SmolLM2 3,753 -> 3,175 ms (1.18x), Qwen 8,774 -> 6,393 ms (1.37x). Batched path within noise. | on (exact) |
| `LAT-A8` pool atomics on separate cache lines | Dispatch of 4 tiny tasks: 1.75 -> 0.95 µs (two runs each) | on (exact) |
| `LAT-A12` 2 shards per thread | Qwen long-context decode 43.3 -> 49.2 tok/s (+14 %, all 3 rounds), sampled 48.4 -> 54.0 (+12 %), short 54.7 -> 56.5; SmolLM2 within noise; 4 per thread no better than 2 | on, default 2 (exact) |
| `LAT-A3` RoPE angle cache, `LAT-A9` cached env / model size | Below the run-to-run noise on these two small dense models | on (exact, tested) |
| `LAT-B7`, `LAT-P2` `TCP_NODELAY` | Not measured (loopback) | on (same bytes) |
| `LAT-A15` 128-token prefill chunks | 1.00x / 0.98x | not adopted |
| `LAT-A31` 12 matvec threads | 0.78x to 0.90x | not adopted |

Token ids were identical in every greedy and sampled row of every run (base, work, and each setting).
Evidence: [round 1 A/B and test suites](../../HistoryTest/runs/2026-12-06_092000Z_runtime-latency_b986b1f/RUN.md),
[LAT-12 PC run](../../HistoryTest/runs/2026-12-06_080904Z_runtime-latency_fc5528c/RUN.md).

Test suites on the round-1 commit: runtime + kernels 1,284 passed, 4 failed; proxy + router9 96 passed. None of the
four failures comes from this change: two fail identically on `main` on this PC (`lora_native` bf16 tolerance,
`runtime_integration` counting 68 local models where it expects 2), one is flaky (`test_run33_production_limits_http`)
and one failed once under load and passes alone (swarm socket in `network_training_lab`).

## Next round (proposed order)

Exact, cheap and measurable with the same harness first: `LAT-A10` (sampler scratch + parallel exp), `LAT-A7`
(Gated DeltaNet sweeps fused, heads on the pool), `LAT-A11`/`A21` (resolved tensor plans), `LAT-B21` (stop ids),
`LAT-C6` (shard threshold in bytes), `LAT-B1`/`B5` (prefix cache on by default, needs a memory decision). Larger
wins that need a model or an owner decision: `LAT-A6` (batched prefill for hybrids: LFM2 / Qwen3.5), `LAT-A4`
(MLA on Q8 rows, 671B), `LAT-A5`/`B6` (page-in prefetch and parallel digest at load), `LAT-B2`/`B3` (stream-gate
cadence, owner decision under `LAT-DEC4`), `LAT-DX1`..`DX6` (desktop).
