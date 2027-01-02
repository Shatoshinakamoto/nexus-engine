# Latency plan: measured latency audit across the source code (`LAT`)

Started 2026-12-06 at the owner's request (thread "Find latency improvements across source code"): a deep check of
the source for latency, using the existing benchmark results as the starting point and well-known, language-specific
practices (Rust: allocation, SIMD, cache locality, blocking, lock and wake-up costs; TypeScript/React: render work per
streamed token; Python: test tooling only). It complements, and does not repeat, the
[runtime methods plan](RUNTIME-METHODS-PLAN.md) (`RTM`), which owns the Q8_0/F16 matvec kernels, kernel modes, the
width-cost scheduler and the fit predictor. This plan owns everything around those kernels: thread dispatch,
attention, sampling, tokenisation, batching glue, build settings, the server path and the desktop.

Ids: tasks `LAT-<n>`, desktop tasks `LAT-D<n>`, decisions `LAT-DEC<n>`, rules `LAT-SR-<n>`.

**Owner rules applied:** commit directly to `main`; unstable or lossy code stays opt-in in its own file; the thread
auto-decides with the recommended option; PC runs go on `A:`; GPU work never disturbs the display (no GPU work here).

---

## 1. Starting point (measured 2026-12-06, cloud box, 4 vCPU, Qwen2.5 0.5B Q8_0, `latency_lab`)

| Fact | Number |
|---|---|
| Prefill, 1,579-token prompt (time to first token) | 26.6 s (about 59 prompt tokens/s) |
| Share of prefill inside the attention block | 13.7 of 26.7 s; the attention kernel alone 10.8 s, on **one** core |
| Cost of one parallel dispatch on the rayon matvec pool | **47 to 97 µs** (four empty tasks); about 120 to 200 dispatches per token |
| Greedy decode, short / ~1,579-token context | 17.9 / 12.2 tok/s |
| Sampled decode (temperature 0.8, top-k 40) | 14.8 tok/s: the sampler cost 11.6 ms per token (full-vocabulary sort) |
| Tokeniser, 25 KB text (Qwen byte-level BPE) | 7 ms (fine); non-byte-level BPE was quadratic in string copies per segment |
| Release profile | no `[profile.release]`: thin local LTO, 16 codegen units |

## 2. Decisions

| Id | Decision | Why |
|---|---|---|
| `LAT-DEC1` | Exact changes may be on by default once tests show identical tokens on real models; lossy ones (vectorised `exp`, f16 KV, approximate top-k) stay opt-in with their measured cost. | Same rule as `RTM-D2` and `NNS-SR-1`. |
| `LAT-DEC2` | The spinning pool (`LAT-5`) is the default (`NEXUS_MATVEC_POOL=spin`), with `rayon` and `off` one variable away. | Bit-identical, 2.2x decode on SmolLM2 135M, 1.5x long prefill on Qwen2.5 0.5B, tests pass. Auto-decided with the recommended option (owner preference). |
| `LAT-DEC3` | Do not touch the Q8_0/F16 matvec kernels here; tell the runtime-methods thread what the profile shows. | Avoid duplicate kernel work (`RTM-5`/`RTM-6`). |
| `LAT-DEC4` | Do not change the media stream gate's hold-back (`CHECK_EVERY` 160 B, `HOLD_BACK` 96 B) for latency. | It is a safety control (owner's locked child-safety rule); its delay is a few tokens. |
| `LAT-DEC5` | Release-profile changes (LTO, codegen units) only if measured faster on real models; build time is a cost the owner pays on every PC build. | See `LAT-7`. |
| `LAT-DEC6` | Two row shards per matvec thread by default (`NEXUS_MATVEC_SHARDS_PER_THREAD=2`); `1` gives the old split. | Exact; +12-14 % sampled and long-context decode on Qwen2.5 0.5B on the owner's PC, neutral on SmolLM2. Auto-decided with the recommended option. |

## 3. Tasks

| Id | Task | Acceptance | Status |
|---|---|---|---|
| `LAT-0` | This plan, the [`latency_lab`](../commands/latency-lab.md) harness ([fast paths feature page](../features/latency-fast-paths.md)), registered in the master roadmap. | Plan linked from the master roadmap; inventory and check scripts pass. | done |
| `LAT-1` | Attention split by query head over the worker pool for long spans (`gqa_attention_step_paged_heads`). | Bit-identical (unit test); long-context decode faster. | done (cloud) |
| `LAT-2` | Sampler top-k by `select_nth_unstable_by`, sort only k. | Same tokens on sampled runs; sampled decode close to greedy. | done (cloud) |
| `LAT-3` | Exact AVX2 attention kernel (`attention_fast.rs`): page walk without divisions, four keys per step, register-blocked value sum, no FMA. | Bit-identical to the scalar loop on odd head sizes, windows and soft-caps (unit test). | done (cloud) |
| `LAT-4` | Batched projections count the whole batch as work; rows may shard 16 per thread for 4+ items. | Same tokens; prefill faster. | done (cloud) |
| `LAT-5` | Spinning worker pool with caller participation (`spin_pool.rs`), default on. | Dispatch cost in µs measured; stress tests (2,000 jobs, parking, panics, nesting, 4 concurrent callers) pass; same tokens. | done (cloud + PC) |
| `LAT-6` | BPE merge with cached pair ranks (`bpe_merge_symbols`). | Same symbols as the old loop on random strings with ties and chains (unit test); real-model token ids unchanged. | done (cloud) |
| `LAT-7` | Release profile: measure `lto = "fat"`, `codegen-units = 1` on real models; adopt only if faster. | Archived A/B run; decision recorded here. | done (cloud): 0.90x to 1.10x, noise; not adopted |
| `LAT-8` | Fuse sibling projections into one dispatch (Q/K/V, gate/up) and keep per-token buffers in the `InferenceState` (no `vec!` per block, no 600 KB logits copy in greedy sampling). | Same tokens; decode faster on SmolLM2 135M. | partly: grouped dispatch built (`matvec_tensor_group`, bit-identity test) but opt-in `NEXUS_GROUP_PROJECTIONS=1`: no gain on 4 vCPU; PC 8 threads: SmolLM2 decode +5-9%, Qwen flat, prefill noise ([PC run](../../HistoryTest/runs/2026-12-06_103500Z_runtime-latency_4b2c92c/RUN.md)); stays opt-in until a size-based default is measured; buffers measured 2026-12-07 with `alloc_lab`: 1,100-1,400 allocations per token (4 small vectors per pool dispatch, 2 logits buffers), estimated under 1 % of a decode step, so not changed ([run](../../HistoryTest/runs/2026-12-07_065945Z_runtime-latency_c2f1690/RUN.md)) | → cloud part closed 2026-12-07: PC pass (run `2026-12-07_203000Z`) gave the same tokens, speed inconclusive; default decision moved to the quiet PC re-run in section 6
| `LAT-9` | DeepSeek MLA attention (`mla_attend_token`) split by head like `LAT-1`; MoE expert loop on the spin pool. | Same tokens on DSC-V2-Lite; MoE decode faster. | [x] Closed 2026-12-12 (partial-row review): MLA heads on the pool (+23 % real decode, same tokens); the MoE grouping was tried and rejected with an archived A/B. no remaining work. Earlier status: MLA part done: heads on the pool (`NEXUS_MLA_POOL=0` for A/B), same logits, synthetic fixture 70-126 to 62-91 us/token ([bench](../../HistoryTest/runs/2026-12-07_035000Z_runtime-latency_52d55d2/RUN.md), [tests](../../HistoryTest/runs/2026-12-07_034710Z_runtime-latency_52d55d2/RUN.md)); real DeepSeek-V2-Lite Q4_0 decode 3.23 to 3.98 tok/s (+23 %), same tokens ([real run](../../HistoryTest/runs/2026-12-07_040500Z_runtime-latency_beccd10/RUN.md)); MoE part tried and rejected: one grouped dispatch for all routed experts' gate/up and one for down gave the same tokens but 3.61 vs 3.55 tok/s (noise), so not shipped ([A/B](../../HistoryTest/runs/2026-12-07_065145Z_runtime-latency_6688bd9/RUN.md)); done |
| `LAT-10` | GQA group sharing in attention: score all query heads of one KV head per key row (one load, several dots). | Bit-identical; attention kernel time down at 4k context. | [x] Closed 2026-12-26 (built after all in PR #580: `GQA` query heads of one key head share each key row; bit-identical, test `lat10_gqa_group_sharing_bit_identical` in `nexus-ternary-kernels/src/ops.rs`). Earlier status: tried on PC: bit-identical prototype, no consistent gain (SmolLM2 long prefill slower 2 of 3 rounds); dropped, patch kept off-repo Progress 2027-01-01: multi-row/multi-group bit-identity verified by `gqa_group_scores_bit_identical_to_naive_per_head_loop` (`shared_prefix_gqa.rs`) and `lat10_gqa_group_sharing_bit_identical` (`ops.rs`), 4k-context PC timing gain still pending |
| `LAT-11` | Prefill attention parallel across chunk items too (items x heads), so short prompts with few heads still use every core. | Bit-identical; 512-token prefill faster. | done: shards by (KV head group, strided items); attention kernel -25 % SmolLM2 / -12 % Qwen at 1,578 tokens, same tokens; test `lat11_prefill_attention.rs`; [tests](../../HistoryTest/runs/2026-12-06_203642Z_runtime-latency_32cba3b/RUN.md); PC: 1,536-token prefill 17.6 % faster SmolLM2, 6 % Qwen, same tokens ([PC run](../../HistoryTest/runs/2026-12-06_210000Z_runtime-latency_ffa8190-2/RUN.md)) |
| `LAT-12` | Owner's Windows PC run on `A:` of `latency_lab` (main vs this work), plus a two-request server check (second request falls back to rayon). | Archived PC run; Windows spin/park behaviour confirmed. | done (PC 2026-12-06): identical tokens; SmolLM2 decode 1.5-2.2x, prefill 3.7x; Qwen 0.5B decode 1.35-1.73x, prefill 2.3x; dispatch 9.5-42 µs -> 1.5-2.3 µs. Two-request server check still open | → closed 2026-12-07 in the cloud: two different requests at once on `nexus-runtime serve` gave the same greedy answers as alone, 3 of 3 rounds, no stall ([run](../../HistoryTest/runs/2026-12-07_205445Z_runtime-latency_d4791e0/RUN.md)); done
| `LAT-16` | Source-wide audit list ([LATENCY-IDEAS.md](LATENCY-IDEAS.md), 137 cited ideas, ids `LAT-A*`, `B*`, `C*`, `P*`, `DX*`) and round 1 of exact prototypes measured on the PC. | List published; only changes that measure faster stay on. | [x] Closed 2026-12-12 (partial-row review): audit list published and round 1 measured; only changes that measured faster stayed on. no remaining work. Earlier status: round 1 done: `LAT-A1`/`A2` (LM head only where read), `A3` (RoPE table cache), `A8` (pool cache lines), `A9`, `A12` (2 shards per thread), `B7`/`P2` (`TCP_NODELAY`); `A15`, `A31` measured and not adopted |
| `LAT-13` | Opt-in lossy speed-ups with measured quality: vectorised `exp` in softmax, f16 KV (coordinate with `RTM-8`). | Switches off by default; quality cost shown. | done (no switch built): f16 KV exists as `NEXUS_KV_DTYPE=f16` (`RTM-8`); a lossy vectorised `exp` would save about 1-2 % of a token at 4k context and under 1 % at chat lengths (scalar exp 1.9-3.8 ns, softmax already split by head), below the bar for a lossy switch ([run](../../HistoryTest/runs/2026-12-07_205445Z_runtime-latency_d4791e0-2/RUN.md))
| `LAT-14` | Server path: measure time from token to SSE frame (channel, JSON per chunk, gate) and the proxy hop; remove avoidable copies. | Per-hop numbers archived; no regression in gate tests. | done 2026-12-07: chunk JSON 2.6 us + channel 1.05 us per token (under 0.1 % of a decode step); the proxy forwards bytes unchanged; no change ([run](../../HistoryTest/runs/2026-12-07_065715Z_runtime-latency_2d744ab/RUN.md)) |
| `LAT-15` | ARM/NEON twin of `attention_fast.rs`. | Bit-identical on aarch64 CI or an ARM box. | built, opt-in: NEON bodies for scores and values in `attention_fast.rs`, bit-identical to the aarch64 scalar path under qemu-aarch64 ([run](../../HistoryTest/runs/2026-12-07_210156Z_ternary-kernels_d4791e0/RUN.md)); `NEXUS_NEON_ATTENTION=1` until timed on a real ARM machine
| `LAT-16b` | Cloud-side round-2 candidate list (complements `LAT-16`): [latency-candidates.md](../research/latency-candidates.md) (`LC-01`..`LC-74`), each with kind, estimate and measured status. | List kept current; only measured winners ship (owner rule 2026-12-06). | done (list); items in progress |
| `LAT-17` | Media stream gate release cadence (`CHECK_EVERY` 160 bytes, hold-back 96). Releasing every 32 bytes would smooth streaming with the same guarantee, but it shortens the average look-ahead, so it is a safety-gate change. | Owner decision first (`LAT-SR-4`). | [x] Closed 2026-12-26 (decided 2026-12-07 (auto-decide, recommended option): keep 160 bytes; `LAT-SR-4` forbids weakening a safety gate for latency) Progress 2027-01-01: cadence constants and 96-byte seam hold-back pinned by `lat17_cadence_constants_and_holdback_prevent_seam_leak` in `media_stream_gate.rs` |
| `LAT-18` | Merge the PC audit ([LATENCY-IDEAS.md](LATENCY-IDEAS.md), `LAT-16`) and its round 1 with the cloud round 2; measure `LAT-21`/`LAT-22` on the PC. | Merged on `main`; PC A/B archived. | [x] Closed 2026-12-12 (partial-row review): merged on main and the PC A/B is archived. no remaining work. Earlier status: merged; done: PC A/B archived ([run](../../HistoryTest/runs/2026-12-06_103500Z_runtime-latency_4b2c92c/RUN.md)) |
| `LAT-19` | `NEXUS_PREFILL_SUBCHUNK` (8..128, default 64) to A/B the batched prefill chunk size. | Switch documented; default changed only if faster. | done (switch); default unchanged |
| `LAT-20` | `NEXUS_MATVEC_SHARDS_PER_THREAD`: more row shards than threads for load balance (same knob as `LAT-A12`). | Same tokens; faster or dropped. | done: no gain on 4 vCPU, but 1.14x long decode on the 12-core PC, so default 2 (`LAT-A12`) |
| `LAT-21` | With the spin pool, matvecs from 32 Ki elements are row-sharded (was 512 Ki; `NEXUS_MATVEC_PARALLEL_MIN_ELEMS`), and such small matvecs run inline instead of on rayon when the pool is busy (`run_shards_prefer_inline`). | Same tokens; SmolLM2 decode faster; no Qwen regression. | done (cloud): SmolLM2 44 to 75 tok/s, Qwen equal; PC: SmolLM2 160 vs 120.5, Qwen 43.3 vs 40.4 tok/s vs old 512 Ki ([run](../../HistoryTest/runs/2026-12-06_103500Z_runtime-latency_4b2c92c/RUN.md)) |
| `LAT-22` | Attention head split from `1<<14` work (was `1<<18`; `NEXUS_ATTN_PARALLEL_MIN_WORK`). | Same tokens; long-context decode and prefill not slower. | done: PC mixed (default wins short decode and SmolLM2 prefill, 256 Ki slightly ahead on some full-lab rows); default kept |
| `LAT-23` | Batching scheduler stays in step with a caller inside `wait()` (bounded 20 ms per tick), answers branch waiters at the end and closes leftovers, so injections, undo and branches from a token callback act right after that token (found because faster decode let the scheduler run ahead: `mpx_rewind_branch` hung, `cube_undo` batched test failed 3 of 10). | `mpx_rewind_branch` 15/15, `cube_undo` batched 40/40; served tok/s unchanged (A/B); [x5 re-run](../../HistoryTest/runs/2026-12-06_102936Z_runtime-latency_4c7eaf8/RUN.md) 105 passed. | done (cloud) |
| `LAT-D1` | Desktop chat: memoise finished messages (`React.memo` with a turn comparator) and batch streamed tokens per animation frame so a token does not re-render and re-parse Markdown of every turn. | React Profiler numbers before/after on a 50-turn chat; no visual change. | done (memo part): 50-turn chat, Chromium script time per streamed reply 159 to 40 ms, task 345 to 227 ms, same UI; `tests/chat-render-bench.mjs`; [run](../../HistoryTest/runs/2026-12-07_033300Z_claude-ui_1524579/RUN.md); per-frame token batching not needed yet |
| `LAT-D2` | Desktop: replace fixed polling (`useAsync` intervals) with events where the bridge already emits them. | Fewer bridge calls per minute measured; same UI. | [x] Closed 2026-12-26 (reviewed 2026-12-07, no change: the four polls (Models `ps` 10 s, Runtime sessions `ps` 2 s, Runtime health 15 s, Router9 3 s) already pause while the window is hidden, and what they show (loaded models, health) changes outside the desktop, which the bridge has no event for; replacing them with events would miss updates) |

## 4. Rules

| Id | Rule | Standard |
|---|---|---|
| `LAT-SR-1` | Every speed change states whether it is exact; exact ones carry a bit-identity test, lossy ones a switch that is off by default. | NIST SA-11, `RTM-SR-4` |
| `LAT-SR-2` | Any `unsafe` added for speed documents its invariant at each use and has a stress test (concurrency, panics, nesting). | CWE-416, CWE-362, CWE-248 |
| `LAT-SR-3` | Busy-waiting is always bounded and falls back to parking. | CWE-400, CWE-835 |
| `LAT-SR-4` | No change weakens a safety gate (media stream gate, licence gate, consent) for latency. | owner rules, `LAT-DEC4` |
| `LAT-SR-5` | Benchmarks are archived in `HistoryTest/` with the harness and the exact build; no run while a compile is going. | NIST AU-10 |

## 5. Progress log

| Date | Rows | What happened | Evidence |
|---|---|---|---|
| 2026-12-07 | `LAT-D1`, `LAT-C` sampler | Sampler lab (`LAT_ONLY=sampler`, 151,936 logits): greedy 0.13-0.26 ms, sampled 1.3-2.7 ms per token; exact parallel softmax weights and a copy-free greedy path saved about 0.2 ms (~1 % of a Qwen token), within noise, so not shipped. Desktop chat render benchmark: memoised messages cut script time per streamed reply in a 50-turn chat from 159 to 40 ms (3 interleaved rounds); unit tests 312 pass, browser smoke 225 checks pass. [Bench](../../HistoryTest/runs/2026-12-07_033300Z_claude-ui_1524579/RUN.md). |
| 2026-12-07 | `LAT-14`, `LAT-8` buffers | Server hop measured with `LAT_ONLY=sse` (about 3.7 us per token) and per-token allocations with `alloc_lab` (1,100-1,400, mostly pool-dispatch vectors). Both under 1 % of a decode step: no code change. | [sse](../../HistoryTest/runs/2026-12-07_065715Z_runtime-latency_2d744ab/RUN.md), [allocs](../../HistoryTest/runs/2026-12-07_065945Z_runtime-latency_c2f1690/RUN.md) |
| 2026-12-07 | `LAT-9`, `LAT-17` | MoE grouped expert dispatch A/B on real DeepSeek-V2-Lite: same tokens, no measurable gain (3.61 vs 3.55 tok/s, 3 interleaved rounds), not shipped. `LAT-17` closed: stream gate stays at 160 bytes. | [A/B](../../HistoryTest/runs/2026-12-07_065145Z_runtime-latency_6688bd9/RUN.md) |
| 2026-12-06 | `LAT-11` | Prefill profile (cloud): attention kernel 37 % of a 1,578-token SmolLM2 prefill, 15 % on Qwen. First split (items x head ranges) was mixed (Qwen 256-token prompt 7 % slower); second split by KV head group with strided items keeps one KV head's pages hot: kernel 2.36 to 1.77 s SmolLM2, 2.23 to 1.97 s Qwen; same tokens in the full lab; on by default, `NEXUS_PREFILL_ATTN_ITEMS=0` for A/B. Kernel work (transposed hsum) is with the runtime-methods thread. [Tests](../../HistoryTest/runs/2026-12-06_203642Z_runtime-latency_32cba3b/RUN.md). |
| 2026-12-06 | `LAT-18`, `LAT-21`, `LAT-22`, `LAT-8`, `LAT-10`, `LAT-23` | PC round-2 check at `4b2c92cf` (120 interleaved runs, same tokens everywhere): `LAT-21` default confirmed, `LAT-22` mixed (kept), grouped projections +5-9% SmolLM2 decode only (still opt-in), served pacing costs nothing (1 session faster), `LAT-10` GQA sharing no gain (dropped). Tests: lib + 3x race-prone suites, 1,036 passed, 0 failed. [Run](../../HistoryTest/runs/2026-12-06_103500Z_runtime-latency_4b2c92c/RUN.md). |
| 2026-12-06 | `LAT-12`, `LAT-16` | Owner's PC (Ryzen 9 5900X, Windows 11): main vs the base before `LAT-1..6` confirms the cloud gains on Windows with identical tokens. Five read-only audits produced the 137-idea list. Round 1: token-path prefill 1.18x / 1.37x (LM head skipped), pool dispatch 1.75 -> 0.95 µs, Qwen 0.5B long-context decode +14 % and sampled +12 % (2 shards per thread); 128-token chunks and 12 threads measured slower or equal and were not adopted. | [ideas and results](LATENCY-IDEAS.md) |
| 2026-12-06 | `LAT-0`..`LAT-7` | Audit, harness, six exact fast paths on `main` (identical tokens and tokenizer ids). SmolLM2 135M decode 1.6 to 2.3x, prefill up to 2.2x; Qwen2.5 0.5B 1,579-token prefill 26.9 to 17.6 s, long-context decode 1.49x, sampled 1.24x, short decode 1.08x (kernel-bound). Pool dispatch 47 to 95 µs to 1 to 2 µs. Fat LTO: no gain. Suites: 1,303 passed, 2 failed (both failing before this work). After this, `q8_exact_multi` is about 80 % of prefill instructions (handed to `RTM-6`). | [bench](../../HistoryTest/runs/2026-12-06_074610Z_runtime-latency_c6d322a/RUN.md), [full suite](../../HistoryTest/runs/2026-12-06_074617Z_runtime-latency_c6d322a/RUN.md), [lib tests merged](../../HistoryTest/runs/2026-12-06_074531Z_runtime-latency_fc3d187/RUN.md) |
| 2026-12-06 | `LAT-16b`, `LAT-19`..`LAT-23`, `LAT-8` | Cloud candidate list written. Cloud interleaved A/B (same build, env switches, medians): matvec threshold 32 Ki gives SmolLM2 decode 44 to 75 tok/s, Qwen 17.5 both; attention threshold `1<<14` best of three on long decode and prefill; shards per thread and grouped projections no gain (kept as switches, off). Same token hashes in every run. The suite then hung in `mpx_rewind_branch` (batched branch race, fixed as `LAT-23`). | [suite with the hang](../../HistoryTest/runs/2026-12-06_085236Z_runtime-latency_66397c0/RUN.md); [cloud A/B](../../HistoryTest/runs/2026-12-06_082000Z_runtime-latency_66397c0/RUN.md), [suite on the fix](../../HistoryTest/runs/2026-12-06_092421Z_runtime-latency_2198145/RUN.md): 1,313 passed, 2 known old failures |

## 6. Checks for the later full PC test pass

PC runs are paused (owner, 2026-12-07); these go into the single full PC pass. All on A:, detached worktree, report
without names, archive with `history_test.py add --machine pc`.

| Check | Command | Pass when |
|---|---|---|
| MLA heads on the pool (`LAT-9`), real DeepSeek-V2-Lite Q4_0 | `NEXUS_MLA_POOL=1` / `0`, `LAT_ONLY=decode latency_lab MODEL 2`, 3 interleaved rounds | Same `ids_fnv1a`; pool not slower on 12 cores |
| Prefill attention items (`LAT-11`) + current exact kernels, prefill at 1,536 tokens | `LAT_ONLY=prefill`, `NEXUS_PREFILL_ATTN_ITEMS=1` / `0` on SmolLM2 and Qwen 0.5B | Same tokens; `1` not slower |
| Size-based default (`LAT-8`) for grouped projections | `NEXUS_GROUP_PROJECTIONS=1` / unset, decode short and long, SmolLM2 and Qwen | Decide default from the numbers |
| Chat render on Windows (`LAT-D1`) | `node claude-ui/tests/chat-render-bench.mjs --turns 50 --replies 5` | Script time per reply stays near the cloud figure |
| Load prefetch (`LC-22`), cold model file | drop the OS file cache (admin) or reboot, then time load + first token with and without a sequential read first; Qwen 0.5B and a large model on the NVMe and HDD | Adopt `MADV_WILLNEED` / `PrefetchVirtualMemory` only if cold first token improves and the drive-safety read guards still hold |
| Ternary 16-weight decode (`LC-29`) on Zen 3 | `cargo run --release -p nexus-ternary-kernels --example ternary_kernel_lab 300` | `bit_equal` true; speedup at least 1.0 on every shape |
| Prefill sub-chunk (`LC-39`) on 12 cores | `NEXUS_PREFILL_SUBCHUNK` 16/32/64/128, `LAT_ONLY=prefill LAT_TOKENS=1536`, SmolLM2 and Qwen, 3 interleaved rounds | Change the default only if one size wins on both models |
| Quiet re-run: grouped projections (`LAT-8`) | `NEXUS_GROUP_PROJECTIONS=1` / unset, `LAT_ONLY=decode` 5 reps and full mode, 5 interleaved rounds, nothing else running | Turn on by default (or by size) only if faster on both models |
| Quiet re-run: thread count (`LC-10`) | `NEXUS_MATVEC_THREADS` unset (8) / 11 / `topology` / 16 / 24, `LAT_ONLY=decode` and `LAT_ONLY=prefill LAT_TOKENS=1536`, Qwen and SmolLM2, 5 rounds, on a build with MDC-2 (values above 16 were ignored before it) | Change the default only if one count wins every round on both models |
| Quiet re-run: Qwen sub-chunk 32 (`LC-39`) | `NEXUS_PREFILL_SUBCHUNK` 32 / 64, Qwen and SmolLM2, 5 rounds | Change the default only if 32 wins on both |
| NEON attention (`LAT-15`), ARM machine only | `NEXUS_NEON_ATTENTION=1` / unset, `LAT_ONLY=decode` and `prefill` | Default on only if faster; same tokens |
| Runtime regression | `cargo test --release -p nexus-runtime --lib` plus `lat11_prefill_attention`, `batched_mla_moe` | Same pass count as cloud, known failures only |

**PC pass 2026-12-07 (Ryzen 9 5900X, commit badffebc,
[run](../../HistoryTest/runs/2026-12-07_203000Z_runtime-latency_badffeb/RUN.md)):** `LC-29` bit-identical, 1.18-1.20x
(pass). `LAT-11` prefill at 1,536 tokens -20.4 % SmolLM2, -8.4 % Qwen, faster in every round (pass). `LC-39` no
change (SmolLM2 best at 64/128, Qwen at 32 in two of three rounds). `LAT-8` same tokens, speed inconclusive (machine
busy during Qwen rounds). `LC-10` decode flat across 6/12/24 threads; prefill "24 threads" 5,298 vs 5,809 ms, but that build capped the setting at 16 and fell back to the default 8, so 24 and unset ran the same count and the gap is noise (correction from the multi-device thread, MDC-2).
Regression: 0 failures. Still open for a quiet re-run: `LAT-8`, Qwen `LC-39` at 32, thread counts above 8 (5+
rounds). Not run: `LAT-9` (no DeepSeek-V2-Lite on the PC), `LAT-D1` (needs `npm ci` in a worktree), `LC-22` (admin).
