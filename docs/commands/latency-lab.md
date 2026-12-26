# `latency_lab` (test tooling): measure tokeniser, prefill, decode, sampler and pool-dispatch latency

Part of the [latency plan](../roadmap/LATENCY-PLAN.md) (`LAT-0`). A Cargo example in
`crates/nexus-runtime/examples/latency_lab.rs`; nothing in the runtime, server or desktop calls it, and deleting that one
file removes it.

## Synopsis

```text
cargo run --release -p nexus-runtime --example latency_lab -- MODEL [REPS]
LAT_ONLY=prefill [LAT_TOKENS=N] cargo run --release -p nexus-runtime --example latency_lab -- MODEL
cargo run --release -p nexus-runtime --example mla_pool_lab   # LAT-9: synthetic DeepSeek MLA, NEXUS_MLA_POOL=0|1
LAT_ONLY=sampler cargo run --release -p nexus-runtime --example latency_lab
LAT_ONLY=sse cargo run --release -p nexus-runtime --example latency_lab       # LAT-14: server hop per streamed token
cargo run --release -p nexus-runtime --example alloc_lab -- MODEL.gguf [N]      # heap allocations per decoded token
LAT_ONLY=pool cargo run --release -p nexus-runtime --example latency_lab
LAT_ONLY=decode [LAT_TOKENS=N] cargo run --release -p nexus-runtime --example latency_lab -- MODEL [REPS]
LAT_ONLY=served [LAT_SESSIONS=N] cargo run --release -p nexus-runtime --example latency_lab -- MODEL [REPS]
```

**Privileges:** an ordinary user. It reads one model file and prints JSON; no network, no writes, no GPU.

## Arguments

| Argument | Type, default | Allowed | What it does |
|---|---|---|---|
| `MODEL` | path, required (not for `LAT_ONLY=pool`) | any file the engine loads (`.gguf`, `.nexus`, `.nxm`) | The model to measure. Parsed by the engine's own bounded loaders. |
| `REPS` | integer, default 3 | clamped to 1..10 | Repeats per row; the JSON reports the median and every value. |

## Environment variables

| Variable | Values | Effect |
|---|---|---|
| `LAT_ONLY` | unset, `prefill`, `pool`, `decode`, `served`, `sampler`, `sse`, `chat` | `prefill`: one prefill and the layer profile only, as one JSON object with `prompt_tokens`, `ttft_ms`, `cold` and `reader` (explained under `decode`). `pool`: dispatch cost of four empty tasks on the matvec pool, after gaps of 0, 20 and 200 µs. `decode`: 64-token greedy decode after a prompt of `LAT_TOKENS` tokens, median of REPS, as one JSON object: `decode_short_tok_s` (median), `all` (every repeat), `prompt_tokens` (tokens the prompt really has), `ttft_ms` (median time to the first token), `load_ms` (time to load the model), `cold` (`LAT_COLD=1` was set and the file really came from the disk), `reader` (counters of the [ordered reader](../features/prompt-blocks.md#24-reading-ahead), or `null` when it is off: `jobs_submitted`, `jobs_done`, `jobs_rested` (left out because everything was in memory), `jobs_stale` and `jobs_dropped_full` (skipped because the calculation was faster), `bytes_read` (bytes of the weights it went over, from the disk or not), `busy_us`, `paced_us`) and `ids_fnv1a`, a hash of the token ids (quick A/B: equal hashes mean equal answers). `served`: `LAT_SESSIONS` concurrent 64-token requests through the batching scheduler with a reading caller each (`generate_ids_injectable`), wall-clock tok/s. `sampler`: one sampling step over 151,936 logits (no model). `sse` (`LAT-14`, no model): median ns per streamed chunk for building the OpenAI chunk JSON as the server does, the same bytes from a prebuilt template (asserted equal), and one SSE event through a bounded tokio channel to an async reader. `chat` (`LC-40`): a 5-turn chat after a ~870-token system prompt, the whole history sent each turn; prints each turn's time to first token, prefix-cache counters and a token hash (compare `NEXUS_PREFIX_CACHE=0` with `8`). |
| `LAT_SESSIONS` | integer, default 4, clamped 1..16 | Concurrent requests for `LAT_ONLY=served`. |
| `LAT_TOKENS` | integer, default 1536 for `prefill` and 16 for `decode`, clamped 16..4096 | Wanted length of the prompt for `LAT_ONLY=prefill` and `LAT_ONLY=decode`. The prompt is made of whole sentences, so it has a few dozen tokens more; the output says how many. |
| `LAT_COLD` | unset, `1` | `1` makes the operating system forget the model file first, so the run starts from the disk (`posix_fadvise` on Linux, opening the file without buffering on Windows; other systems stop with an error). There is one repeat then, whatever `REPS` says. Pages that another program uses stay in memory. So the tool then times 33 small reads: when they take less than 20 µs in the middle, the file is still in memory, a message says so, and `cold` is `false`. Close programs that have the model open and start again. It says nothing for `.nexus` and `.nxm` files, because loading reads all of them to check their digest; use a GGUF file. |
| `NEXUS_LAYER_PROFILE` | `1` | Prints `attention_s`, `attention_kernel_s` and the other layer totals to stderr. |
| `NEXUS_MATVEC_POOL`, `NEXUS_PARALLEL_ATTENTION`, `NEXUS_CPU_KERNELS`, `NEXUS_POOL_SPIN_US`, `NEXUS_MATVEC_SHARDS_PER_THREAD`, `NEXUS_MATVEC_THREADS`, `NEXUS_BATCHED_FORWARD`, `NEXUS_MATVEC_PARALLEL_MIN_ELEMS`, `NEXUS_ATTN_PARALLEL_MIN_WORK`, `NEXUS_GROUP_PROJECTIONS`, `NEXUS_PREFILL_ATTN_ITEMS`, `NEXUS_PREFILL_SUBCHUNK`, `NEXUS_SCHED_PACE` | see [latency fast paths](../features/latency-fast-paths.md) and [environment variables](../configuration/environment-variables.md) | Select the paths to compare. `NEXUS_BATCHED_FORWARD=0` with `LAT_ONLY=prefill` measures the token-by-token prefill that hybrid models take, and very large ones for short prompts. |

`alloc_lab` takes a GGUF path and an optional N (default 32, clamped 4..4096): it wraps the system allocator with counters (development build only), runs a warm-up, then N and 2N greedy tokens, and prints `allocs_per_token`, `bytes_per_token` and `by_size` (per-token counts by power-of-two size class). It reads only the model file and writes nothing.

None of these is dangerous; the worst effect of a bad value is a slower run.

## Output

One JSON object on stdout. Full mode: `load_ms`; `tokenize` (`chars`, `tokens`, `ids_fnv1a` hash of the token ids so
two builds can prove identical tokenisation, `ms`); `prefill` (three rows: `prompt_tokens`, `ttft_ms`); `decode` rows
`decode_short` (64 tokens after a short prompt), `decode_long` (32 tokens after ~1,536 prompt tokens), `sampled`
(temperature 0.8, top-k 40, top-p 0.9), each with `tok_s` (decode only, prefill excluded) and the generated
`token_ids`. The model is named by file name only (no paths, CWE-200). Exit code 0, or a panic message and 101 when
the model cannot be loaded.

## Examples

```bash
# Basic: one model, three repeats.
cargo run --release -p nexus-runtime --example latency_lab -- ~/models/qwen2.5-0.5b-instruct-q8_0.gguf
# Common: A/B against the previous pool on the same build.
NEXUS_MATVEC_POOL=rayon cargo run --release -p nexus-runtime --example latency_lab -- MODEL 3 > rayon.json
cargo run --release -p nexus-runtime --example latency_lab -- MODEL 3 > spin.json
# Advanced: where prefill time goes at 3,000 tokens.
LAT_ONLY=prefill LAT_TOKENS=3000 NEXUS_LAYER_PROFILE=1 cargo run --release -p nexus-runtime --example latency_lab -- MODEL
# Advanced: first token after a cold start, with and without reading ahead.
LAT_COLD=1 LAT_ONLY=decode LAT_TOKENS=250 NEXUS_ORDERED_READER=0 cargo run --release -p nexus-runtime --example latency_lab -- MODEL.gguf
LAT_COLD=1 LAT_ONLY=decode LAT_TOKENS=250 NEXUS_ORDERED_READER=1 cargo run --release -p nexus-runtime --example latency_lab -- MODEL.gguf
```

## Related lab: `ternary_kernel_lab` (LC-29)

`crates/nexus-ternary-kernels/examples/ternary_kernel_lab.rs` times the shipped grouped 2-bit ternary matvec against
its previous AVX2 loop on fixed-seed data (group size 128; shapes 4864x896, 896x4864, 1000x1003) and checks the
outputs are bit-identical. No files, no network, no privileges; x86_64 with AVX2 only.

| Argument | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| 1st (positional) | integer | 200 | 5-10,000 (clamped, CWE-400) | Interleaved repetitions per kernel; the median is reported |

Output: a table (`shipped_us`, `prev_us`, `speedup`, `bit_equal`) and one JSON line. Exit code 0, or a panic if
AVX2 is missing.

```bash
cargo run --release -p nexus-ternary-kernels --example ternary_kernel_lab -- 300
```

## Related lab: `panel_kernel_lab` (BML-13)

`crates/nexus-ternary-kernels/examples/panel_kernel_lab.rs` compares the kernels behind `NEXUS_PANEL_KERNELS=1` and
`NEXUS_CPU_KERNELS=int16` ([CPU kernel modes](../features/cpu-kernel-modes.md)) with the default ones, without a model: random
weights and inputs from a fixed seed, one thread, 24 matrices of 256 KiB one after the other, with 1, 4 and 8 inputs. It
takes about a second. No files, no network, no special rights.

| Argument | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| 1st (positional) | integer | 2048 | rounded to a multiple of 256, clamped to 256..16384 (CWE-400) | Columns of each matrix |

Output: one line per weight format and number of inputs with the multiplications per nanosecond of the three kernels (best
of 12 repeats) and how far the whole-number products are off (root mean square, relative). Exit code 0; 1 when the
processor lacks AVX2, FMA or F16C; 101 with a message when the panels do not give the bits of the default kernels.

```bash
# Basic
cargo run --release -p nexus-ternary-kernels --example panel_kernel_lab
# Wide matrices, as in the feed-forward layers of large models
cargo run --release -p nexus-ternary-kernels --example panel_kernel_lab -- 8192
```

Reading it: the numbers are for one core with the weights in the third-level cache or in memory. With all cores the memory
becomes the limit sooner, so measure a real model with `latency_lab` before you decide.
