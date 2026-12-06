# `latency_lab` (test tooling): measure tokeniser, prefill, decode, sampler and pool-dispatch latency

Part of the [latency plan](../roadmap/LATENCY-PLAN.md) (`LAT-0`). A Cargo example in
`crates/nexus-runtime/examples/latency_lab.rs`; nothing in the runtime, server or desktop calls it, and deleting that one
file removes it.

## Synopsis

```text
cargo run --release -p nexus-runtime --example latency_lab -- MODEL [REPS]
LAT_ONLY=prefill [LAT_TOKENS=N] cargo run --release -p nexus-runtime --example latency_lab -- MODEL
LAT_ONLY=pool cargo run --release -p nexus-runtime --example latency_lab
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
| `LAT_ONLY` | unset, `prefill`, `pool` | `prefill`: one prefill and the layer profile only. `pool`: dispatch cost of four empty tasks on the matvec pool, after gaps of 0, 20 and 200 µs. |
| `LAT_TOKENS` | integer, default 1536, clamped 16..4096 | Prompt length for `LAT_ONLY=prefill`. |
| `NEXUS_LAYER_PROFILE` | `1` | Prints `attention_s`, `attention_kernel_s` and the other layer totals to stderr. |
| `NEXUS_MATVEC_POOL`, `NEXUS_PARALLEL_ATTENTION`, `NEXUS_CPU_KERNELS`, `NEXUS_POOL_SPIN_US`, `NEXUS_MATVEC_SHARDS_PER_THREAD`, `NEXUS_MATVEC_THREADS`, `NEXUS_BATCHED_FORWARD` | see [latency fast paths](../features/latency-fast-paths.md) and [environment variables](../configuration/environment-variables.md) | Select the paths to compare. `NEXUS_BATCHED_FORWARD=0` with `LAT_ONLY=prefill` measures the token-by-token prefill that hybrid and very large models take. |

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
```
