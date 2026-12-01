# Command reference: Rubik's Cube benchmark matrix

`benchmarks/cube_bench_report.sh` runs the RCR-14 benchmark matrix on one model and prints one JSON line per run,
then an `auto_tune` line with the fastest slice count. It reads a local model file only: no network, no
privileges (run as a normal user), nothing written except to stdout.

## Synopsis

```bash
cargo build --release -p nexus-runtime --example serve_bench --example cube_bench
benchmarks/cube_bench_report.sh MODEL [TOKENS]
```

| Argument | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `MODEL` | path | required | `.nexus` file, or a GGUF / safetensors file the runtime loads directly | the model to measure |
| `TOKENS` | integer | `64` | 1..=1024 | tokens per request on the served path |

The binaries it calls can also be run alone:

- `serve_bench MODEL SESSIONS TOKENS [INJECT_AT]`: SESSIONS 1..=64, TOKENS 1..=1024, INJECT_AT 0..=512 (default 8;
  0 turns the per-request injection and undo off).
- `cube_bench MODEL serial|whole|pipeline SESSIONS TOKENS [SLICES]`: SESSIONS 1..=64, TOKENS 1..=512.

## Environment

| Variable | Effect |
|---|---|
| `NEXUS_MATVEC_THREADS` | threads inside one matrix-vector product; the script sets `1` for pipeline runs (one thread per slice) |

## Output

`serve_bench`: `tokens_per_second`, `tokens_per_second_per_gb`, `ttft_ms_p50/p95`, `itl_ms_p50/p95`,
`inject_ms_p50/p95`, `undo_ms_p50/p95`, `kv_pages_peak`, `kv_fragmentation_avg_permille` and the scheduler's
`batching` counters. `cube_bench`: `tokens_per_second` and `ids_sha256` (equal in every mode when the modes agree).
Last line: `{"auto_tune":{"sessions":8,"best_slices":N,"tokens_per_second":X}}`. Serving always uses the whole
pass today; `best_slices` above 1 is a finding, not a setting.

Exit code: non-zero if a benchmark fails (for example a model that fails its integrity check).

## Security

Arguments are validated by the binaries (CWE-20, CWE-400); the script quotes every variable and compares numbers
with `awk` variables, never by building code from output (CWE-78, CWE-94). Models are verified at load like any
other.

## Examples

```bash
benchmarks/cube_bench_report.sh ./models/qwen2.5-0.5b-q8.nexus            # full matrix, 64 tokens
benchmarks/cube_bench_report.sh ./models/granite-moe.gguf 32              # direct GGUF load, shorter requests
./target/release/examples/serve_bench ./models/m.nexus 8 128 0            # served path only, no injection
```

Report of the first runs: [`reports/20261201-rubiks-cube-benchmarks.md`](../reports/20261201-rubiks-cube-benchmarks.md).
