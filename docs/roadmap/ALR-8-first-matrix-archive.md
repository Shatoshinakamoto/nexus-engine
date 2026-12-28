# ALR-8 First Cross-Engine Matrix Run Archive

Roadmap: [`ALTERNATIVE-RUNTIMES-PLAN.md`](ALTERNATIVE-RUNTIMES-PLAN.md) — item `ALR-8`
(benchmark across engines). This document is the archived evidence for the open
acceptance item: *first matrix run against a live engine endpoint + archive*.

## 1. What was run

| Field | Value |
|---|---|
| Date (UTC) | 2026-12-27 |
| Host | Windows 11 Pro, AMD Ryzen 9 5900X (12 cores / 24 threads), CPU only (no CUDA GPU on this machine) |
| Repo / branch | `nexus-engine` @ `feat/fqk43-registry-discovery` (6458b3c26 at start of session) |
| Harness | `scripts/alr8_cross_engine_bench.py` (matrix mode, `--metrics-out`) |
| Endpoints | Two **live** loopback engines, both real inference paths (no stub) |
| Matrix spec | [`benchmarks/alr8-archives/2026-12-27/matrix-spec.json`](../../benchmarks/alr8-archives/2026-12-27/matrix-spec.json) |
| Combined results | [`benchmarks/alr8-archives/2026-12-27/matrix.json`](../../benchmarks/alr8-archives/2026-12-27/matrix.json) |
| Bench-metrics file | [`benchmarks/alr8-archives/2026-12-27/metrics.json`](../../benchmarks/alr8-archives/2026-12-27/metrics.json) (schema `nexus-bench-metrics/1`, harness `alr8-matrix`, `bench_metrics.py`-compatible) |

Command:

```sh
python scripts/alr8_cross_engine_bench.py \
  --matrix benchmarks/alr8-archives/2026-12-27/matrix-spec.json \
  --token-env ALR8_PYREF_TOKEN --timeout 120 \
  --out benchmarks/alr8-archives/2026-12-27/matrix.json \
  --metrics-out benchmarks/alr8-archives/2026-12-27/metrics.json
```

## 2. Matrix cells

| # | Engine | ALR-D7 label | Model | Format | Device | Prompts OK | Median latency | Notes |
|---|---|---|---|---|---|---|---|---|
| 1 | `nexus-python-ref` (ALR-5 reference engine, `engines/python/server.py`, torch 2.15.0+cpu / transformers 5.24.1) | alternative | Qwen/Qwen2.5-0.5B | safetensors | cpu | 3/3 | 3327.35 ms | Real HF-causal-LM inference via chat template; greedy decode |
| 2 | `ollama` (host Ollama service, `127.0.0.1:11434`, `/v1/chat/completions`) | native | `hf.co/mradermacher/Clairvoyance-2b-GGUF:Clairvoyance-2b.Q8_0.gguf` | gguf Q8_0 | cpu | 3/3 | 368.74 ms | Live host service, OpenAI-compatible route |

`all_ok: true`, harness exit code 0. Both cells are live endpoints; neither was stubbed.

## 3. Prompts (identical across engines)

The three deterministic prompts built into `alr8_cross_engine_bench.py` (`PROMPTS`),
each sent as a single user message with `max_tokens: 64`, `stream: false`:

1. "Summarize the role of SHA-256 Merkle roots in chunked model partitions in one sentence."
2. "Explain why random reads should avoid spinning HDDs in two short bullet points."
3. "Write a single-line Rust function signature for checking a byte slice length."

Latency per prompt (ms):

| Engine | P1 | P2 | P3 | Median | Approx tokens total |
|---|---|---|---|---|---|
| nexus-python-ref (alt, cpu) | 1640.718 | 3519.523 | 3327.351 | 3327.351 | 115 |
| ollama (native, cpu) | 402.910 | 368.736 | 364.498 | 368.736 | 3 |

Notes on fairness (ALR-8 caveat): the two engines ran **different models** (Qwen2.5-0.5B
safetensors fp32 CPU vs Clairvoyance-2b GGUF Q8_0), so the latency numbers are not a
like-for-like model comparison — they demonstrate the harness and the archive path on
real endpoints. A model-matched comparison remains open (§5). The Ollama cell's low
approx-token count is a quirk of its `reasoning`-model output being mostly captured in
a separate `reasoning` field, which the harness does not count; the prompts all
returned HTTP 200 with valid choices.

## 4. Security controls in effect during the run

- `assert_loopback` (CWE-918): both endpoints are `127.0.0.1`; the harness refuses
  any non-loopback spec.
- Bearer token to the Python engine came from env var `ALR8_PYREF_TOKEN`
  (`--token-env`, never on the CLI); the engine binds `127.0.0.1` only (ALR-SR-1).
- Response size capped at 256 KiB per request, timeout 120 s (CWE-400).
- Token for this run was a throwaway session value; it is not recorded in this archive
  (CWE-798/CWE-532).

## 5. What this closes, and what stays open

Closes the ALR-8 open item: *a real matrix run against live engine endpoints, results
written via `--metrics-out` and archived*. The first matrix is smaller than the
roadmap's eventual ambition, and the gap is recorded here rather than hidden:

- **CPU only** — this machine has no working GPU driver, so the "one GPU" column of
  the roadmap's first-matrix goal could not be run. The matrix format (`engine ×
  model_format × device`) already carries `device` per cell, so a GPU cell slots in
  without harness changes.
- **Two engines, different models** — the native-vs-alternative labels (ALR-D7) and
  the native (Ollama) vs alternative (Python reference engine) axis are live; a
  model-matched native-runtime vs Python-engine cell is the natural next run.
- **Archive ingestion** — `metrics.json` is `bench_metrics.py`-compatible (`nexus-bench-metrics/1`),
  so it can be fed into the sibling thread's `HistoryTest/benchmarks/` archive with
  `bench_archive.py add` (see `docs/commands/bench_archive.md` for flags). That step needs a
  recorded run id, which this run did not create (the bench harness runs outside
  `history_test.py`); recorded as a follow-up for the archive-owning thread.

## 6. Reproducing

```sh
# Terminal 1 — start the ALR-5 reference engine (loopback, CPU, cached HF models)
cd <repo>
NEXUS_ENGINE_PORT=18091 NEXUS_ENGINE_TOKEN=<token> NEXUS_ENGINE_DEVICE=cpu \
  python engines/python/server.py

# Terminal 2 — run the matrix (Ollama must be running on 127.0.0.1:11434)
export ALR8_PYREF_TOKEN=<token>
python scripts/alr8_cross_engine_bench.py \
  --matrix benchmarks/alr8-archives/2026-12-27/matrix-spec.json \
  --token-env ALR8_PYREF_TOKEN --timeout 120 \
  --out /tmp/matrix.json --metrics-out /tmp/metrics.json
```
