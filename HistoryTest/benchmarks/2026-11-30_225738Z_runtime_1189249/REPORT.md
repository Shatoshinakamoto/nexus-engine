# 2026-11-30_225738Z_runtime_1189249 - Direct model loading, real models: Qwen 2.5 0.5B Q4_K_M and Q8_0 (Ollama store), SmolLM2 135M BF16 safetensors, plain GG

- **Category:** disk-throughput
- **Date (UTC):** 2026-11-30T22:57:38Z
- **Machine:** cloud container
- **Commit / branch:** 1189249919077939616febd4a18964429e675e71 / claude/project-thread-zg5fjf
- **Verdict of the source run:** pass
- **Source run (full record):** [2026-11-30_225738Z_runtime_1189249](../../runs/2026-11-30_225738Z_runtime_1189249/RUN.md)
- **Entry made:** 2026-12-02T06:29:41Z by `scripts/bench_archive.py backfill`

## Summary in plain words

passed not counted, failed not counted, skipped not counted; exit code 0; duration 40.6 s.

## What was measured and why

NFL-1 real run (native, in-process, no Ollama or llama.cpp process, no .nxm conversion). Three fixed questions per model (capital of France, 12 x 12, largest planet), greedy. Qwen 2.5 0.5B from the Ollama registry: the default tag (Q4_K_M, transcoded to Q8_0 in RAM) and the Q8_0 tag (every tensor zero-copy), both through an Ollama store layout with their own template; SmolLM2-135M-Instruct BF16 safetensors from Hugging Face (transcoded); the Q8_0 GGUF as a plain file, compared with the same file converted to .nexus (q8_0); then the HTTP server: /api/tags lists direct models, /api/chat answers by name, traversal name and unknown settings key refused, turning the setting off removes them.

## Setup

release build; models fetched from registry.ollama.ai (sha256 checked against the manifest) and huggingface.co; scripts in artifacts/ (real_run.sh, server_run.sh), run with NFL_MODELS pointing at the model folder

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

### Environment

- **Machine:** cloud container
- **OS:** Linux 6.18.44-fc-v880 (x86_64)
- **CPU cores:** 4
- **RAM:** 15.7 GB
- **Python (recorder):** 3.13.18
- **models:** qwen2.5:0.5b sha256:c5396e06af29 (Q4_K_M), qwen2.5:0.5b-instruct-q8_0 sha256:4829649671bf, HuggingFaceTB/SmolLM2-135M-Instruct model.safetensors

### Commands

```
# run in repository folder `.`, as an argument list (no shell)
bash -c bash /tmp/claude-0/-home-user/9929f208-0596-5f0e-83f2-6c97a05d9370/scratchpad/nfl/art/real_run.sh && bash /tmp/claude-0/-home-user/9929f208-0596-5f0e-83f2-6c97a05d9370/scratchpad/nfl/art/server_run.sh
```

## Key measurements

Found automatically in the run's text and result files (`metrics.json` holds the same rows). Read each number with its context: a row is a measurement the run reported, not a verified claim.

| Metric | Value | Unit | Where | Context |
|---|---|---|---|---|
| ttft_ms | 830.1 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=1 ttft_ms=830.08 tok/s=1.11 active_ratio=1.000 kv_bytes=1032192 ssm_bytes=0 simd=avx2 |
| tok_per_s | 1.11 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=1 ttft_ms=830.08 tok/s=1.11 active_ratio=1.000 kv_bytes=1032192 ssm_bytes=0 simd=avx2 |
| ttft_ms | 834.4 |  | logs/output.log | [nexus-runtime] prompt_tokens=45 generated_tokens=3 ttft_ms=834.37 tok/s=2.83 active_ratio=1.000 kv_bytes=1179648 ssm_bytes=0 simd=avx2 |
| tok_per_s | 2.83 |  | logs/output.log | [nexus-runtime] prompt_tokens=45 generated_tokens=3 ttft_ms=834.37 tok/s=2.83 active_ratio=1.000 kv_bytes=1179648 ssm_bytes=0 simd=avx2 |
| ttft_ms | 798.1 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=2 ttft_ms=798.07 tok/s=2.12 active_ratio=1.000 kv_bytes=1056768 ssm_bytes=0 simd=avx2 |
| tok_per_s | 2.12 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=2 ttft_ms=798.07 tok/s=2.12 active_ratio=1.000 kv_bytes=1056768 ssm_bytes=0 simd=avx2 |
| ttft_ms | 793.1 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=1 ttft_ms=793.09 tok/s=1.15 active_ratio=1.000 kv_bytes=1032192 ssm_bytes=0 simd=avx2 |
| tok_per_s | 1.15 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=1 ttft_ms=793.09 tok/s=1.15 active_ratio=1.000 kv_bytes=1032192 ssm_bytes=0 simd=avx2 |
| ttft_ms | 910.4 |  | logs/output.log | [nexus-runtime] prompt_tokens=45 generated_tokens=3 ttft_ms=910.36 tok/s=2.65 active_ratio=1.000 kv_bytes=1179648 ssm_bytes=0 simd=avx2 |
| tok_per_s | 2.65 |  | logs/output.log | [nexus-runtime] prompt_tokens=45 generated_tokens=3 ttft_ms=910.36 tok/s=2.65 active_ratio=1.000 kv_bytes=1179648 ssm_bytes=0 simd=avx2 |
| ttft_ms | 764.3 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=2 ttft_ms=764.30 tok/s=2.22 active_ratio=1.000 kv_bytes=1056768 ssm_bytes=0 simd=avx2 |
| tok_per_s | 2.22 |  | logs/output.log | [nexus-runtime] prompt_tokens=41 generated_tokens=2 ttft_ms=764.30 tok/s=2.22 active_ratio=1.000 kv_bytes=1056768 ssm_bytes=0 simd=avx2 |
| ttft_ms | 475.6 |  | logs/output.log | [nexus-runtime] prompt_tokens=42 generated_tokens=7 ttft_ms=475.57 tok/s=9.39 active_ratio=1.000 kv_bytes=2257920 ssm_bytes=0 simd=avx2 |
| tok_per_s | 9.39 |  | logs/output.log | [nexus-runtime] prompt_tokens=42 generated_tokens=7 ttft_ms=475.57 tok/s=9.39 active_ratio=1.000 kv_bytes=2257920 ssm_bytes=0 simd=avx2 |
| ttft_ms | 455.9 |  | logs/output.log | [nexus-runtime] prompt_tokens=46 generated_tokens=12 ttft_ms=455.86 tok/s=12.67 active_ratio=1.000 kv_bytes=2672640 ssm_bytes=0 simd=avx2 |
| tok_per_s | 12.7 |  | logs/output.log | [nexus-runtime] prompt_tokens=46 generated_tokens=12 ttft_ms=455.86 tok/s=12.67 active_ratio=1.000 kv_bytes=2672640 ssm_bytes=0 simd=avx2 |
| ttft_ms | 433.1 |  | logs/output.log | [nexus-runtime] prompt_tokens=42 generated_tokens=10 ttft_ms=433.13 tok/s=11.74 active_ratio=1.000 kv_bytes=2396160 ssm_bytes=0 simd=avx2 |
| tok_per_s | 11.7 |  | logs/output.log | [nexus-runtime] prompt_tokens=42 generated_tokens=10 ttft_ms=433.13 tok/s=11.74 active_ratio=1.000 kv_bytes=2396160 ssm_bytes=0 simd=avx2 |
| ttft_ms | 159.2 |  | logs/output.log | [nexus-runtime] prompt_tokens=5 generated_tokens=8 ttft_ms=159.18 tok/s=10.61 active_ratio=1.000 kv_bytes=294912 ssm_bytes=0 simd=avx2 |
| tok_per_s | 10.6 |  | logs/output.log | [nexus-runtime] prompt_tokens=5 generated_tokens=8 ttft_ms=159.18 tok/s=10.61 active_ratio=1.000 kv_bytes=294912 ssm_bytes=0 simd=avx2 |
| ttft_ms | 174.4 |  | logs/output.log | [nexus-runtime] prompt_tokens=5 generated_tokens=8 ttft_ms=174.39 tok/s=11.43 active_ratio=1.000 kv_bytes=294912 ssm_bytes=0 simd=avx2 |
| tok_per_s | 11.4 |  | logs/output.log | [nexus-runtime] prompt_tokens=5 generated_tokens=8 ttft_ms=174.39 tok/s=11.43 active_ratio=1.000 kv_bytes=294912 ssm_bytes=0 simd=avx2 |

## Efficiency review

Questions to answer when this benchmark is reviewed for improvements. Fill in dated answers in `NOTES.md`; never rewrite this report.

- **Energy:** not measured in this run (no wall-power or RAPL reading). Planned: opt-in diagnostics, docs/roadmap/STORAGE-AND-DIAGNOSTICS-PLAN.md (DIAG-3).
- **Token speed / output speed:** which step bounds it here (compute, memory bandwidth, disk reads, threads)? Compare with the newest entry of the same category in `INDEX.md`.
- **Disk:** did the model fit in RAM, or were weights re-read from disk per token or per sweep? Sustained reads heat NVMe drives and wear HDD heads (see docs/features/drive-safeguards.md).
- **Memory:** peak RAM against the budget; any paging to the system drive?
- **Reproducibility:** same commit, same model file hash, same machine class?

## Failures and caveats

None recorded.

## Raw data

`raw.zip` (compressed; extract with any ZIP tool, member names are relative and checked):

| Member | Bytes | SHA-256 |
|---|---|---|
| `run/NOTES.md` | 791 | `39997a776b9831fc` |
| `run/RUN.md` | 2525 | `cdfd9303eede28da` |
| `run/artifacts/real_run.sh` | 1908 | `6d5d94b5cfffad21` |
| `run/artifacts/server_run.sh` | 2197 | `debc3bd4b83009ee` |
| `run/command.txt` | 272 | `670f8e6e5ca23996` |
| `run/environment.md` | 355 | `5bec1238f2062026` |
| `run/logs/output.log` | 4864 | `fca6fd20f9e0011c` |
| `run/results/summary.txt` | 288 | `c499bc68e7e2d72d` |

## How to reproduce

Check out commit `118924991907` and run the commands in `command.txt` in an environment like the one in `environment.md`.

Check this entry: `python3 scripts/bench_archive.py verify 2026-11-30_225738Z_runtime_1189249`
