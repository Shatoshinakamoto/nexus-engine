# 2026-12-13_233701Z_basalt-wave5_0f17d7e — BSL-3 chance-binned MTP draft windows: same tokens + speed vs fixed MTP and plain

- **Date (UTC) / duration:** 2026-12-13T23:37:01Z / not recorded
- **Requested by / task or thread:** Plan Basalt speed optimizations (BSL-3)
- **Commit / branch / PR:** 0f17d7e1 / not recorded
- **Area / components under test:** basalt-wave5 (bench test)
- **Machine:** cloud container

## What was tested and why

BSL-3 (Basalt plan wave 5): NEXUS_SPEC_POLICY=chance sizes each MTP draft window from the guesses' stated chances (9 learned bins), the RTM-6 verify width costs and the measured draft time. Exactness (same tokens as plain greedy) and speed on the 4-vCPU cloud box, Qwen3.5-0.8B Q8_0 (ggml-org GGUF).

## How it was run

Release build of nexus-runtime at 0f17d7e1. CLI: nexus-runtime run --chat --json --max-tokens 400 --temp 0, prompt p2 (sieve + complexity), 3 interleaved reps of base / NEXUS_SPECULATIVE=mtp NEXUS_SPEC_DRAFT=3 (k3) / + NEXUS_SPEC_POLICY=chance (ch3) / NEXUS_SPEC_DRAFT=6 + chance (ch6) (scripts cli.sh, all2.sh in results). LCB v6 smoke first 8 problems via native serve (run.sh), temp 0, 768 tokens. Floor check (cli_floor): a temporary local build (never committed) forced drafting off in MTP mode (BSL3_NEVER) vs base. Cost trace: temporary debug print of width costs (cost_trace_debug_build.txt).

Only a written report of this run is available here: the raw logs are not in this folder.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Same tokens: CLI 12/12 runs identical 400 token ids (base, k3, ch3, ch6); LCB 8/8 identical completions for base, k3, chance (pass@1 unchanged). Speed CLI tok/s median: base 16.11, ch3 15.70 (0.97x), ch6 15.03 (0.93x), k3 12.55 (0.78x). LCB wall: base 406.2 s, chance 418.2 s (0.97x), k3 445.5 s (0.91x). Drafting rounds per 400 tokens: k3 130, chance 3-8. Measured costs: plain step 59 ms, 2-token verify 137 ms, 4-token 170 ms, one MTP guess 19 ms: drafting cannot win on this box, and the policy learns that. Development history: first version (no draft cost) ch3 12.2-13.1 tok/s; second (draft cost, width 1 measured first) 11.8-14.3; floor check MTP mode with drafting off 15.4-15.9 vs base 15.2-15.9 (no overhead) showed the loss was one wasted first guess per round, fixed by pricing the skip check at the learned mean rate (final). Lib tests 1,432 pass; vision_native 4, mpi_inject_image 5, bsl17 1 pass.

passed 1442, failed 0, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

exact and no longer slower than plain in the cloud, but the speed gain itself needs a memory-bound machine: PC check BSL-PC-5

## How to reproduce

Check out commit `0f17d7e1` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/arch/all.sh`: result file
- `results/arch/all2.sh`: result file
- `results/arch/cli.sh`: result file
- `results/arch/cli_final/base_r1.json`: result file
- `results/arch/cli_final/base_r2.json`: result file
- `results/arch/cli_final/base_r3.json`: result file
- `results/arch/cli_final/ch3_r1.json`: result file
- `results/arch/cli_final/ch3_r2.json`: result file
- `results/arch/cli_final/ch3_r3.json`: result file
- `results/arch/cli_final/ch6_r1.json`: result file
- `results/arch/cli_final/ch6_r2.json`: result file
- `results/arch/cli_final/ch6_r3.json`: result file
- `results/arch/cli_final/k3_r1.json`: result file
- `results/arch/cli_final/k3_r2.json`: result file
- `results/arch/cli_final/k3_r3.json`: result file
- `results/arch/cli_floor/fbase_r1.json`: result file
- `results/arch/cli_floor/fbase_r2.json`: result file
- `results/arch/cli_floor/fbase_r3.json`: result file
- `results/arch/cli_floor/never_r1.json`: result file
- `results/arch/cli_floor/never_r2.json`: result file
- `results/arch/cli_floor/never_r3.json`: result file
- `results/arch/cli_floor/recur_r1.json`: result file
- `results/arch/cli_floor/recur_r2.json`: result file
- `results/arch/cli_floor/recur_r3.json`: result file
- `results/arch/cost_trace_debug_build.txt`: result file
- `results/arch/floor.sh`: result file
- `results/arch/lcb/bsl3-q35-base.jsonl`: result file
- `results/arch/lcb/bsl3-q35-chance.jsonl`: result file
- `results/arch/lcb/bsl3-q35-chance2.jsonl`: result file
- `results/arch/lcb/bsl3-q35-k3.jsonl`: result file
- `results/arch/matrix_final.txt`: result file
- `results/arch/matrix_round2.txt`: result file
- `results/arch/run.sh`: result file
- `results/arch/tests.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 5 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_233701Z_basalt-wave5_0f17d7e`
