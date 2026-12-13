# 2026-12-13_034831Z_nti44-porting-eval_b8a8bbf — NTI-44 Qwen2.5-Coder 7B Q4_K_M as porting agent (pass@1)

- **Date (UTC) / duration:** 2026-12-13T03:48:31Z / not recorded
- **Requested by / task or thread:** NTI-44
- **Commit / branch / PR:** b8a8bbf4 / not recorded
- **Area / components under test:** nti44-porting-eval (eval test)
- **Machine:** cloud container

## What was tested and why

Real local model as fast-anything's porting agent, LiveCodeBench-style pass@1 = fast-anything verify passes.

## How it was run

native nexus-runtime serve on 127.0.0.1 (CPU 4 cores); nexus --mode auto-edit --no-save -; --attempts 1; 7 apps. Interrupted twice by container resets (23:27Z, 00:45Z); apps already finished were kept, the rest re-run from scratch (run_models2.sh).

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

pass@1 1/7: mandelbrot-c 53/53 at 1.04x; rb built but 4/37; 5 ports did not build (agent cannot run commands, so it never saw compiler errors)

passed 1, failed 6, skipped not counted.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

No reason recorded.

## How to reproduce

see docs/features/fast-anything.md section 12

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/qwen2.5-coder-7b-instruct-q4_k_m.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/TASK.md`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/agent.log`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/src/port.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-go/main.findDuplicates/Cargo.toml`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-go/main.findDuplicates/TASK.md`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-go/main.findDuplicates/agent.log`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-go/main.findDuplicates/src/lib.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-go/main.findDuplicates/src/port.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/Cargo.toml`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/TASK.md`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/agent.log`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/src/lib.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/src/port.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/TASK.md`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/agent.log`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/src/port.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/Cargo.toml`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/TASK.md`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/agent.log`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/src/lib.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe/fuzzy.find_duplicates/TASK.md`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe/fuzzy.find_duplicates/agent.log`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/fuzzy-dedupe/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/mandelbrot-c/mandelbrot.mandelbrot/Cargo.toml`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/mandelbrot-c/mandelbrot.mandelbrot/TASK.md`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/mandelbrot-c/mandelbrot.mandelbrot/agent.log`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/mandelbrot-c/mandelbrot.mandelbrot/src/lib.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/apps/mandelbrot-c/mandelbrot.mandelbrot/src/port.rs`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/results.jsonl`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/summary.json`: result file
- `results/qwen2.5-coder-7b-instruct-q4_k_m/summary.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_034831Z_nti44-porting-eval_b8a8bbf`
