# 2026-12-13_034831Z_nti44-porting-eval_764890e — NTI-44 7B + compiler feedback (agent --check cargo check --offline)

- **Date (UTC) / duration:** 2026-12-13T03:48:31Z / not recorded
- **Requested by / task or thread:** NTI-44
- **Commit / branch / PR:** 764890e6 / not recorded
- **Area / components under test:** nti44-porting-eval (eval test)
- **Machine:** cloud container

## What was tested and why

Does sending compiler errors back to the model (fixed sandboxed check) improve pass@1? Also found and fixed the sandbox hiding ~/.rustup.

## How it was run

same as the 7B run plus --agent-check '["cargo","check","--offline"]'; port timeout 2400 s (py/ts/go) then 1500 s (cpp, mandelbrot); php and rb not run (time). One mandelbrot attempt dropped as infra failure (runtime still loading after an OOM restart), see NOTES.txt.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

2/5 run: go 37/37 at 2.34x (was no build), mandelbrot 53/53 at 1.00x; py builds 16/33; cpp builds 0/38; ts timed out. Without feedback the same 5 apps: 1/5.

passed 2, failed 3, skipped 2.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: partial

No reason recorded.

## How to reproduce

see docs/features/fast-anything.md section 12

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/7b-check.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/7b-check/NOTES.txt`: result file
- `results/7b-check/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/7b-check/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/TASK.md`: result file
- `results/7b-check/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/agent.log`: result file
- `results/7b-check/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/7b-check/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/src/port.rs`: result file
- `results/7b-check/apps/fuzzy-dedupe-go/main.findDuplicates/Cargo.toml`: result file
- `results/7b-check/apps/fuzzy-dedupe-go/main.findDuplicates/TASK.md`: result file
- `results/7b-check/apps/fuzzy-dedupe-go/main.findDuplicates/agent.log`: result file
- `results/7b-check/apps/fuzzy-dedupe-go/main.findDuplicates/src/lib.rs`: result file
- `results/7b-check/apps/fuzzy-dedupe-go/main.findDuplicates/src/port.rs`: result file
- `results/7b-check/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/Cargo.toml`: result file
- `results/7b-check/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/TASK.md`: result file
- `results/7b-check/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/agent.log`: result file
- `results/7b-check/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/src/lib.rs`: result file
- `results/7b-check/apps/fuzzy-dedupe/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/7b-check/apps/fuzzy-dedupe/fuzzy.find_duplicates/TASK.md`: result file
- `results/7b-check/apps/fuzzy-dedupe/fuzzy.find_duplicates/agent.log`: result file
- `results/7b-check/apps/fuzzy-dedupe/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/7b-check/apps/mandelbrot-c/mandelbrot.mandelbrot/Cargo.toml`: result file
- `results/7b-check/apps/mandelbrot-c/mandelbrot.mandelbrot/TASK.md`: result file
- `results/7b-check/apps/mandelbrot-c/mandelbrot.mandelbrot/agent.log`: result file
- `results/7b-check/apps/mandelbrot-c/mandelbrot.mandelbrot/src/lib.rs`: result file
- `results/7b-check/apps/mandelbrot-c/mandelbrot.mandelbrot/src/port.rs`: result file
- `results/7b-check/results.jsonl`: result file
- `results/7b-check/summary.json`: result file
- `results/7b-check/summary.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_034831Z_nti44-porting-eval_764890e`
