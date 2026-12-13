# 2026-12-13_034826Z_nti44-porting-eval_b8a8bbf — NTI-44 reference ceiling (MOCK agent pastes upstream ports)

- **Date (UTC) / duration:** 2026-12-13T03:48:26Z / not recorded
- **Requested by / task or thread:** NTI-44
- **Commit / branch / PR:** b8a8bbf4 / not recorded
- **Area / components under test:** nti44-porting-eval (eval test)
- **Machine:** cloud container

## What was tested and why

Ceiling and plumbing check for the NTI-44 porting eval: upstream's hand-written reference ports pasted by a MOCK model through nexus -.

## How it was run

python3 -I scripts/research/nti44_porting_eval.py --agent reference --apps all (13 apps; Java/Kotlin need Java 22+, C#/R/PowerShell toolchains missing)

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

pass@1 7/7 cloud-runnable apps (MOCK, not a model result); 3 scan-failed (Java 21), 3 skipped (no toolchain)

passed 7, failed not counted, skipped 6.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

see docs/features/fast-anything.md section 12

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/reference.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/reference/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/reference/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/TASK.md`: result file
- `results/reference/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/agent.log`: result file
- `results/reference/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/reference/apps/fuzzy-dedupe-cpp/fuzzy.find_duplicates/src/port.rs`: result file
- `results/reference/apps/fuzzy-dedupe-go/main.findDuplicates/Cargo.toml`: result file
- `results/reference/apps/fuzzy-dedupe-go/main.findDuplicates/TASK.md`: result file
- `results/reference/apps/fuzzy-dedupe-go/main.findDuplicates/agent.log`: result file
- `results/reference/apps/fuzzy-dedupe-go/main.findDuplicates/src/lib.rs`: result file
- `results/reference/apps/fuzzy-dedupe-go/main.findDuplicates/src/port.rs`: result file
- `results/reference/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/Cargo.toml`: result file
- `results/reference/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/TASK.md`: result file
- `results/reference/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/agent.log`: result file
- `results/reference/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/src/lib.rs`: result file
- `results/reference/apps/fuzzy-dedupe-php/fuzzy.Fuzzy.findDuplicates/src/port.rs`: result file
- `results/reference/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/reference/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/TASK.md`: result file
- `results/reference/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/agent.log`: result file
- `results/reference/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/reference/apps/fuzzy-dedupe-rb/fuzzy.find_duplicates/src/port.rs`: result file
- `results/reference/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/Cargo.toml`: result file
- `results/reference/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/TASK.md`: result file
- `results/reference/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/agent.log`: result file
- `results/reference/apps/fuzzy-dedupe-ts/fuzzy.findDuplicates/src/lib.rs`: result file
- `results/reference/apps/fuzzy-dedupe/fuzzy.find_duplicates/Cargo.toml`: result file
- `results/reference/apps/fuzzy-dedupe/fuzzy.find_duplicates/TASK.md`: result file
- `results/reference/apps/fuzzy-dedupe/fuzzy.find_duplicates/agent.log`: result file
- `results/reference/apps/fuzzy-dedupe/fuzzy.find_duplicates/src/lib.rs`: result file
- `results/reference/apps/mandelbrot-c/mandelbrot.mandelbrot/Cargo.toml`: result file
- `results/reference/apps/mandelbrot-c/mandelbrot.mandelbrot/TASK.md`: result file
- `results/reference/apps/mandelbrot-c/mandelbrot.mandelbrot/agent.log`: result file
- `results/reference/apps/mandelbrot-c/mandelbrot.mandelbrot/src/lib.rs`: result file
- `results/reference/apps/mandelbrot-c/mandelbrot.mandelbrot/src/port.rs`: result file
- `results/reference/results.jsonl`: result file
- `results/reference/summary.json`: result file
- `results/reference/summary.md`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_034826Z_nti44-porting-eval_b8a8bbf`
