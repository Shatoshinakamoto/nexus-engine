# 2026-12-05_203546Z_runtime_03f4022 — nexus-runtime + nexus-ternary-kernels test suites with the new default exact CPU kernels

- **Date (UTC) / duration:** 2026-12-05T20:35:46Z / 331.3 s
- **Requested by / task or thread:** thread: Brainstorm faster parallel runtime methods (RTM-5, RTM-6, RTM-7)
- **Commit / branch / PR:** 03f40226e5af5ef17e1f342452ac265cfd579e91 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Regression check after the default kernel change (fast_kernels.rs exact mode, batched Q8_0 block reuse in matvec_tensor_batch): every runtime test, including the batched-equals-single-token and golden-output tests.

## How it was run

cargo test --release -p nexus-ternary-kernels -p nexus-runtime --no-fail-fast, default NEXUS_CPU_KERNELS (exact), 4 vCPU cloud VM.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1248, failed 3, skipped 9 (tests); exit code 101; duration 331.3 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

cargo test --release -p nexus-ternary-kernels -p nexus-runtime --no-fail-fast

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_203546Z_runtime_03f4022`
