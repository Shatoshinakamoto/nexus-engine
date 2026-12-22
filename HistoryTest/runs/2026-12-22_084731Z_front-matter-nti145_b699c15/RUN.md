# 2026-12-22_084731Z_front-matter-nti145_b699c15 — NTI-145 front-matter gate on NEW held-out set 4 (48 docs, Qwen2.5-7B)

- **Date (UTC) / duration:** 2026-12-22T08:47:31Z / 2157.6 s
- **Requested by / task or thread:** NTI-145 thread
- **Commit / branch / PR:** b699c1572112c8dd2475614bac2cff136656579c / not recorded
- **Area / components under test:** front-matter-nti145 (eval test)
- **Machine:** cloud container

## What was tested and why

Front-matter accuracy, with authors as the target, judged once on held-out set 4 (committed in 29c00204 before any NTI-145 code). Also seconds per document, runtime CPU time and peak memory.

## How it was run

nexus-docconv --front-matter through scripts/research/nti105_front_matter_gate.py --set 4 against a loopback nexus-runtime (Q4_K_M, 4 CPU cores, model loaded and warmed by one 30-token request first).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 1; duration 2157.6 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 1.

## How to reproduce

python3 -I scripts/research/nti105_front_matter_gate.py --docconv target/release/nexus-docconv --model qwen2.5-7b-instruct-q4_k_m --endpoint http://127.0.0.1:11561 --set 4 --runtime-pid PID --work DIR/work --out DIR/report.json

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/report.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-22_084731Z_front-matter-nti145_b699c15`
