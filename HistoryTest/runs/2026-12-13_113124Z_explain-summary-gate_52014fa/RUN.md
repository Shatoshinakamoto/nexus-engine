# 2026-12-13_113124Z_explain-summary-gate_52014fa — NTI-135 plain-English summaries: held-out gate (7B local model)

- **Date (UTC) / duration:** 2026-12-13T11:31:24Z / 4760.1 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 52014fa36d66a7ce2967d3f58af02d207f7a0e19 (plus uncommitted changes) / not recorded
- **Area / components under test:** explain-summary-gate (eval test)
- **Machine:** cloud container

## What was tested and why

nexus explain --summarize on two held-out commits chosen before any output was seen (5391c739 NTI-108 prove, 8a7053be downloads/offline): file coverage, symbol coverage, independent re-check that no kept sentence names anything outside the change; accuracy graded afterwards line by line against the diff (NOTES)

## How it was run

gate.sh: nexus explain BASE..C --json --summarize --model qwen2.5-7b-instruct-q4_k_m (nexus-runtime serve, CPU, 4 cores) in a local clone; score.py

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 4760.1 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

serve the 7B with nexus-runtime on 127.0.0.1:11436, clone the repo to /tmp/nti135/clone, bash gate.sh (in projects/input)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/out/5391c739.json`: other evidence
- `artifacts/out/8a7053be.json`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/gate.sh`: test project as it was given to the test
- `projects/input/score.py`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-13_113124Z_explain-summary-gate_52014fa`
