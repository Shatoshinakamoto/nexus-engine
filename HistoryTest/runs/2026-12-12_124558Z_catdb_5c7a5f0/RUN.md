# 2026-12-12_124558Z_catdb_5c7a5f0 — LRN-7 final: all catdb tests + real lessons summarized by Qwen2.5-Coder-1.5B and Qwen2.5-0.5B on the native NEXUS runtim

- **Date (UTC) / duration:** 2026-12-12T12:45:58Z / 243.2 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5c7a5f09f3a5aaf2d27241dfd35b6afee2e3ece9 / not recorded
- **Area / components under test:** catdb (eval test)
- **Machine:** cloud container

## What was tested and why

cargo test -p nexus-catdb, then lessons summarize on real HistoryTest lessons with two real local models; counts and side-by-side

## How it was run

nexus-runtime serve (release, CPU) on 127.0.0.1:11499 with the two Q8 GGUFs; bash /tmp/lrn7run.sh

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 56, failed 0, skipped 0 (tests); exit code 0; duration 243.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

python3 -I scripts/real/fetch_models.py fetch qwen2.5-0.5b-instruct-gguf qwen2.5-coder-1.5b-instruct-gguf; nexus-runtime serve --models-dir <dir with hard links> --port 11499; bash lrn7run.sh

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_124558Z_catdb_5c7a5f0`
