# 2026-12-02_013524Z_runtime_65319bc — nexus-runtime + nexus-ollama after merging main into the NRT-5 branch

- **Date (UTC) / duration:** 2026-12-02T01:35:24Z / 32.2 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-5)
- **Commit / branch / PR:** 65319bcb12152dfc7e15fe3837eab6acaa327aa5 (plus uncommitted changes) / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Full release suites of nexus-runtime and nexus-ollama on the merge of main (swarm relay, network training NT-09/10) into the NRT-5 vision branch.

## How it was run

cargo test --release; NEXUS_GROWTH_MIN_FREE_GIB=2 because the cloud disk has less than the default 10 GiB floor; SmolVLM real test included.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 1115, failed 4, skipped 4 (tests); exit code 101; duration 32.2 s.

## Failures and analysis

Not analysed in this record; see the logs.

## Verdict: fail

The command ended with exit code 101.

## How to reproduce

Check out commit `65319bcb1215` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_013524Z_runtime_65319bc`
