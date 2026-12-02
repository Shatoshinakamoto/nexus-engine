# 2026-12-02_022222Z_runtime_bbe0795 — nexus-runtime lib + lora_dp after merging main into the NRT-8 branch

- **Date (UTC) / duration:** 2026-12-02T02:22:22Z / 18.5 s
- **Requested by / task or thread:** Build full native NEXUS runtime (NRT-8)
- **Commit / branch / PR:** bbe0795c16b657043f69f4e08efadea1d578e3a0 / not recorded
- **Area / components under test:** runtime (unit test)
- **Machine:** cloud container

## What was tested and why

Library unit tests of nexus-runtime and nexus-ollama, and the new lora_dp tests from main, on the merge of main (LoRA differential privacy) into the NRT-8 audio branch.

## How it was run

cargo test --release --lib for both crates plus --test lora_dp; NEXUS_GROWTH_MIN_FREE_GIB=1 (cloud disk about 5 GB free).

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 953, failed 0, skipped 3 (tests); exit code 0; duration 18.5 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `bbe0795c16b6` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-02_022222Z_runtime_bbe0795`
