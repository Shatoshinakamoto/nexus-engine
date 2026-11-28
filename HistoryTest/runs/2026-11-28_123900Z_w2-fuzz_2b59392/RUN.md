# 2026-11-28_123900Z_w2-fuzz_2b59392 — W2 fuzz budget: 9 nexus-detect targets, 90 s each

- **Date (UTC) / duration:** 2026-11-28T12:39:00Z / 2000.0 s
- **Requested by / task or thread:** W2-formats-thread
- **Commit / branch / PR:** 2b593928d8552c15cc2b54c3ee4a73b4632256a1 / not recorded
- **Area / components under test:** w2-fuzz (scan test)
- **Machine:** cloud container

## What was tested and why

cargo-fuzz (libFuzzer + ASan, nightly) on every target with the committed corpus

## How it was run

cargo +nightly fuzz run <target> -- -max_total_time=90 -rss_limit_mb=2048 -timeout=10; two targets were re-run after fixes

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

First round: fuzz_gguf_header, fuzz_gguf_tensors, fuzz_onnx, fuzz_piper_json, fuzz_registry_json, fuzz_safetensors_header, fuzz_sniff clean. fuzz_ecosystem_json did not compile (TaskRoles renamed TaskRoleTable). fuzz_folders crashed in 2 s of fuzzing (RRB-W2-03, slice panic on an empty config.json key). After the fixes both re-ran clean (*.rerun.log). The crash input is committed as a corpus seed.

passed not counted, failed not counted, skipped not counted; duration 2000.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

cd fuzz && cargo +nightly fuzz run fuzz_folders -- -max_total_time=90

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/keep/fuzz_ecosystem_json.log`: log of the run
- `logs/keep/fuzz_ecosystem_json.rerun.log`: log of the run
- `logs/keep/fuzz_folders.log`: log of the run
- `logs/keep/fuzz_folders.rerun.log`: log of the run
- `logs/keep/fuzz_gguf_header.log`: log of the run
- `logs/keep/fuzz_gguf_tensors.log`: log of the run
- `logs/keep/fuzz_onnx.log`: log of the run
- `logs/keep/fuzz_piper_json.log`: log of the run
- `logs/keep/fuzz_registry_json.log`: log of the run
- `logs/keep/fuzz_safetensors_header.log`: log of the run
- `logs/keep/fuzz_sniff.log`: log of the run
- `logs/keep/summary.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_123900Z_w2-fuzz_2b59392`
