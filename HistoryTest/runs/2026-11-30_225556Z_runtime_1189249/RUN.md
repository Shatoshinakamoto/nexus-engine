# 2026-11-30_225556Z_runtime_1189249 — Direct model loading: nexus-ollama tests, runtime lib tests, direct_load and runtime_integration

- **Date (UTC) / duration:** 2026-11-30T22:55:56Z / 91.0 s
- **Requested by / task or thread:** Load other model formats natively thread
- **Commit / branch / PR:** 1189249919077939616febd4a18964429e675e71 / claude/project-thread-zg5fjf
- **Area / components under test:** runtime (integration test)
- **Machine:** cloud container

## What was tested and why

NFL-1 direct loading of GGUF / safetensors / Ollama models. nexus-ollama (compiler loop moved behind TensorSink: every existing conversion test must still pass), nexus-runtime lib tests (incl. direct_load::tests), the new direct_load integration tests (11) and runtime_integration (conversions + engine on compiled files, regression for the refactor).

## How it was run

cargo test, debug profile, cloud container

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 919, failed 0, skipped 6 (tests); exit code 0; duration 91.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `118924991907` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-11-30_225556Z_runtime_1189249`
