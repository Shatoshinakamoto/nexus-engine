# 2026-12-26_141323Z_runtime-memory_e41fda3 — Loaded-model memory before and after

- **Date (UTC) / duration:** 2026-12-26T14:13:23Z / not recorded
- **Requested by / task or thread:** Fix Desktop RAM spike and model eject
- **Commit / branch / PR:** e41fda3cc91946b64c2482c3564e01783ec48663 / claude/project-thread-b7mhkm
- **Area / components under test:** runtime-memory (bench test)
- **Machine:** cloud container

## What was tested and why

Whether nexus-runtime gives memory back when models are idle or ejected (owner report: all RAM used until the app closes).

## How it was run

measure.py starts the old (main fcc34471) and new release binary on the same two model files (Qwen2.5 0.5B as .nxm and as GGUF), loads both, ejects the .nxm one by its listed name, waits 12 s with a status poll every 2 s, ejects the rest and reads /proc status.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Resident memory: after ejecting everything 501 MiB before, 49 MiB after. Eject of foo.nxm: before answered done but the model stayed loaded, after it unloads. After 12 s idle 1,499 MiB before (the model was still loaded) and 633 MiB after. Peak while loading is unchanged (2,073 and 2,076 MiB). Second model list 0.61 s before, 0.01 s after.

passed not counted, failed not counted, skipped not counted.

## Failures and analysis

None. Peak at load is not lower. Linux only; Windows and large models are not measured here.

## Verdict: pass

Memory is returned and the eject works by the listed name.

## How to reproduce

python3 input/measure.py BINARY MODELS_DIR PORT

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/m_after.txt`: log of the run
- `logs/m_before.txt`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `projects/input/measure.py`: test project as it was given to the test
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-26_141323Z_runtime-memory_e41fda3`
