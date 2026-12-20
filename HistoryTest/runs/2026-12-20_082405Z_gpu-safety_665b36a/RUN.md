# 2026-12-20_082405Z_gpu-safety_665b36a — NEXUS_GPU_ADAPTER pick rule shared by all GPU paths

- **Date (UTC) / duration:** 2026-12-20T08:24:05Z / 267.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 665b36aff91fa1f14c258af99b88e834b943b70e / not recorded
- **Area / components under test:** gpu-safety (unit test)
- **Machine:** cloud container

## What was tested and why

gpu_safety::pick_adapter_index (index only below adapter count, else name part) used by coexec, texture, WebGPU paging

## How it was run

/tmp/gpuci2.sh: kernels gpu_safety tests, runtime fourth_mode_gpu + webgpu_paging lib tests, workspace check, Windows cross check

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 11, failed 0, skipped 1 (tests); exit code 0; duration 267.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash the commands in command.txt

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-20_082405Z_gpu-safety_665b36a`
