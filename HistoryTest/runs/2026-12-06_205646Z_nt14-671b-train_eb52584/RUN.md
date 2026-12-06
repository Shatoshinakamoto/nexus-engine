# 2026-12-06_205646Z_nt14-671b-train_eb52584 — NT-14: full-roles LoRA adapter on DeepSeek-V3 671B, native, PC CPU (run 2 after header cap fix)

- **Date (UTC) / duration:** 2026-12-06T20:56:46Z / 3285.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** eb52584dc98d9f13e88e657004814e1b89739081 / main
- **Area / components under test:** nt14-671b-train (e2e test)
- **Machine:** user PC (Windows)

## What was tested and why

train-lora swept mode, 488 targets, rank 8, BF16 .nxu signed and checked by the trainer's verifier; inspect, pack to .nxz, standalone verify

## How it was run

Remote Control on the owner's PC, detached worktree and target on A:, CPU only

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Training exit 0, step 1 2446 s, loss 3.0759; nt14.nxu 126,479,536 B; nt14.nxz 46,227,871 B (2.74x); peak private 25.4 GB

passed 3, failed 1, skipped not counted; duration 3285.0 s.

## Failures and analysis

update verify --base X.nexus refused base_unreadable: the standalone verifier only reads .safetensors bases (tooling gap, follow-up)

## Verdict: partial

Roadmap NT-14: measure the wire size of a real 600B-class adapter; run 1 was refused header_too_large under the 64 KiB cap

## How to reproduce

Check out commit `eb52584dc98d` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/nt14-run2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-06_205646Z_nt14-671b-train_eb52584`
