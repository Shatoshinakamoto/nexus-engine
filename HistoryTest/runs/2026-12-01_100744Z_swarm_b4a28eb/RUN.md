# 2026-12-01_100744Z_swarm_b4a28eb — SWM-2 nexus-stuns static build runs unprivileged (UID 10001, no capabilities)

- **Date (UTC) / duration:** 2026-12-01T10:07:44Z / 1.3 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** b4a28eb248579b1806266793dddbcd909f30e289 / not recorded
- **Area / components under test:** swarm (manual test)
- **Machine:** cloud container

## What was tested and why

The Containerfile's build step (static musl nexus-stuns) and its runtime posture without a container engine: UID 10001, empty effective capability set, no-new-privs; one STUN answer; clean SIGTERM stop with counters. The cloud container has no container daemon, so the image build and rootless podman run are left for the owner's PC (SWM-13).

## How it was run

bash script (copied to artifacts/stuns-smoke.sh) using setpriv; loopback UDP only.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed not counted, failed not counted, skipped not counted; exit code 0; duration 1.3 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

bash HistoryTest/runs/<this run>/artifacts/stuns-smoke.sh (needs musl-tools, the musl target and setpriv)

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/stuns-smoke.sh`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-01_100744Z_swarm_b4a28eb`
