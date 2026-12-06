# 2026-12-05_195948Z_swarm_0b589c4 — SWM-13 nexus-stuns container image on Windows (rootless Podman machine nexus-a, disk on A:)

- **Date (UTC) / duration:** 2026-12-05T19:59:48Z / 38.7 s
- **Requested by / task or thread:** SWM-13 swarm thread
- **Commit / branch / PR:** 0b589c4f / claude/project-thread-dvqhnl (test harness at 0b589c4f)
- **Area / components under test:** swarm (integration test)
- **Machine:** user PC (Windows)

## What was tested and why

Build deploy/nexus-stuns/Containerfile with rootless Podman 5.8 on a new WSL machine (nexus-a) whose disk lives on A:, then smoke-test the image hardened: read-only rootfs, --cap-drop=ALL, no-new-privileges.

## How it was run

New machine via XDG_DATA_HOME=A:\nexus-tests\podman\data podman machine init nexus-a (4 CPU, 6 GiB, 60 GiB); default C: machine untouched. podman --connection nexus-a build -f deploy/nexus-stuns/Containerfile -t nexus-stuns:swm13 . from origin/main 0b589c4f. smoke_swm13.py runs 13 checks: image user, usage text, identity into a named volume twice, read-only rootfs, public mode ignores loopback, lab-mode serve with STUN 3478 + relay 3479 published on 127.0.0.1 for 20 s and RFC 5389 Binding probes, podman top uid/capeff, inspect flags, listening event, clean stop.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Build 86 s (second attempt; rust and ubi-micro base pulls included). Image id 3e416b826d8c, manifest digest sha256:d11138c6ecaea541f7c8d2b5a2145d7163e505085bf110b4c9bc9519c1c50698, 28.2 MB, Config.User 10001. All 13 smoke checks pass; STUN answered 13 of ~13 probes in 20 s; process uid 10001; CapEff none.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 38.7 s.

## Failures and analysis

First build attempt failed in 21 s: DNS lookup of registry-1.docker.io failed right after the new machine's first boot (transient, resolved seconds later; test setup). First smoke run: STUN probe from Windows 127.0.0.1 got no answer because WSL NAT-mode localhost forwarding carries TCP only, not UDP (environment limit, not a product fault); probes now run on the VM loopback where the published port lives. To reach the container from Windows over UDP use WSL mirrored networking or the VM address.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

set XDG_DATA_HOME=A:\nexus-tests\podman\data; podman machine start nexus-a; podman --connection nexus-a build -f deploy/nexus-stuns/Containerfile -t nexus-stuns:swm13 .; python smoke_swm13.py

## Files in this snapshot

- `NOTES.md`: dated notes and corrections added to this run
- `RUN.md`: this description
- `artifacts/smoke_swm13.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/build-swm13.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-05_195948Z_swarm_0b589c4`
