# 2026-12-09_055157Z_embodb_84f5e61 — runtime embodb routes + two-node swarm lab (EMB-15) + site-learning swarm lab regression

- **Date (UTC) / duration:** 2026-12-09T05:51:57Z / 103.4 s
- **Requested by / task or thread:** thread Design embodied-AI database architectures
- **Commit / branch / PR:** 84f5e61c1939c0d2cd8e58373fbc3541fbf2d718 / not recorded
- **Area / components under test:** embodb (integration test)
- **Machine:** cloud container

## What was tested and why

nexus-runtime tests: embodb_http (config merge keeps sharing keys, share_apps/trusted_pack_keys validated), embodb_swarm_lab (node A shares a signed pack of app ed only over the real swarm transport; trusting node B imports and plans the route; B never re-shares; untrusted node ignores; altered bytes and junk strike; import off ignored; own pack ignored; switch off cannot publish or subscribe; emptying share_apps withdraws), sitelearn_swarm_lab as regression for the shared topic code.

## How it was run

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 4, failed 0, skipped 0 (tests); exit code 0; duration 103.4 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

Check out commit `84f5e61c1939` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-09_055157Z_embodb_84f5e61`
