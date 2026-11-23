# 2026-11-23_150638Z_claude-electron_7071daf — Electron main-process unit tests (96 tests)

- **Date (UTC) / duration:** 2026-11-23T15:06:38Z / 2.2 s
- **Requested by / task or thread:** NEXUS Desktop redesign thread (Electron shell step)
- **Commit / branch / PR:** 7071daf49b06d88e96e2c8fffd8b6557b33504e3 / claude/project-thread-4nhwej
- **Area / components under test:** claude-electron (unit test)
- **Machine:** cloud container

## What was tested and why

Every main-process module of claude-electron without Electron itself: the IPC gate (sender frame, method allow-list, payload caps), app:// file serving, approvals and the hash-chained audit log, settings/keys/vault stores, the privileged bridge handlers, the service supervisor, the loopback HTTP client, chat streaming, model scan and pull, catalog search, diagnostics and service logs. Hostile inputs are part of every file: traversal, symlinks, oversized and deeply nested payloads, forged frames, secrets in replies, stalled and oversized streams.

## How it was run

npm test in claude-electron (tsx --test test/*.test.ts on Node.js 22). Real temporary folders and real loopback HTTP servers on 127.0.0.1; the OS key store and the native dialog are replaced by test doubles from test/support/fakes.ts; the supervisor runs on a manual clock with a fake spawner.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

passed 96, failed 0, skipped 0 (tests); exit code 0; duration 2.2 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

cd claude-electron && npm ci && npm test

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-23_150638Z_claude-electron_7071daf`
