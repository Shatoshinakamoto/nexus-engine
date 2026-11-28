# 2026-11-28_134041Z_claude-rust_b1242c2 — Tauri window chat with a real model (smollm2-135m via real runtime and proxy)

- **Date (UTC) / duration:** 2026-11-28T13:40:41Z / not recorded
- **Requested by / task or thread:** W6 desktop real-run thread
- **Commit / branch / PR:** b1242c24703b305dbccc44f4971ed3dc56528f5f / w6-chat
- **Area / components under test:** claude-rust (e2e test)
- **Machine:** cloud container

## What was tested and why

The real NEXUS Desktop window chats with smollm2-135m-instruct (Q8) through the app-managed proxy and a real nexus-runtime: model listed, typed message streams a reply, second message continues.

## How it was run

tauri-smoke.mjs --real-model smollm2-q8 --ollama-port <port> --services <wrapper folder>; proxy/runtime built from W4's branch; see docs/qa/real-run/w6-desktop-chat.md.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

31/31 pass; replies about 27 s each on CPU. An earlier run had 30/31: a first-run assertion expected mockUpstream true, fixed in the test.

passed 31, failed 0, skipped not counted.

## Failures and analysis

None recorded.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `b1242c24703b` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/realchat2.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/results.json`: result file
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-11-28_134041Z_claude-rust_b1242c2`
