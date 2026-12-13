# 2026-12-12_223030Z_client-matrix-nti28_5c19dcb — NTI-28 coding-agent client matrix vs nexus-runtime and router9 (cloud, Qwen2.5-Coder-1.5B)

- **Date (UTC) / duration:** 2026-12-12T22:30:30Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 5c19dcb05bd27a391963d5dbb3383fc691701b80 / not recorded
- **Area / components under test:** client-matrix-nti28 (e2e test)
- **Machine:** cloud container

## What was tested and why

Which coding-agent CLIs (Claude Code 2.1.346, Codex 0.177.3, Gemini CLI 0.73.0, Qwen Code 0.29.10, Aider 0.86.2) work against the native runtime directly and through router9: chat cell (reply 'ready'), task cell (write hello.py) with the real 1.5B model, and a protocol task cell with a scripted upstream (toolbot) that isolates wire/tool-call support from model quality.

## How it was run

scripts/research/nti28_client_matrix.py with a temp HOME per cell, loopback-only base URLs; runtime :11500 (dialects enabled), router9 :20129 -> runtime, router9 :20130 -> scripts/research/nti28_toolbot.py. Final table = last attempt per (client, endpoint, cell); all attempts kept.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Through router9: chat pass for Claude Code, Codex (after the new /v1/responses route), Qwen Code, Aider; protocol task pass for Claude Code, Codex, Qwen Code; Aider task pass on the real model. Real-model task fails for Claude Code/Codex/Qwen Code are model quality (1.5B echoes or refuses). Runtime direct: only Aider works (Claude Code needs streaming /v1/messages, Codex sends developer role, Qwen Code asks max_tokens 32768 > runtime cap 4096). Gemini CLI n/a: no Gemini /v1beta surface.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

Real-model task cells for Claude Code, Codex, Qwen Code (model quality, 1.5B). Gemini CLI untested (no surface).

## Verdict: partial

The command ended with exit code 0.

## How to reproduce

Check out commit `5c19dcb05bd2` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/logs/aider-router9-chat.log`: log of the run
- `logs/logs/aider-router9-task.log`: log of the run
- `logs/logs/aider-runtime-chat.log`: log of the run
- `logs/logs/aider-runtime-direct-task.log`: log of the run
- `logs/logs/claude-code-router9-chat.log`: log of the run
- `logs/logs/claude-code-router9-protocol-task.log`: log of the run
- `logs/logs/claude-code-router9-task.log`: log of the run
- `logs/logs/claude-code-runtime-chat.log`: log of the run
- `logs/logs/codex-router9-chat.log`: log of the run
- `logs/logs/codex-router9-protocol-task.log`: log of the run
- `logs/logs/codex-router9-responses-chat.log`: log of the run
- `logs/logs/codex-router9-task.log`: log of the run
- `logs/logs/codex-runtime-chat.log`: log of the run
- `logs/logs/qwen-code-router9-chat.log`: log of the run
- `logs/logs/qwen-code-router9-protocol-task.log`: log of the run
- `logs/logs/qwen-code-router9-task.log`: log of the run
- `logs/logs/qwen-code-runtime-chat.log`: log of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/matrix-all-attempts.jsonl`: result file
- `results/matrix-final.jsonl`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 1 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_223030Z_client-matrix-nti28_5c19dcb`
