# 2026-12-12_234652Z_apps-nti30_1eeb4ea — NTI-30 smoke: n8n, GPT Researcher and NextChat through NEXUS's OpenAI-compatible API (native runtime, Qwen2.5-Coder-1.5B

- **Date (UTC) / duration:** 2026-12-12T23:46:52Z / 0.0 s
- **Requested by / task or thread:** not recorded
- **Commit / branch / PR:** 1eeb4ea320171e6ff25bb58664b1d65888c0b5c0 / not recorded
- **Area / components under test:** apps-nti30 (e2e test)
- **Machine:** cloud container

## What was tested and why

Whether three apps from the owner's list (automation: n8n; research: GPT Researcher; chat: NextChat) work with nexus-runtime serve as their OpenAI endpoint. Flowise 3.1.4 was tried first and dropped: its npm install fails on a native module build.

## How it was run

Loopback only, dummy key, model qwen2.5-coder-1.5b-instruct-q4_k_m. n8n 2.50.9 on Node 24.24.0 (n8n needs Node 24; official tarball, SHA-256 checked): import credential + workflow, n8n execute --id. GPT Researcher 0.17.0 in a venv: report_source=local over one fixture document (rainwater.txt), report through the runtime directly and through router9. NextChat (MIT) built from a shallow clone at 1d3dc331, next start with BASE_URL pointing at the runtime, then a Playwright script types a message in its UI. A logging forwarder captured GPT Researcher's requests to find why its report was cut off.

The recorder ran the command itself and saved its full output.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

All three pass after two native-runtime fixes found by this run (commit 1eeb4ea3): (1) the runtime ignored max_completion_tokens, so LangChain-based apps got the 32-token default (GPT Researcher report 164 chars -> 1,573 chars with the right answer, 33 days); (2) the runtime refused presence_penalty/frequency_penalty even at 0, which NextChat always sends (UI showed the refusal -> UI answers 'ready'). n8n passed with no change.

passed not counted, failed not counted, skipped not counted; exit code 0; duration 0.0 s.

## Failures and analysis

None recorded.

## Verdict: pass

The command ended with exit code 0.

## How to reproduce

See RUN.md how section; scripts kept in results (gptr_run.py, nextchat_ui.js, n8n-workflow.json).

## Files in this snapshot

- `RUN.md`: this description
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/output.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/arch/gptr-direct-before-fix-requests.jsonl`: result file
- `results/arch/gptr-direct-before-fix.log`: result file
- `results/arch/gptr-direct-fixed.log`: result file
- `results/arch/gptr-report-2.json`: result file
- `results/arch/gptr-report-direct-fixed.json`: result file
- `results/arch/gptr-report-router9.json`: result file
- `results/arch/gptr-report.json`: result file
- `results/arch/gptr-router9.log`: result file
- `results/arch/gptr_run.py`: result file
- `results/arch/n8n-credential.json`: result file
- `results/arch/n8n-execution.json`: result file
- `results/arch/n8n-workflow.json`: result file
- `results/arch/nextchat-before-fix.txt`: result file
- `results/arch/nextchat-server.log`: result file
- `results/arch/nextchat-stream.txt`: result file
- `results/arch/nextchat_ui.js`: result file
- `results/arch/rainwater.txt`: result file
- `results/summary.txt`: verdict, counts, exit code and duration
- Secrets or personal details were blanked in 2 file(s) before storing.

Check this folder: `python3 scripts/history_test.py verify 2026-12-12_234652Z_apps-nti30_1eeb4ea`
