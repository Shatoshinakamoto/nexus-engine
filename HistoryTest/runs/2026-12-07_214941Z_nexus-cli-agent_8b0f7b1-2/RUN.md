# 2026-12-07_214941Z_nexus-cli-agent_8b0f7b1-2 — CLI-6 real: nexus --tools with Qwen2.5-Coder 7B, nexus-proxy and MCP gateway (filesystem server)

- **Date (UTC) / duration:** 2026-12-07T21:49:41Z / not recorded
- **Requested by / task or thread:** Build Develop tab and NEXUS CLI (CLI-6)
- **Commit / branch / PR:** 8b0f7b1690d90fd9e31f6ae77f274f6248cfbea1 / not recorded
- **Area / components under test:** nexus-cli-agent (e2e test)
- **Machine:** cloud container

## What was tested and why

Acceptance of CLI-6 'Calls a tool through the gateway': the terminal agent routes the task through the proxy's tool router, calls a readonly MCP tool and a write tool that the gateway holds for owner approval, through the real Node MCP gateway and @modelcontextprotocol/server-filesystem 2.4.2.

## How it was run

nexus-runtime serve (Qwen2.5-Coder-7B-Instruct Q4_K_M GGUF direct load) on loopback; MCP gateway (packages/mcp-gateway, built from this commit) with NEXUS_MCP_SERVERS=filesystem stdio, allow-list read_text_file/list_directory/write_file, policies readonly/readonly/write, NEXUS_MCP_APPROVAL_TOOLS=filesystem:write_file, tokens generated per run with openssl rand (not archived); nexus-proxy release with NEXUS_MCP_GATEWAY_URL and NEXUS_ALLOW_WRITE_TOOLS=filesystem:write_file; nexus --mode auto-edit --tools http://127.0.0.1:PROXY --warm --show-answers. A PTY driver (artifacts/agdrive_approve.py) answers y and, when a call is held, approves it as the owner via POST /v1/approvals/decide. Task: read notes.txt with the tools and write codename.txt with the codename.

The run was made elsewhere; its raw logs were copied in afterwards.

Commands: see `command.txt`. Environment: see `environment.md`.

## Results

Run 3 (final code): 5 steps, 130.5 s, 2 tool calls: read_text_file ok (model got AMBER-FALCON), write_file held -> owner approved -> resent with approval id -> ok; codename.txt = AMBER-FALCON. Run 1 (before the prompt fix): model used READ on the outside path and claimed DONE without tools (fail). Run 2 (before the approval-id fix): read ok, write held but the approval id was not parsed, nothing written (fail). Fixes in this commit: tools listed as action lines + hint on outside paths; approval id parsed from '(approval <id>)'.

passed 1, failed 2, skipped not counted.

## Failures and analysis

Runs 1 and 2 failed as described; both led to fixes in this commit. The 7B model still tries READ/EDIT on outside paths once before using tools.

## Verdict: pass

No reason recorded.

## How to reproduce

Check out commit `8b0f7b1690d9` and run the commands in `command.txt` in an environment like the one in `environment.md`.

## Files in this snapshot

- `RUN.md`: this description
- `artifacts/agdrive_approve.py`: other evidence
- `command.txt`: the exact commands that were run
- `environment.md`: machine, OS, tools, models and settings of the run
- `logs/run1-agent.log`: log of the run
- `logs/run2-agent.log`: log of the run
- `logs/run3-agent.log`: log of the run
- `manifest.json`: run facts and the SHA-256 of every file in this folder
- `results/summary.txt`: verdict, counts, exit code and duration

Check this folder: `python3 scripts/history_test.py verify 2026-12-07_214941Z_nexus-cli-agent_8b0f7b1-2`
