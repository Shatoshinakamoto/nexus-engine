# CLI workers: hand a board item to a coding CLI (NTI-112)

Added 2026-12-13. Plan row `NTI-112` in [NATIVE-TOOLS-INTEGRATION-PLAN](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md);
design and first measurements in [nti62-cli-workers.md](../research/nti62-cli-workers.md).

## 1. Overview

A Develop board item can be handed to a coding CLI that the person already has installed: Qwen Code, Codex CLI or
Claude Code. NEXUS keeps control of everything around the tool:

- the **model**: the tool's only endpoint is a NEXUS relay in front of the local runtime;
- the **budget**: the relay counts the tokens the runtime reports and refuses further model calls once the task's
  budget is spent;
- the **files**: the tool works on a copy of the project, and NEXUS writes to the project only when the person
  applies the result. On Linux with bubblewrap and on macOS a sandbox enforces that the tool stays in the copy; on
  Windows and on Linux without bubblewrap nothing enforces it (see section 3);
- the **checks**: the item's approved checks run on the copy, so the tool's own "done" is not trusted;
- the **record**: each run adds a subagent thread linked to the item and a note with the tokens, time, changed files
  and check results.

It is the "external CLI" worker kind next to the local-model work loop (`nexus-develop work`).

## 2. How it works

```mermaid
flowchart LR
  Card["Develop card: Hand to a CLI worker"] -->|"develop.act cliWorkerRun"| Bridge
  Bridge -->|"native dialog"| Person
  Bridge -->|"copy (no secrets, caches)"| Copy[".nexus/cli-workers/<run>/task"]
  Bridge -->|"sandbox: bubblewrap / Seatbelt (none on Windows)"| CLI["qwen / codex / claude"]
  CLI -->|"loopback HTTP"| Relay["Counting relay (127.0.0.1, budget)"]
  Relay -->|"chat routes only"| Runtime["nexus-runtime"]
  Bridge -->|"approved checks (no network in the sandbox)"| Copy
  Bridge -->|"thread + note"| Board
  Card -->|"cliWorkerApply (dialog, SHA-256 list)"| Project
```

1. **Run** (`cliWorkerRun {workspaceId, itemId, preset, model, budget?, minutes?, lean?}`, person only). After a native
   dialog, the bridge copies the attached folder to `<project>/.nexus/cli-workers/<run>/task` (a `.gitignore` of `*`
   keeps it out of commits) and writes `TASK.md` (or `NEXUS-TASK.md` when the project has its own `TASK.md`) from the
   item's title, detail and checklist.
2. The **relay** starts on `127.0.0.1:<free port>`. The preset's argument, environment and settings-file templates are
   filled with `{task}` (one short instruction that points at the task file), `{dir}` (the copy), `{base}` (the relay
   URL) and `{model}`.
3. The CLI starts inside the sandbox from `crate::mcp_stdio` (the same one local MCP connectors use) where this
   computer has one, with HOME inside the copy, stdin closed, a time limit and bounded output.
4. Afterwards the bridge lists the files that changed (by SHA-256 against the copy), runs up to three approved checks
   of the item (or of the project, when the item names none) on the copy, and records the run on the board with the
   sandbox that was used.
5. **Apply** (`cliWorkerApply {workspaceId, runId, digest}`, person only) writes the added and modified files into the
   project after a dialog that lists them with their SHA-256. Deleted files are listed but not deleted.
6. **Discard** (`cliWorkerDiscard {workspaceId, runId}`) deletes the run's copy.

### Presets

| Preset | Program | Wire | Settings used | Tool approvals |
|---|---|---|---|---|
| `qwen-code` | `qwen` | OpenAI chat completions | `OPENAI_BASE_URL`, placeholder `OPENAI_API_KEY`, `OPENAI_MODEL`; telemetry and usage statistics off (`QWEN_TELEMETRY_ENABLED=false`, `QWEN_USAGE_STATISTICS_ENABLED=false`, `.qwen/settings.json`) | `--approval-mode auto-edit` |
| `codex` | `codex` | OpenAI Responses | `CODEX_HOME/config.toml` with a `nexus` model provider at the relay, `approval_policy = "never"`, `[analytics] enabled = false` | `exec --sandbox workspace-write` |
| `claude-code` | `claude` | Anthropic messages | `ANTHROPIC_BASE_URL` (the documented gateway setting), placeholder `ANTHROPIC_AUTH_TOKEN`, `ANTHROPIC_MODEL`; `DISABLE_TELEMETRY=1`, `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`, `DISABLE_AUTOUPDATER=1` | `--permission-mode acceptEdits` |

**Short instructions** (`lean: true`, on by default in the card) swaps the tool's own system prompt for a
two-sentence one (`--system-prompt` for Qwen Code and Claude Code, `model_instructions_file` for Codex). The tools'
own prompts run to thousands of tokens, which a 4-core CPU reads for minutes per call (about 17-20 prompt tokens/s,
measured for NTI-100). The tool still sends its tool definitions.

**Not offered:** Aider, while CVE-2026-10175 / CVE-2026-10177 have no fixed release (see the
[SECURITY-LOG](../SECURITY-LOG.md) entry of NTI-62). The run action names the reason.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A model starts or applies a worker | `cliWorkerRun/Apply/Discard` are person only, also inside Bypass; a model may read the presets | NIST AC-6, CWE-862 |
| The person did not see what runs | Native dialog: item, program path, model, endpoint, budget, time limit, sandbox, network, licence/terms, advisory status | NIST AC-3 |
| The person relies on a sandbox that is not there | One function (`cli_worker::protection`) writes every sentence about protection for the dialog, the card and the board note from the isolation found on this computer. Without bubblewrap or Seatbelt they warn that the tool **and the checks** run as you, with your files and the network open (since 2026-12-22; before that the dialog called the checks "sandboxed, no network" everywhere) | CWE-451, CWE-693, NIST SC-39 |
| Program planted on a relative PATH | Programs are found only in absolute PATH folders | CWE-426, CWE-427 |
| Shell injection through item text | No shell: the task is one argv element and a file | CWE-78 |
| Secrets read by the tool | Files that look like secrets (`.env*`, keys, `credentials*`, `.npmrc`, ...) are not copied; HOME is the copy; the reduced environment passes no keys; the API key is a placeholder | CWE-200, CWE-522, CWE-526, CWE-798 |
| The tool writes outside its folder | Sandbox (bubblewrap / Seatbelt): home hidden except the program folders on PATH, only the copy writable; links are never copied or followed. No control on Windows or without bubblewrap (accepted risk below) | CWE-22, CWE-59, NIST AC-6 |
| The relay used as an open proxy | 127.0.0.1 listener, route allow-list (chat completions, messages, responses, models), loopback upstream only, Authorization dropped, 8 MiB body cap, 16 connections | CWE-441, CWE-918, CWE-400, CWE-770 |
| Runaway spending | Token budget refuses further model calls (429) once reached; time limit kills the tool | CWE-770, CWE-400 |
| Swapped files between review and apply | The apply list is recomputed and its digest must match; each file's SHA-256 is checked again just before writing; writes are atomic | CWE-367 |
| Apply writes into version control or through links | Paths must be relative with normal parts, not under `.git`/caches, with no link on the way | CWE-22, CWE-59 |
| Untrusted output in the window | Output tail and check output have control characters removed and render as text | CWE-150, CWE-79 |
| Untrusted checks | Only checks whose approved digest matches run; in the sandbox they have no network. Without a sandbox they run with your rights and network, and the dialog says so | NIST SC-7, CWE-693 |
| No record | Run, apply and discard go to the hash-chained activity log | NIST AU-2, AU-10 |

Accepted risks, also in the [SECURITY-LOG](../SECURITY-LOG.md): the network stays on inside the sandbox (the relay is a
loopback socket, and a network namespace would hide it); on Windows, and on Linux without bubblewrap, the worker and
the checks run without a sandbox (the dialog and the card warn); Claude Code is proprietary software used under the person's own Anthropic terms.

## 4. How to use it

1. Install the tool you want (for example `npm install -g @qwen-code/qwen-code`) so its program is on PATH.
2. Start the NEXUS runtime on Home. For `/v1/messages` and `/v1/responses` enable the dialects
   (`POST /v1/nexus/dialects`, with the management token when the runtime has one), and set `NEXUS_RUNTIME_CLAMP_MAX_TOKENS=1` for tools that ask for more than 4,096
   reply tokens (see [nexus-runtime](nexus-runtime.md), NTI-100).
3. Develop › Plan · Todos · Goals · Roadmap › **Hand to a CLI worker**: pick the folder, the item, the tool, the local
   model, the budget and the time limit, then **Run worker** and answer the dialog.
4. Read the result: tokens, changed files, check results, the tool's last output. **Apply to project** (dialog) or
   **Discard the copy**. The run's thread and note stay on the board.

Example `develop.act` payload:

```json
{"action": "cliWorkerRun", "payload": {"workspaceId": "ws_...", "itemId": "it_...", "preset": "codex",
 "model": "qwen2.5-coder-7b-instruct-q4_k_m", "budget": 200000, "minutes": 30, "lean": true}}
```

## 5. Dependencies

| Name | Version | Purpose | CVE check |
|---|---|---|---|
| hyper | 1.12.0 (feature `server` added) | relay server and client | already in the workspace |
| httpdate | 1.0.3 (pulled in by hyper `server`) | HTTP date headers | OSV 2026-12-13: none; already in the root workspace |
| Qwen Code (external, optional) | 0.29.10 tested | worker tool | OSV 2026-12-13: none |
| Codex CLI (external, optional) | 0.177.3 tested | worker tool | OSV 2026-12-13: none |
| Claude Code (external, optional) | any; no archived worker run yet (the catalog entry was written for 2.1.346) | worker tool | OSV 2026-12-13: none |
| bubblewrap (Linux, optional) | distribution package | sandbox | as installed by the OS |

## 6. Limitations and known risks

- The budget is checked between model calls: one call can overshoot it by its own size.
- Answers without usage numbers are counted as such (`unmetered`), never guessed.
- Small local models rarely finish real edits: in the gate runs neither Qwen2.5-Coder 1.5B nor 7B fixed the
  one-line task (see Test evidence). The worker shape is measured, not the model.
- Full tool prompts are slow on CPU: Qwen Code with the 7B ran past 10 minutes on a 4-core cloud box (PC check
  `NTI-PC-2`). Use short instructions, a GPU, or a faster model.
- Windows: no sandbox yet (the Job Object of local connectors is not applied to workers, and it would limit neither
  files nor network). The card and the board note show `none` there. On Linux, install bubblewrap to get one.
- The copy leaves out files over 16 MiB and stops at 5,000 files / 200 MiB.

## 7. Troubleshooting

| Message | Fix |
|---|---|
| "... is not installed" | Put the tool's program in an absolute PATH folder and reopen the card. |
| "The NEXUS runtime is not running" | Start it on Home. |
| Tool error about the endpoint or "dialect-disabled" | Enable the runtime dialects (NTI-100). |
| "This task's token budget is used up" | Raise the budget or split the item. |
| "The worker's files changed since the card showed them" | Run the item again or look at the copy; the apply list must match. |
| Codex waits forever when run by hand | It reads stdin; NEXUS closes stdin. When you run `codex exec` in a script, add `< /dev/null`. |

## 8. Test evidence

- Gate (cloud, 2026-12-13): `HistoryTest/runs/2026-12-13_053620Z_cli-worker-nti112_add432e` (Codex and Qwen Code with
  Qwen2.5-Coder 1.5B, Codex with 7B; tokens recorded on the board for every run).
- Truthful protection text (2026-12-22): `HistoryTest/runs/2026-12-22_153209Z_claude-rust_b2740c8`.
- Unit tests: `HistoryTest/runs/2026-12-13_053621Z_claude-rust_add432e` (`cli_worker` module, bridge card test, `claude-ui/tests/cli-worker-card.test.ts`).
