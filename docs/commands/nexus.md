# Command reference: `nexus` (terminal coding agent)

Status: CLI-2 of [DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md), added 2026-12-07.
Source: `claude-rust/core/src/bin/nexus.rs` (flags) and `claude-rust/core/src/agent_cli.rs` (the loop).
Build: `cargo build -p claude-rust-core --release --bin nexus`.

## Purpose

`nexus` is a coding agent in the terminal that runs on your own local models. You give it one task and a project
folder. A model then works in small steps. It reads, lists and searches files, changes them, and runs commands you
approve, until it says it is done. It works like Claude Code or Kimi Code CLI, with a local model behind it.

The model can be any OpenAI-compatible `/v1/chat/completions` server:
- the native runtime (`nexus-runtime serve`);
- the NEXUS proxy, which also serves your Ollama models;
- any other local server.

## Synopsis

```
nexus --endpoint URL --model NAME [--mode ask|auto-edit|plan] [--root DIR] [--check 'JSON']
      [--project ID] [--max-steps N] [--max-tokens N] [--command-timeout S] [--sandbox auto|on|off] [--allow-net] [--warm] [--show-answers]
      [--nexus-data-dir=PATH] "TASK"
```

Privileges: an ordinary user. Never run it as root or administrator. The model's commands run with your
rights, so a non-admin account limits what an approved command can do.

## Options

| Option | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--endpoint URL` | URL | required | `https://…`, or `http://` to 127.0.0.1 / localhost / ::1 only | The model server. | Plain http to another computer is refused (CWE-319). Loopback is reached without a proxy. |
| `--model NAME` | text | required | 1–200 characters | The model name the server knows. | — |
| `--mode` | word | `ask` | `ask`, `auto-edit`, `plan` | `ask`: every file change and every command asks you. `auto-edit`: file changes inside the folder are applied and commands ask. `plan`: read-only, so no changes and no commands; the model may add plan items (`TODO:`). | `auto-edit` lets the model change any file in the folder except secret files and your check's files. Use it on a git working tree, so `git diff` and `git checkout` can review and undo. |
| `--root DIR` | path | the current folder | an existing folder | The project folder. Every path the model names stays inside it. | Links are never followed. |
| `--check 'JSON'` | JSON array | none | 1–64 arguments | Your own check, such as `'["python3","-m","pytest","-q"]'`. It runs when the model says `DONE`. If it fails, its output goes back to the model and the run continues. The files named in it cannot be changed by the model. | You typed it, so it needs no further yes. It still runs without a shell, with a cleared environment and a time limit. |
| `--project ID` | board id | none | a Develop board project id | `TODO:` items in plan mode go on this board project, added as the model actor (state `triage`). | The model actor cannot take person-only board actions. |
| `--max-steps N` | integer | 30 | 1–60 | The most model steps. | Bounds the run (CWE-400). |
| `--max-tokens N` | integer | 2048 | 64–8192 | The answer length per step. | — |
| `--command-timeout S` | integer | 300 | 1–3600 | Seconds per command, including the check. | The command is stopped at the limit. |
| `--sandbox` | word | `auto` | `auto`, `on`, `off` | Isolates every command and the check (CLI-3). Linux: bubblewrap (read-only system, empty home except toolchain folders, fresh `/tmp`, own namespaces, project folder writable but its `.git` read-only). macOS: Seatbelt (home unreadable, writes only in the project folder). Windows: a capped Job Object. `on` refuses commands when no sandbox exists; `auto` runs them unisolated and every result says so. | `off` gives commands your full rights; every result line names the sandbox used. Windows jobs do not limit file access. |
| `--allow-net` | flag | off | — | Lets sandboxed commands use the network (e.g. `pip install`). | Off by default (NIST SC-7). |
| `--warm` | flag | off | — | Asks `nexus-runtime` to keep the conversation's KV cache between steps. The answers are the same, with less prefill. | It uses single-use ids issued by the runtime. |
| `--show-answers` | flag | off | — | Prints each model answer to stderr. | Control characters are removed first (CWE-150). |
| `--nexus-data-dir=PATH` | path | this user's NEXUS Desktop data folder | absolute | Where the Develop board lives. It is only used with `--project`. | — |
| `-h`, `--help` | flag | — | — | Prints the usage. | — |

### Environment

| Variable | What it does |
|---|---|
| `NEXUS_API_KEY` | A bearer key for the endpoint, if it needs one. It is read only from the environment, never from a flag, so it does not appear in shell history or process lists (CWE-214). It is never printed. |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The model said `DONE`, and the `--check`, if one was given, passed. |
| 1 | The run stopped at `--max-steps` without a passing `DONE`. |
| 2 | A usage or setup error: a bad flag, the endpoint refused, or a missing folder. |

### Output

Progress goes to stderr, one line per step plus result lines. The last line on stdout is a JSON report:

```json
{"finished": true, "summary": "...", "steps": 5, "filesWritten": ["stats.py"], "editsApplied": 0,
 "commandsRun": 1, "commandsPassed": 1, "refused": [], "todos": [], "checksRun": 1}
```

## What the model can do

The model answers with one action line per step. It may put change blocks before that line.

| Line | Effect |
|---|---|
| `READ: path [first-last]` | Shows a file, or a range of its lines. A whole short file is shown as a `FILE:` block. |
| `LIST: folder` | Lists a folder. |
| `SEARCH: text` | Finds lines containing the text. It is a literal, case-insensitive match (no regex), with at most 40 hits. |
| `RUN: ["prog", "arg"]` | Runs a command after your yes. It never goes through a shell. |
| `TODO: title` | Plan mode only: adds a plan item. |
| `DONE: summary` | Ends the run. With `--check`, your check must pass first. |
| `FILE: path` + fenced block | Writes the whole new content of a new or short file. |
| `EDIT: path` + fenced `<<<<<<< SEARCH` / `=======` / `>>>>>>> REPLACE` | Changes part of a file. The SEARCH part must match exactly once. Files over 12 KiB can only be changed this way. |

Write `@path` in the task to attach a file to the first step, at most 4 files. Small models then start with the
file they must change.

## Examples

Basic: fix a failing test, asking before each change and command.

```
nexus-runtime serve --models-dir ~/models --port 11536 &
cd ~/src/myproject
nexus --endpoint http://127.0.0.1:11536 --model qwen2.5-coder-7b-instruct-q4_k_m \
  "The test @test_stats.py fails for an even-length median. Fix @stats.py."
```

Common: apply changes without asking, and let your test decide when the work is done.

```
nexus --endpoint http://127.0.0.1:11536 --model qwen2.5-coder-7b-instruct-q4_k_m --mode auto-edit --warm \
  --check '["python3","-m","pytest","-q"]' "Make the parser accept empty lines; see @parser.py"
```

Advanced: plan only, with the steps going on the Develop board, through Ollama via the proxy.

```
nexus --endpoint http://127.0.0.1:PROXY_PORT --model qwen2.5-coder:7b --mode plan --project pr_0123456789abcdef \
  "Plan how to split @server.rs into modules"
```

## How it is secured

See [features/nexus-agent-cli.md](../features/nexus-agent-cli.md#how-it-is-secure).

## Test evidence

See [features/nexus-agent-cli.md](../features/nexus-agent-cli.md#test-evidence).
