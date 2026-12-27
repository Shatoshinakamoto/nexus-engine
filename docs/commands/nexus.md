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
      [--project ID] [--max-steps N] [--max-tokens N] [--command-timeout S] [--sandbox auto|on|off] [--allow-net] [--live] [--tools URL] [--media URL] [--auto | --auto-refresh] [--warm] [--show-answers]
      [--nexus-data-dir=PATH] "TASK"
nexus [options] -                 # NTI-40: read TASK from standard input
nexus fast ARGS...                # NTI-40: run fast-anything (pinned fork) with ARGS
nexus pack [FOLDER] [-o FILE] [--format md|xml] [--include GLOB]... [--exclude GLOB]...
      [--signatures] [--max-tokens N] [--max-file-kb N] [--no-gitignore] [--no-config]   # NTI-5
nexus [options] --agent SLUG [--roster FILE] "TASK"   # NTI-57: work as an imported specialist
nexus [options] --plan-files "TASK"                   # NTI-49: keep .nexus-plan/ notes that survive compaction
nexus agents [DIVISION] [--roster FILE]              # NTI-57: list the imported roster
nexus rail run [--format NAME] [--lines WHAT] -- COMMAND ARGS...   # SHP-8: a test command with its tests beside it
nexus rail list | show [ID] [--json]
nexus checkpoint list | take [LABEL] | show ID | diff ID [ID] | restore ID | auto [on|off]   # SHP-2: save and bring back files
nexus worktree new NAME | list | finish ID | remove ID       # SHP-3: a checkout of its own for an agent
nexus [options] --worktree ID "TASK"                         # SHP-3: work in that checkout
nexus notes add PATH[:LINE] TEXT | list | edit N TEXT | remove N | prompt | withdraw | clear   # SHP-6: review notes
nexus memory list | show | save | delete | search | use | preview | proposals | accept | reject | propose   # SHP-5: notes
nexus team list | show SLUG [--format md|json] | deploy SLUG --project ID  [--from DIR] [--roster FILE]   # NTI-55
nexus [options] --challenge FILE [--challenge-sha256 HEX] "TASK"                      # NTI-52
nexus lean check --challenge FILE --solution FILE [options] | nexus lean mcp [options]  # NTI-23, NTI-51
nexus run-code [FILE | -] [--block N] [--lang python|js|sh] [--sandbox on|auto|off] [--allow-net] [--timeout S] [--yes]  # NTI-64
nexus schedule add|list|log|pause|resume|rm|run-due|loop ...                           # NTI-63
nexus usage [--days N] [--prices FILE] [--local-free]                                  # NTI-20
nexus check FILE... [--json] | --list                    # OMS-E6 structured files
nexus explain [BASE..HEAD | BASE | --diff FILE|- [--message FILE]] [--folder DIR] [--json] [-o FILE]  # NTI-108
nexus explain BASE..HEAD --prove --test "CMD" [--prove-path DIR]... [--sample N] [--test-timeout S]  # NTI-108 prove
nexus explain [RANGE] --summarize --model M [--endpoint URL] [--no-changes]  # NTI-135 plain-English summaries
```

Privileges: an ordinary user. Never run it as root or administrator. The model's commands run with your
rights, so a non-admin account limits what an approved command can do.

Sessions (CLI-8):

```
nexus --resume ID [options] ["MORE INSTRUCTIONS"]
nexus sessions [list | show ID | compact ID | rm ID] [--nexus-data-dir=PATH]
nexus sessions prompts ID | rewind ID [options] | fork ID [options]   # SHP-9: go back, or try another way
nexus sessions held [--json] | resend ID [options] | drop ID   # SHP-11: turns held after a crash
```

Every run is saved as a session, unless you pass `--no-save`. It is saved after each step, in
`<NEXUS data folder>/cli/sessions/<id>.json`. The folder is owner-only (0700) and the files are 0600. The session id
is printed when the run starts and is also in the JSON report.

- `--resume ID` continues a stopped run, for example after a step limit, Ctrl-C, or a restart of the computer or
  runtime. The task, folder, endpoint, model, mode and check come from the session unless you give them again. Text
  you add goes into the task as "MORE FROM THE PERSON". Approvals are never saved, so commands ask again.
- **A no is final for the run** (NTI-68, 2026-12-12). When you refuse a command, a file change or a tool call, the
  exact same request is never asked again in that run, and the model is told not to do the same thing another way.
  After 3 refusals in one run nothing more is asked: every later request is refused without a prompt, and the model
  is told to finish with what it has. Refusals are kept in memory only; a new run or `--resume` asks again.
- **Files are locked while a run changes them** (SHP-1, 2026-12-26), so that two agents in one folder do not overwrite
  each other. A file that another agent holds is refused and the model works on something else. See
  [agent path locks](../features/agent-path-locks.md).
- `sessions list` shows id, steps, done/open, mode and the start of the task, newest first. `sessions show ID`
  prints the session's settings, summary and report as JSON. `sessions rm ID` deletes it.
- `sessions compact ID` is `/compact`: the model summarizes all but the last 2 steps and the summary replaces
  them. Runs also compact automatically when the steps fill three quarters of the 24 K-character window, keeping
  the last 3 steps whole.

## Options

| Option | Type | Default | Allowed | What it does | Security |
|---|---|---|---|---|---|
| `--endpoint URL` | URL | required | `https://…`, or `http://` to 127.0.0.1 / localhost / ::1 only | The model server, with or without `/v1` at the end. | Plain http to another computer is refused (CWE-319). Loopback is reached without a proxy. |
| `--model NAME` | text | required | 1–200 characters | The model name the server knows. | — |
| `--mode` | word | `ask` | `ask`, `auto-edit`, `plan` | `ask`: every file change and every command asks you. `auto-edit`: file changes inside the folder are applied and commands ask. `plan`: read-only, so no changes and no commands; the model may add plan items (`TODO:`). | `auto-edit` lets the model change any file in the folder except secret files and your check's files. Use it on a git working tree, so `git diff` and `git checkout` can review and undo. |
| `--root DIR` | path | the current folder | an existing folder | The project folder. Every path the model names stays inside it. | Links are never followed. |
| `--check 'JSON'` | JSON array | none | 1–64 arguments | Your own check, such as `'["python3","-m","pytest","-q"]'`. It runs when the model says `DONE`. If it fails, its output goes back to the model and the run continues. The files named in it cannot be changed by the model. | You typed it, so it needs no further yes. It still runs without a shell, with a cleared environment and a time limit. |
| `--challenge FILE` | path | none | JSON, at most 64 KiB | NTI-52: a frozen challenge: files the model may not change and 1–8 checkers that must all pass before `DONE` ([features/nexus-challenge.md](../features/nexus-challenge.md)). | Frozen files are refused at edit time and re-hashed before checking; a change refuses the run. Checkers run with a cleared environment, never learn which model wrote the work, and use the same sandbox as commands where this computer has one (Linux with bubblewrap, macOS). Elsewhere and with `--sandbox off` they run with your rights, files and network, which is said before the run and in each result; `--sandbox on` refuses them. |
| `--challenge-sha256 HEX` | 64 hex | none | needs `--challenge` | Refuse the run unless the challenge file hashes to HEX. | Stops a swapped challenge (CWE-494). |
| `--project ID` | board id | none | a Develop board project id | `TODO:` items in plan mode go on this board project, added as the model actor (state `triage`). | The model actor cannot take person-only board actions. |
| `--max-steps N` | integer | 30 | 1–60 | The most model steps. | Bounds the run (CWE-400). |
| `--max-tokens N` | integer | 2048 | 64–8192 | The answer length per step. | — |
| `--command-timeout S` | integer | 300 | 1–3600 | Seconds per command, including the check. | The command is stopped at the limit. |
| `--sandbox` | word | `auto` | `auto`, `on`, `off` | Isolates every command and the check (CLI-3). Linux: bubblewrap (read-only system, empty home except toolchain folders, fresh `/tmp`, own namespaces, project folder writable but its `.git` read-only). macOS: Seatbelt (home unreadable, writes only in the project folder). Windows: no sandbox, only a capped Job Object that limits neither files nor network. `on` refuses commands when no sandbox exists, so all of them on Windows; `auto` runs them unisolated, and the question and every result say so. Use WSL when a command must not reach your files or the network on Windows. | `off` gives commands your full rights; every result line names the sandbox used. Until 2026-12-22 `on` accepted the Windows Job Object as a sandbox and ran the commands. |
| `--allow-net` | flag | off | — | Lets sandboxed commands use the network (e.g. `pip install`). | Off by default (NIST SC-7). Only a sandbox can switch the network off: without one, commands have it with or without this flag, and the question says so. |
| `--resume ID` | session id | none | 16 hex | Continues a saved session (see above). | The id is checked before it becomes a file name (CWE-22). |
| `--no-save` | flag | off | — | Does not save this run as a session. | Use it when the task touches data you do not want kept on disk. |
| `--live` | flag | off | — | CLI-4: the answer streams to the terminal, and lines you type go into the running answer. Plain text adds context and the model keeps going (MPX-3 `as: context`). `!text` interrupts now with a new user turn. `>text` is sent after this answer (MPX-1). Uses `POST /api/chat` with `nexus_inject` on nexus-runtime or the NEXUS proxy (Ollama models through the proxy use cancel-and-resume). What you typed is added to that step's record. | Needs a terminal. One reader serves typed lines and yes/no questions; lines typed before a question are dropped, so an early `y` cannot approve it. Lines are capped at 32 KiB. The stream session id is never printed. |
| `--tools URL` | URL | off | https, or http to 127.0.0.1/localhost | CLI-6: MCP tools through a NEXUS proxy. The task is sent to the proxy's tool router (`GET /nexus/tools/route`) once at the start, and the 8 best-matching tools are listed in the prompt (id, side effect, compact signature, purpose). The model calls one with `TOOL:` and asks for others with `TOOLS:`. Calls go to `POST /nexus/tools/execute`, which applies the proxy's own policy and forwards to the MCP gateway. | You approve every call; plan mode calls readonly tools only; only tools a route returned can be called. A call that waits for an approval did not run: the terminal names who holds it and the approval id. The MCP gateway's calls are approved in NEXUS Desktop. Calls held by the proxy's own gate (`NEXUS_MCP_NX_EXEC=1`, HTTP 202) are approved with the proxy's approver token (`POST /v1/nexus/mcp/approvals/decide`). The call is sent again with that id only after you answer yes; after a no, the same call is not sent again in that run. |
| `--media URL` | URL | off | https, or http to 127.0.0.1/localhost | LTX-E14: pictures, clips and music through the job queue of a NEXUS runtime that was started with `NEXUS_MEDIA_STUDIO=1`. Adds the tools `nexus:media-recipes`, `nexus:media-queue` and `nexus:media-status`, before those of `--tools`. A job runs in the background; the answer gives its number ([page](../features/media-assistant-queue.md)). | You approve every call; plan mode may only list. The model can name a recipe, words and numbers, never a file. A tool of another server with these names is dropped. `NEXUS_MANAGEMENT_TOKEN` goes to this address only. |
| `--auto` | flag | off | — | CLI-7: picks the model from the endpoint's `/api/tags`. Only chat models whose file size plus a fifth plus 512 MiB fits in free memory are kept; coder models come first, then the largest. It measures tokens per second once, and if the speed is under 1.5 tokens/s it tries the next model (up to 3). It sets `--max-tokens` (1024 under 3 GiB, else 2048) and `--warm` on nexus-runtime. The pick is cached in `<data>/cli/auto.json` per endpoint and model list. | The model list is bounded untrusted JSON; the cache file is owner-only. |
| `--auto-refresh` | flag | off | — | Like `--auto`, but measures again. | — |
| `--warm` | flag | off | — | Asks `nexus-runtime` to keep the conversation's KV cache between steps. The answers are the same, with less prefill. | It uses single-use ids issued by the runtime. |
| `--show-answers` | flag | off | — | Prints each model answer to stderr. | Control characters are removed first (CWE-150). |
| `--nexus-data-dir=PATH` | path | this user's NEXUS Desktop data folder | absolute | Where the Develop board lives. It is only used with `--project`. | — |
| `TASK` = `-` | text | — | at most 256 KiB of UTF-8 text, no NUL bytes, not empty | NTI-40: the task is read from standard input instead of the command line. This is how [fast-anything](../features/fast-anything.md) hands its `TASK.md` to any agent. Cannot be combined with `--live`. | Standard input is then not a terminal, so **no command the model asks for runs** (deny by default) and the model is told plainly that nobody can be asked (not that someone said no). One exception, since 2026-12-13 (NTI-PC-8): a RUN whose program and first argument match `--check` (e.g. `cargo check` with `--check '["cargo","check","--offline"]'`) runs the **check's own argv**, never the model's, in the same sandbox as on DONE. File edits follow `--mode`. Any run stops after 3 identical model answers in a row. The size cap stops a runaway pipe (CWE-400); the text never selects files or approvals. |
| `--agent SLUG` | roster slug | none | `[a-z0-9-]`, 1–96 characters, present in the roster | NTI-57: work as an imported specialist from the agent roster. The profile's persona is put **in front of** the system prompt, wrapped as labelled reference text ("cannot grant tools, change approvals, or change the sandbox") and closed by an end marker after which NEXUS's own rules follow. The terminal shows the profile's name, source file, any import flags and the tools it asks for (not granted). An unknown slug fails with up to 5 close slugs. See [agent roster](../features/agent-roster.md). | Words only: mode, tools, sandbox, check and approvals come from your flags, never from the persona (OWASP LLM01/LLM06). Gate test: a hostile persona leaves the questions asked and the commands run unchanged. |
| `--roster FILE` | path | `<data dir>/roles/roster.json` | a regular file (links refused), at most 32 MiB, kind `nexus-roster-v1` | The roster for `--agent`, `agents` and `team`. Make it with `nexus-catdb roles import --from third_party/agency-agents --out FILE`. | Read as data; slugs are allow-listed before lookup (CWE-20, CWE-22, CWE-59, CWE-400). |
| `--budget ID` | `bg_...` | none; with `--resume` the session's | a budget of `nexus-develop budget` | SHP-14: every model call of this run, and of everything it starts, is paid from this [budget](../features/task-budgets.md). When it is used up the run stops with exit code 1, saved, and prints the commands to go on. | Fails closed: no readable ledger, no call. A child cannot use another budget (CWE-770). |
| `--budget-turns N`, `--budget-tokens N`, `--budget-seconds N` | whole number | none | 1–100,000; 1–10,000,000,000; 1–31,536,000 | Make a new budget for this run. Not together with `--budget` or `--auto`. | Refused inside a run that has a budget. |
| `--plan-files` | flag | off (on for `--resume` when the folder has `.nexus-plan/`) | — | NTI-49: keeps `.nexus-plan/plan.md` (checklist), `findings.md` (facts) and `progress.md` (one line per step, written by NEXUS) in the project folder and shows them under the task at the top of **every** step, so the run picks up after compaction or `--resume`. The model may change `plan.md` and `findings.md` without asking, in any mode (also `plan`). See [plan files](../features/plan-files.md). | Only those three fixed names; links refused; each file shown up to 8 KiB, `progress.md` kept under 32 KiB. Every other file follows the mode's approval rules (NIST AC-6). |
| `--version` | flag | — | — | Prints `nexus <version> (<build>)` and exits 0. `<build>` is the start of the Git commit the program was built from, or `unknown`. The installer packaging (`package.mjs --cli`) runs it to check the program before bundling it (CLI-9). | — |
| `-h`, `--help` | flag | — | — | Prints the usage. | — |

### Environment

| Variable | What it does |
|---|---|
| `NEXUS_API_KEY` | A bearer key for the endpoint, if it needs one. It is read only from the environment, never from a flag, so it does not appear in shell history or process lists (CWE-214). It is never printed. |
| `NEXUS_TOOLS_KEY` | A bearer key for the `--tools` proxy, if it needs one: the value of `NEXUS_MANAGEMENT_TOKEN` that nexus-proxy was started with ([page](../features/local-request-gate.md)). Same rules as `NEXUS_API_KEY`. |
| `NEXUS_BUDGET_ID` | Set by a budgeted run for the programs it starts, so that they spend from the same budget. Do not set it yourself. |
| `NEXUS_MANAGEMENT_TOKEN` | The management token of the runtime, for `--media` and for `nexus image`, `music`, `voice` and `video`, if the runtime has one. Same rules as `NEXUS_API_KEY`; it goes to that address only. |
| `NEXUS_FAST_ANYTHING_BIN` | `nexus fast` only: absolute path of the fast-anything program. A relative or missing path is an error, never a fallback. Without it, `nexus fast` looks next to the `nexus` program, then in the absolute folders of `PATH` (relative entries such as `.` are skipped, CWE-426). |

### Exit codes

| Code | Meaning |
|---|---|
| 0 | The model said `DONE`, and the `--check`, if one was given, passed. |
| 1 | The run stopped at `--max-steps` without a passing `DONE`, or its budget was used up or paused. |
| 2 | A usage or setup error: a bad flag, the endpoint refused, or a missing folder. |

### Output

Progress goes to stderr, one line per step plus result lines. The last line on stdout is a JSON report:

```json
{"finished": true, "summary": "...", "steps": 5, "filesWritten": ["stats.py"], "editsApplied": 0,
 "commandsRun": 1, "commandsPassed": 1, "refused": [], "todos": [], "checksRun": 1, "toolCalls": 0,
 "receipt": {"modelCalls": 5, "promptChars": 21000, "answerChars": 900, "promptTokens": 6100,
             "completionTokens": 260, "seconds": 173.0, "compactions": 0},
 "session": "4e0279d46bbc077d"}
```

The `receipt` covers the whole session, including resumed parts. `promptTokens` and `completionTokens` are what
the endpoint reported in `usage`, or 0 if it reports nothing. Local models cost nothing, so there is no price field.

```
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
| `TOOL: id {json}` | With `--tools`: calls one listed MCP tool after your yes. The question shows the arguments whole (up to 16 KiB), 40 lines a page: Enter for more, `q` to decline (NTI-86). The result (summary and up to 20 facts, 8 KiB) comes back as untrusted data. |
| `TOOLS: words` | With `--tools`: asks the router for other tools and adds them to the list. |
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

## Media commands (CLI-5)

```
nexus image|music|voice|video "PROMPT" [--out FILE] [--endpoint URL] [--size WxH] [--steps N] [--seconds S]
      [--seed N] [--voice NAME] [--consent ID]
```

Makes one file from a prompt on the native NEXUS runtime, then asks the runtime to verify the file's AI-generated
mark and signature (`POST /v1/nexus/production/verify-file`) and writes `FILE.provenance.json` beside it.

| Command | Runtime route | Model the runtime needs | File |
|---|---|---|---|
| `image` | `POST /v1/nexus/image/generate` | `sd-turbo` (1-8 steps) or `sd21-base` (more than 8 steps) in the models folder | PNG |
| `music` | `POST /v1/nexus/audio/generate` (`text-to-audio`) | `musicgen-small` (CC-BY-NC 4.0) | WAV, 32 kHz |
| `voice` | `POST /v1/audio/speech` (`wav`) | a Piper worker and voice, or native `vits-ljs` / `parler-tts-tiny` | WAV |
| `video` | `POST /v1/nexus/video/generate` | `sd21-base` in the models folder; without it the runtime's refusal is shown | GIF (animated) |

| Option | Type | Default | Allowed | What it does |
|---|---|---|---|---|
| `--out FILE` | path | `nexus-<kind>-<8 hex>.<ext>` in the current folder | ends in `.png` (image), `.wav` (music, voice) or `.gif` (video) | Where to write. An existing file is never overwritten. The name is checked before the runtime starts to work. |
| `--endpoint URL` | URL | `http://127.0.0.1:11436` | https, or http to loopback | The runtime. |
| `--size WxH` | text | `512x512` | multiples of 64, 64..768 | Image size. |
| `--steps N` | number | the runtime's (1 for SD-Turbo, 25 for SD 2.1) | 1..100 | Image steps; above 8 uses SD 2.1. |
| `--seconds S` | number | 10 | 1..30 | Music length. |
| `--seed N` | number | random | whole number | Repeatable output. |
| `--voice NAME` | text | `default` | letters, digits, `-_.` | Voice for `voice`. |
| `--consent ID` | text | none | a consent record id | For outputs that need recorded consent (likeness). |

Security: the runtime's own gates run first (prompt and output content gate with the locked child-safety rule,
consent). The client writes only the file type of the command (PNG, WAV or GIF, at most 48 MiB), checked by its first
bytes, into a new file. The token comes
from `NEXUS_MANAGEMENT_TOKEN` only. Output: one JSON line, for example
`{"file":"nexus-image-1a2b3c4d.png","bytes":208113,"signature":"valid","madeByThisInstallation":true,"outputId":"out_…","seconds":95.2}`.
Exit codes: 0 made, 1 the runtime refused or failed, 2 usage error. A signature other than `valid` is shown as a note.

## `nexus agents` and `nexus team` (NTI-57, NTI-55)

```
nexus agents [DIVISION] [--roster FILE]
nexus team list [--from DIR]
nexus team show SLUG [--format md|json] [--from DIR] [--roster FILE]
nexus team deploy SLUG --project ID [--from DIR] [--roster FILE] [--nexus-data-dir=PATH]
```

- `agents` prints one JSON line per roster agent (`slug`, `division`, `name`, `description`), optionally for one
  division. Control characters are removed from every field.
- `team list` lists the runbooks in `<from>/strategy/runbooks.json` (default `--from third_party/agency-agents`).
- `team show SLUG` prints the team template (`nexus-team-v1`): members by group and when they join, stages in order
  with who does what, gates, the gate rule (3 re-attempts, then escalate), the card templates and which agents the
  stages name that are not in the team. `--format md` (default) or `json`.
- `team deploy SLUG --project ID` adds one `plan` item per stage to the Develop board project, each depending on the
  one before, with the stage's gates as its checklist. Items are added as the **model** actor, so every board limit
  and person-only rule applies; no check (command) is ever created from runbook text.
- Options: `--from DIR` (folder with `strategy/`; default `third_party/agency-agents`), `--roster FILE` (see above;
  optional for `list`/`show`, names stay unresolved without it), `--format md|json`, `--project ID` (board project
  id), `--nexus-data-dir=PATH` (where the board lives).
- Exit codes: 0 done, 2 bad arguments, a missing or unsafe file, an unknown runbook, or a board refusal.
- Security: runbook files are read only under `<from>/strategy/`, a runbook's `doc` must be
  `strategy/runbooks/<slug>.md`, links are refused, files are capped at 1 MiB (CWE-22, CWE-59, CWE-400). See
  [runbook team templates](../features/runbook-team-templates.md).

Examples:

```bash
nexus-catdb --db roles.catdb roles import --from third_party/agency-agents --out ~/.local/share/nexus/roles/roster.json
nexus agents testing
nexus --endpoint http://127.0.0.1:11436 --model qwen2.5-coder --agent engineering-code-reviewer --mode plan "review src/auth.rs"
nexus --endpoint http://127.0.0.1:11436 --model qwen2.5-coder --plan-files --mode auto-edit "port the parser to the new API"
nexus team show startup-mvp
nexus team deploy startup-mvp --project pj_0123456789abcdef
```

## `nexus fast` (NTI-40)

`nexus fast ARGS...` runs the vendored [fast-anything](../features/fast-anything.md) program with ARGS, unchanged and
without a shell, and exits with its exit code (1 if it was killed by a signal; 2 if it cannot be found or started).
Everything after `fast`, including `--help`, goes to fast-anything. Its own commands and flags are documented
upstream in `third_party/fast-anything/README.md` and `third_party/fast-anything/docs/`.

Using the local NEXUS model as fast-anything's porting agent:

```sh
# 1. Profile the app and rank what is worth porting (the app runs under a profiler).
nexus fast scan -- python3 app.py
# 2. Port the top candidate with NEXUS as the agent; fast-anything verifies the port on recorded calls.
nexus fast port --agent "nexus --endpoint http://127.0.0.1:11436 --model qwen2.5-coder-7b --mode auto-edit -"
# 3. Switch the app to the verified port, and back.
nexus fast enable fuzzy.find_duplicates
nexus fast disable fuzzy.find_duplicates
```

fast-anything splits the `--agent` value on spaces (no quoting), so paths and URLs in it must not contain spaces. The
agent runs inside the port's crate folder (`.fast/ports/<id>`), gets `TASK.md` on standard input, and may edit only
files there; its commands are refused (see `TASK` = `-` above), and fast-anything builds and verifies the port itself.

## `nexus pack` (NTI-5)

`nexus pack [FOLDER] [options]` packs one project folder (default: the current folder) into one Markdown or XML file
that a model can read whole. Feature page: [features/nexus-pack.md](../features/nexus-pack.md). It needs no
endpoint, no model and no network, and only reads files under FOLDER. Run it as an ordinary user.

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `FOLDER` | path | `.` | The folder to pack. At most one. | Links are never followed; `.git` is never entered. |
| `-o`, `--out` | path | stdout | Write the pack to a NEW file. | Never overwrites (`create_new`); mode 0600 on Unix. |
| `--format` | `md`, `markdown`, `xml` | `md` | Output style. | Both escape file content so it cannot break its block. |
| `--include` | glob (repeatable) | none (all files) | Pack only files matching one of the globs (gitignore syntax). | At most 4,096 patterns of 512 characters. |
| `--exclude` | glob (repeatable) | none | Never pack files or folders matching the glob. | Wins over `.gitignore` re-includes (`!`). |
| `--signatures` | — | off | Shrink Rust, Python, JS/TS and Go files to declarations and doc comments. | — |
| `--max-tokens` | 1..100000000 | no budget | Fit about N tokens: lock/fixture/vendored/HistoryTest files go first, then docs and tests, biggest first. Each dropped file is listed. | Range-checked. |
| `--max-file-kb` | 1..4096 | 256 | Skip files over N KiB. | Hard limit 4 MiB per file, 64 MiB in total. |
| `--no-gitignore` | — | off | Do not read `.gitignore` files. | Ignored folders such as `target/` are then walked. |
| `--no-config` | — | off | Do not read `repomix.config.json`. | — |
| `--tokenizer` | model name | none (estimate) | Exact token counts from the NEXUS runtime's own tokenizer for MODEL (`POST /v1/nexus/tokens/count`); the budget uses them too (NTI-73). | Sends the redacted packed text to `--endpoint`; a failed count fails the pack. |
| `--endpoint` | URL | `http://127.0.0.1:11436` | The runtime for `--tokenizer`. | https, or http on 127.0.0.1/localhost/::1 only (CWE-319). |
| `-h`, `--help` | — | — | Print the pack help. | — |

Never packed: `.git`, links, binary or non-UTF-8 files, earlier `nexus pack` outputs, and secret-looking files
(`.env*`, SSH keys, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`, `*.keystore`, `*.kdbx`, `.npmrc`, `.netrc`,
`.pypirc`). Packed text is redacted (see the feature page). Environment variables: `NEXUS_API_KEY` (bearer key for
`--endpoint`, only with `--tokenizer`; never printed). Exit codes: 0 written, 1 the pack could not be written, 2 usage
error (bad option, missing folder, output exists, invalid pattern or config) or the token count failed. Output: the
pack on stdout or in FILE; one summary line on stderr (`nexus pack: N files, about T tokens, L left out, R
redactions, sha256 H`, or `T tokens (tokenizer of MODEL)` with `--tokenizer`).

```sh
nexus pack > pack.md                                            # basic
nexus pack ~/src/app --format xml -o app.xml                    # common
nexus pack . --include "crates/**/*.rs" --signatures \
  --max-tokens 120000 --exclude "**/tests/**" -o api.md         # advanced
nexus pack . --tokenizer qwen2.5-1.5b-instruct-q4_k_m \
  --max-tokens 30000 -o fits-qwen.md                            # exact counts for one model (NTI-73)
```

## `nexus check` (OMS-E6)

`nexus check FILE...` checks structured files with the same [checkers](../features/file-checkers.md) that the agent has to
pass, and prints every problem with its line and what to write instead. It only reads the named files (at most 1,000,
4 MiB each); it never runs or changes them and uses no network. No special rights are needed.

| Option | Meaning |
|---|---|
| `--json` | One JSON object ([`nxs-checkers-v1`](../files/checker-results.md)) instead of text |
| `--list` | The checkers and what each covers; takes no files |
| `--help` | Usage |

Exit codes: `0` clean, `1` a file has problems or could not be read, `2` wrong usage. A file that no checker covers is
named on the error stream and does not fail the check.

```sh
nexus check results.nxs
nexus check --json registry/*.json | python3 -m json.tool
```

## `nexus explain` (NTI-108)

`nexus explain [RANGE] [options]` prints the explain outline of a diff: each changed code symbol marked `checked`
(a test names it), `reached` (a checked symbol uses it), `assumed` (only explained: doc comment, commit message,
docs) or `unexplained` (review these first), files ordered callees first. Feature page:
[features/explain-outline.md](../features/explain-outline.md). Needs no model and no network.

| Flag | Type | Default | What it does | Security note |
|---|---|---|---|---|
| `RANGE` | `BASE..HEAD` or `BASE` | none: uncommitted changes (`git diff HEAD`) | The commits in the range; the new side is read from git's objects at HEAD. At most one. | Checked by `valid_rev` (no leading `-`, no `...`), passed after `--end-of-options` (CWE-88). git runs only if `.git/config` passes the allow-list. |
| `--diff` | path or `-` | none | Explain this patch file (or standard input) instead; git is never run. Not with RANGE. | Read capped at 64 MiB; paths in it must be plain relative paths (CWE-22). |
| `--message` | path | none | With `--diff`: the commit message(s), counted as an explanation. | At most 1 MiB of text. |
| `--folder` | path | `.` | The project folder (the git repository, or the new side of `--diff`). | Links are never followed. |
| `--json` | flag | off | Print the outline as JSON (`symbols`, `order`, `other_files`, `tests_changed`, `cut`). | — |
| `--prove` | flag | off | Prove the marks: a mutation check with your tests (feature page section 2.1). Needs RANGE ending at HEAD, `--test`, and no uncommitted edits. Adds a "Prove the marks" section (JSON: a `prove` key with `mutants`, `by_mark`, `checked_and_reached_caught_pct`). | **Runs your test command and edits your files** (one `panic!` at a time, each file restored). Refused on a dirty folder or a range not ending at HEAD. |
| `--test` | text | none | With `--prove`: your test command, split on spaces (no shell, no quotes or `&&`; wrap those in a script). | Argument vector only (CWE-78); a first word starting with `-` is refused (CWE-88). It runs with your full environment in a terminal. |
| `--prove-path` | relative path, repeatable (≤32) | every changed Rust file | With `--prove`: only functions under these folders (the code your command really builds). | Plain relative paths only (CWE-22). |
| `--sample` | 0..100 | 5 | With `--prove`: also mutate this many assumed/unexplained functions (first in reading order). | Each one is another test run. |
| `--test-timeout` | seconds 10..7200 | 900 | With `--prove`: limit per test run (baseline and each mutant). | Bounds run time (CWE-400). |
| `--summarize` | flag | off | Add plain-English summaries (whole change, each file, each changed function) written by `--model`; Markdown starts with **What changed**, JSON gets a `summary` key (`generated`, `overall`, `files`, `not_summarized`, `dropped`, `dropped_text`, `calls`, `failed_calls`, `no_change_dropped`, `retried`, `follow_ups`). One call per changed text file (at most 40) plus one; a failed file call is retried once with half its diff, and functions left without a sentence get one follow-up call (NTI-136), so at most 3 calls per file. | **Sends the changed code to the endpoint.** Sentences naming anything not in the change, or claiming a changed part did not change, are left out. The text is a model's: check it against the change. |
| `--model` | text | none | With `--summarize`: the model id the endpoint serves. | — |
| `--endpoint` | URL | `http://127.0.0.1:11436` (the NEXUS runtime) | With `--summarize`: an OpenAI-compatible server (`/v1/chat/completions`). | https, or http to this computer only (CWE-319); a key only from `NEXUS_API_KEY` (never a flag, CWE-214). |
| `--no-changes` | flag | off | Leave out **The change itself** (the per-file `diff` blocks) from the Markdown. JSON always has `changes` (`files`: `path`, `status`, `added`, `removed`, `text`, `cut`; `files_cut`). | — |
| `-o`, `--out` | path | stdout | Write to a NEW file. | Never overwrites (`create_new`); mode 0600 on Unix. |
| `-h`, `--help` | — | — | Print the explain help. | — |

`--prove` refusals (exit 2, message starts with `prove:`): `bad-test-command`, `bad-prove-path`, `not-owned` (the
folder belongs to another user), the HEAD and uncommitted-edits texts, `baseline-failed`, `baseline-timeout`.
Refusals: a `.git/config` key outside the allow-list (named in the message, for example `core.fsmonitor`), any
`[include]`, a `.git` that is a file or link. The way out is always a patch you make yourself and `--diff`. Exit
codes: 0 written, 1 the outline could not be written, 2 usage error or refused. Output: the outline on stdout or in
FILE; one summary line on stderr (`nexus explain: N changed symbols: C checked, R reached, A assumed, U unexplained`).
Environment: `NEXUS_API_KEY` (only with `--summarize`, sent as a bearer key to the endpoint); otherwise none read by `nexus explain` itself; git gets `GIT_DIR`/`GIT_WORK_TREE` pinned to the folder,
`GIT_TERMINAL_PROMPT=0`, `GIT_PAGER=cat`, `GIT_OPTIONAL_LOCKS=0`, `GIT_NO_LAZY_FETCH=1`, and inherited `GIT_DIR`,
`GIT_INDEX_FILE`, `GIT_EXTERNAL_DIFF`, `GIT_CONFIG_PARAMETERS` and similar are removed.

```sh
nexus explain                                         # basic: uncommitted changes
nexus explain main..HEAD -o review.md                 # common: a branch's commits into a new file
git diff --unified=0 v1.2 v1.3 > c.patch && git log --format=%B v1.2..v1.3 > c.txt
nexus explain --diff c.patch --message c.txt --json   # advanced: a patch you made, as JSON
nexus explain main..HEAD --prove --test "cargo test -p my-crate" --prove-path crates/my-crate  # prove the marks
nexus explain main..HEAD --summarize --model qwen2.5-7b-instruct-q4_k_m -o review.md  # what changed, in plain English
```

## `nexus lean` (NTI-23, NTI-51)

Checks a Lean 4 proof against a frozen challenge with the Lean kernel; `nexus lean mcp` offers it as the MCP tool
`lean_check`. Options: `--challenge FILE`, `--solution FILE`, `--challenge-sha256 HEX`, `--cogentic-attempt ID`,
`--lean PROGRAM` (default `lean` on PATH), `--lean-path DIR` (repeatable, absolute; trusted), `--lake-project DIR`
(NTI-94: adds a built Lake project's library folders, e.g. Mathlib; Lake is not run), `--timeout S` (1–86400,
default 600), `--sandbox on|auto|off` (default `on`; `off` lets the solution run code while it compiles),
`--evidence DIR` (default `<data>/lean-evidence`), `--no-evidence`. Exit 0 passed, 1 refused, 2 usage or setup.
Details: [features/lean-checker.md](../features/lean-checker.md).

```bash
nexus lean check --challenge ch.lean --solution sol.lean --lean /opt/lean-4.22.0/bin/lean            # basic
nexus lean check --challenge ch.lean --solution sol.lean --challenge-sha256 "$PIN" --cogentic-attempt a1  # Cogentic
nexus lean mcp --lean /opt/lean-4.22.0/bin/lean --sandbox on                                       # MCP server
```

## `nexus run-code` (NTI-64)

Runs one fenced code block (python, js, sh) from a saved chat answer, or a source file, after your yes, in a fresh
empty folder in the sandbox. Options: `--block N`, `--lang python|js|sh`, `--sandbox on|auto|off` (default `on`:
refuse without a sandbox; `off` = **no isolation**), `--allow-net` (default off), `--timeout S` (1–3600, default 60),
`--yes` (skip the question; required with `-`). Exit 0 passed, 1 failed, 2 not run. On Windows, Python and JavaScript
blocks run in an AppContainer (no archived test run yet) and shell blocks are refused.
Details: [features/nexus-run-code.md](../features/nexus-run-code.md).

```bash
nexus run-code answer.md --block 2
cat snippet.py | nexus run-code - --lang python --yes --timeout 10
```

## `nexus schedule` (NTI-63)

Saved tasks on an interval (5m–30d), local only, with the same approvals and budgets as a manual run; questions are
answered no and listed in `log`. `add --every 30m|2h|1d --endpoint URL --model NAME [--root DIR]
[--mode ask|auto-edit|plan] [--max-steps N] [--check JSON] [--now] "TASK"`; `list`; `log ID`; `pause ID`;
`resume ID`; `rm ID`; `run-due` (for cron / systemd / Task Scheduler); `loop`. Reads `NEXUS_API_KEY` at run time
(never stored). File: `<data>/cli/schedules.json` (0600). Details:
[features/nexus-schedule.md](../features/nexus-schedule.md).

```bash
# auto-edit may change files in the project folder; plan changes no files, so it cannot write a report
nexus schedule add --every 1d --endpoint http://127.0.0.1:11434 --model qwen2.5-coder \
  --root ~/projects/site --mode auto-edit "list the TODO comments of this project in REPORT.md"
nexus schedule run-due     # from cron: */10 * * * *
```

## Held turns (SHP-11)

When a program dies in the middle of a turn, the turn is held for review and never sent again by itself. Details:
[features/durable-turns.md](../features/durable-turns.md).

| Command | What it does | Security |
|---|---|---|
| `nexus sessions held [--json]` | Lists held turns: turn id, session or thread id, `not sent` or `dispatch uncertain`, origin, what it was, attached files. Removes journals older than 30 days that hold nothing | Shows hash and length of a prompt, never its text |
| `nexus sessions resend ID [options]` | ID is a turn, session or thread id. A session goes on as with `--resume`, and the run options above may follow. A thread gets its messages back as unread | This is your yes to a possible second sending |
| `nexus sessions switch ID --endpoint URL --model NAME [--key-env VAR] [options]` | SHP-15: only for a session held by a provider's usage limit. Goes on with the named endpoint and model and the saved context ([page](../features/usage-limit-switch.md)). Run options may follow, except `--no-save` | The new endpoint sees the whole context. `NEXUS_API_KEY` is sent only when the address stays the same; `--key-env` names the variable (A-Z, 0-9, `_`) with the key for the new one |
| `nexus sessions drop ID` | Closes what is held under ID | Sends nothing |

`resend` and `switch` refuse `--no-save`. A run that meets a usage limit ends with exit code 1 and has
`"usageLimit": {"code", "retryAfter"}` in its JSON line.

`nexus --resume ID` stops with exit code 2 while the session holds a turn or another program uses it. Exit codes: 0 done, 2 not
possible; `resend` of a session ends with the code of the run.

```bash
nexus sessions held --json | jq -r '.held[] | select(.uncertain) | .what'
nexus sessions resend 0123456789abcdef --max-steps 5
```

## `nexus rail` (SHP-8)

Runs a test command unchanged and shows its tests while it runs, in the terminal and in the desktop's Test rail panel.
Details: [features/test-rail.md](../features/test-rail.md). No special rights needed; the command runs with yours.

| Form | What it does |
|---|---|
| `nexus rail run [options] -- COMMAND ARGS...` | Runs COMMAND with your folder, environment and keyboard. Everything after `--` is the command's own |
| `nexus rail list [--json]` | The last 20 runs, newest first; with `--json` as `{"runs": [...]}` |
| `nexus rail show [ID] [--json]` | One run with its tests (default: the newest) |

| Option | Values | Default | Meaning | Security |
|---|---|---|---|---|
| `--format` | `auto`, `cargo`, `go-json`, `go`, `pytest`, `node`, `js`, `plain` | `auto` | Which runner's output to read. `js` is vitest and jest; `plain` reads no tests | none |
| `--lines` | `auto`, `all`, `failures` | `auto` | Rail lines on stderr: `auto` prints one per test only for `go test -json`, whose own output is hard to read. The summary always comes | Lines are cleaned of control characters |
| `--json` | flag | off | `list` and `show` as JSON | Holds redacted test output |
| `--nexus-data-dir=PATH` | absolute path | this user's | Where runs are kept (`PATH/rail/`, owner-only) | Do not point it into a shared folder |

Environment: `NEXUS_AGENT_RUN` (set by NEXUS for agents' commands) makes `run` refuse. Exit code of
`run`: the command's own, 128 + signal number when a signal ended it, 127 when it could not start (or an agent asked), 2 for wrong
usage. `list` and `show`: 0, 1 (no such run), 2.

```bash
nexus rail run -- pytest -q
nexus rail run --lines all --format cargo -- make test
nexus rail show --json | jq '.tests[] | select(.state == "failed")'
```

## `nexus checkpoint` (SHP-2)

Saves the files of a git checkout as they are now and brings them back. Details:
[features/turn-checkpoints.md](../features/turn-checkpoints.md). Needs git and write access to the checkout, no
special rights.

| Form | What it does | Security |
|---|---|---|
| `nexus checkpoint list [--all] [--json]` | Checkpoints of the branch that is checked out, newest first; `--all`: of every branch | Read only |
| `nexus checkpoint take [LABEL] [--include FILE]...` | Saves the files now. New files whose names look like secrets are left out and named; `--include` takes one in | `--include` copies that file into `.git` |
| `nexus checkpoint show ID [--json]` | One checkpoint and the files it changed | Read only |
| `nexus checkpoint diff ID [ID]` | Changed lines to a second checkpoint, or to the files now (cut at 2 MiB) | Shows file contents |
| `nexus checkpoint restore ID [--yes]` | Puts branch and files back; the state now is saved first | Asks for the word `restore`; `--yes` answers it for a script |
| `nexus checkpoint auto [on \| off]` | Checkpoints around every agent turn in this repository; without a word it prints the state. Default: off | A setting in your data folder, not in the repository |

`--folder DIR` (default: the current folder) works on another checkout, `--nexus-data-dir=PATH` (absolute) names the data folder.
Exit codes: 0 done, 1 refused or failed, 2 wrong usage.

```bash
nexus checkpoint take "before the refactor"
nexus checkpoint restore "$(nexus checkpoint list --json | jq -r '.checkpoints[0].id')" --yes
```

## `nexus worktree` (SHP-3)

A checkout of its own for an agent, on its own branch. Details: [features/agent-worktrees.md](../features/agent-worktrees.md).
Needs git and write access to the repository, no special rights.

| Form | What it does | Security |
|---|---|---|
| `nexus worktree new NAME [--branch B] [--from REV] [--thread ID]` | Makes a checkout. `--branch`: name of the new branch (default `agent/NAME`); `--from`: branch or full commit id to start at (default: the current commit); `--thread`: the Develop thread that owns it | Runs no hooks |
| `nexus worktree list [--json]` | The worktrees of this repository | Read only |
| `nexus worktree finish ID [--json]` | What removing it would delete, and the merge command | Read only |
| `nexus worktree remove ID [--delete-branch] [--yes --token TOKEN]` | Shows the report and deletes the folder. `--delete-branch` deletes the branch and the commits that are only there | Asks for the word `remove`. `--yes` needs the token of the present report from `finish --json`, so a script cannot say yes to work that it has not seen |

`--folder DIR` names another repository (default: the current folder), `--nexus-data-dir=PATH` (absolute) the data folder.
`nexus --worktree ID "TASK"` runs in the checkout; ID is a worktree id or the id of the thread that owns it. Exit codes:
0 done, 1 refused or failed, 2 wrong usage. In the commands of an agent run, `worktree remove` and `checkpoint restore`
always refuse.

```bash
nexus worktree new builder --thread th_0123456789abcdef
token=$(nexus worktree finish builder-0a1b2c3d --json | jq -r .token)
nexus worktree remove builder-0a1b2c3d --yes --token "$token"
```

## `nexus memory` (SHP-5)

Notes about this repository, shared by its worktrees. Details: [features/repository-notes.md](../features/repository-notes.md).
Every form takes `--folder DIR` (default: the current folder) and `--nexus-data-dir=PATH`.

| Command | What it does | Security |
|---|---|---|
| `nexus memory list [--json]` | The notes, their folder and the switch | Read only |
| `nexus memory show NAME [--json]` | One note | Read only |
| `nexus memory save NAME [FILE \| -] [--replace]` | Saves a note from a file or standard input. `--replace`: write over an existing one | Person only; refuses text with a secret, and more than 32 KiB |
| `nexus memory delete NAME [--yes]` | Deletes a note | Person only; asks for the word `delete`; `--yes` is for scripts |
| `nexus memory search WORDS [--json]` | Notes with these words, best first | Read only, this repository only |
| `nexus memory use on \| off [--index-chars N] [--recall-chars N]` | Notes in agent prompts (default off). `N`: 0..20000; defaults 4000 for `MEMORY.md` and 6000 for notes that fit | Person only. A connected model service then gets them too |
| `nexus memory preview MESSAGE [--json]` | What a prompt with this message would get | Read only |
| `nexus memory proposals [--json]` | Notes that agents proposed, with their text | Read only. The text is a model's: read it before you accept |
| `nexus memory accept ID` / `reject ID` | Makes a proposal a note, or drops it | Person only |
| `nexus memory propose NAME [FILE \| -]` | Puts a note on the list | For agents too; not for `MEMORY.md`; only while the switch is on |

Exit codes: 0 done, 1 refused or failed, 2 wrong usage. "Person only" means that a command of an agent run is refused.

```bash
nexus memory save build-steps.md notes.txt
nexus memory use on --index-chars 2000
```

## `nexus notes` (SHP-6)

Review notes on lines of files, printed as one numbered message. Details:
[features/review-notes.md](../features/review-notes.md). Every form takes `--folder DIR` (default: the top of the current
checkout), `--thread ID` (the notes of that Develop chat; default: the terminal's own) and `--nexus-data-dir=PATH`.

| Command | What it does | Security |
|---|---|---|
| `nexus notes add PATH[:LINE] TEXT [--old]` | Adds a note and quotes the line. `--old`: the line as in the last commit | Person only; no links, no `..`, no lines of files such as `.env`; text with a secret is refused |
| `nexus notes list [--json]` | The notes: new, edited, sent, waiting | Read only |
| `nexus notes edit N TEXT` / `remove N` | Changes or removes a note | Person only |
| `nexus notes prompt [--all] [--keep]` | Prints the message with the new and edited notes, which then count as sent. `--all`: every note; `--keep`: do not count them as sent | Person only; refused with `--thread` while that chat waits for you |
| `nexus notes withdraw` | Takes back notes that wait for a chat's answer to end | Person only |
| `nexus notes clear [--all]` | Removes the sent notes, or all | Person only |

Exit codes: 0 done, 1 refused or failed, 2 wrong usage.

## `nexus traces` (SHP-16)

Finds your agent sessions again in a masked index on this computer. Details:
[features/session-index.md](../features/session-index.md). Everything here is the person's; a command that an agent run started
is refused. Every form takes `--nexus-data-dir=PATH`.

| Command | What it does | Security |
|---|---|---|
| `nexus traces index [--json]` | Reads new and changed sessions; drops those whose file is gone | Reads only the sources that are on |
| `nexus traces search [WORDS] [--json]` | Sessions with all the words, newest first, at most 50; without words the newest | Shows your sessions, masked |
| `nexus traces file PATH [--folder DIR] [--json]` | Sessions that changed that file, also the same path in another folder | PATH is relative, without `..` |
| `nexus traces show KEY [--json]` | What is kept of one session | As above |
| `nexus traces days [--json]` | Sessions and messages of each UTC day | - |
| `nexus traces export` | Receipts as JSON: session, model, days, messages, files changed, tokens | No text, titles, folders or file names |
| `nexus traces sources [claude-code\|codex on\|off]` | Shows or switches the other programs. Default: off | On copies their messages, masked; off deletes the copy |
| `nexus traces delete KEY` or `delete --all [--yes]` | Takes one session out for good, or deletes the index and switches the sources off | `--all` asks for the word `delete`; the sessions themselves stay |

Environment: `CLAUDE_CONFIG_DIR` and `CODEX_HOME`, when those programs keep their files elsewhere. Exit codes: 0 done, 1 refused
or failed, 2 wrong usage.

```bash
nexus traces index
nexus traces file src/parser.rs
nexus traces export > receipts.json
```

## Go back in a session, or fork it (SHP-9)

A stopped session goes back to just before one of your prompts, or goes on in a new worktree with an excerpt you have read;
see [rewind and fork](../features/rewind-and-fork.md). Needs git for `--files` and `fork`, no other rights.

| Command | What it does | Security |
|---|---|---|
| `nexus sessions prompts ID [--json]` | The last 20 prompts, newest first; `files too` marks those with a checkpoint | Read only; shows your prompts |
| `nexus sessions rewind ID [--before N]` | Puts the session back to just before prompt N (default: the newest) and prints that prompt | Refused while a program uses the session |
| `... --files [--yes]` | Puts the files of the whole checkout back first; the state now is saved in a checkpoint | Asks for the words `rewind files`; `--yes` answers it for a script |
| `nexus sessions rewind ID --undo` | Takes the last rewind back, until the next prompt | The session only, not the files |
| `nexus sessions fork ID [--before N]` | Prints a draft excerpt: of all of it, or of what was before prompt N | Read only; secrets are masked as far as their shape is known |
| `nexus sessions fork ID --agent NAME --excerpt FILE` | Makes the worktree `agent/NAME` and a session there that knows the text (at most 32 KiB; `-` reads standard input) | Runs nothing; keeps mode, model, check and budget |

Exit codes: 0 done, 1 refused, 2 wrong usage. A command that an agent run started can list and draft, and is refused for
the rest.

```bash
nexus sessions prompts 0123456789abcdef --json | jq -r '.prompts[] | "\(.n) \(.text)"'
nexus sessions rewind 0123456789abcdef --files
nexus --resume 0123456789abcdef "do it with the parser from lib/ instead"
```

## `nexus usage` (NTI-20)

Tokens per model and per day from saved sessions (endpoint-reported counts). `--days N` (default 30, 0 = all),
`--prices FILE` (JSON prices per million tokens), `--local-free` (unpriced models cost 0). Output JSON has no task
text, folders or endpoints. Details: [features/nexus-usage.md](../features/nexus-usage.md).

```bash
nexus usage --days 7 --local-free
```

## How it is secured

See [features/nexus-agent-cli.md](../features/nexus-agent-cli.md#how-it-is-secure).

## Test evidence

One run (or more) per CLI piece (CLI-10). Feature-level notes are in
[features/nexus-agent-cli.md](../features/nexus-agent-cli.md#test-evidence).

| Piece | What the run shows | Run | Verdict |
|---|---|---|---|
| CLI-1 `nexus-develop` | The board over MCP (DEV-6) | `HistoryTest/runs/2026-12-05_143439Z_nexus-develop-mcp_721c61d` | pass |
| CLI-2 agent loop | Qwen2.5-Coder 7B fixes a bug in ask, auto-edit and plan modes | `HistoryTest/runs/2026-12-07_122936Z_nexus-cli-agent_2de97f9` (1.5B attempts: `..._122000Z_..._2de97f9`, fail) | pass |
| CLI-3 sandbox | Real bubblewrap: writes outside the folder, into `.git` and network refused | `HistoryTest/runs/2026-12-07_205241Z_nexus-cli-agent_6c67b3b` | pass |
| CLI-4 `--live` and CLI-7 `--auto` | A typed line changes the file the model writes; auto pick + cache | `HistoryTest/runs/2026-12-07_211000Z_nexus-cli-agent_8be56f9` | pass |
| CLI-8 sessions | Stopped after 2 steps, runtime restarted, `--resume` to DONE | `HistoryTest/runs/2026-12-07_210100Z_nexus-cli-agent_8be56f9` | pass |
| CLI-2..8 unit tests | agent_* and work_loop tests | `HistoryTest/runs/2026-12-07_211723Z_nexus-cli-agent_8be56f9` | pass |
| CLI-6 `--tools` | Unit tests; real read + held write through nexus-proxy and the MCP gateway | `HistoryTest/runs/2026-12-07_214941Z_nexus-cli-agent_8b0f7b1`, `..._8b0f7b1-2` | pass |
| CLI-5 media | Unit tests; real SD 2.1 image and VITS voice with valid provenance | `HistoryTest/runs/2026-12-07_220622Z_nexus-cli-agent_ce38533`, `..._ce38533-2` | pass |
| NTI-40 `nexus fast` + task `-` | 8 unit tests (`agent_fast`); fast-anything → `nexus` → MOCK scripted model → port verified 33/33; stdin refusals | `HistoryTest/runs/2026-12-12_123946Z_fast-anything-nexus-e2e_74b5306`, `..._124342Z_fast-anything-vendor_74b5306` | pass (plumbing; mock model) |
| NTI-5 `nexus pack` | 9 unit tests (`pack::tests`); 0 of 11 planted fake secrets leak (Repomix 1.19.0: 8); same bytes twice on nexus-engine and `crates/nexus-runtime` | `HistoryTest/runs/2026-12-12_142429Z_claude-rust_8dc80f2`, `..._142515Z_nexus-pack_8dc80f2`, `..._142801Z_nexus-pack_8dc80f2` | pass |
| NTI-23/51/52/63/64/20 | end-to-end gate through the real `nexus` binary and Lean 4.22.0 under bubblewrap, 17/17; `claude-rust-core` lib 432 passed; real Lean gate; Cogentic 12 passed | `HistoryTest/runs/2026-12-12_215942Z_claude-rust_8967f79`, `..._215959Z_claude-rust_8967f79`, `..._220051Z_claude-rust_8967f79`, `..._220105Z_runtime_8967f79` | pass |
| NTI-108 `nexus explain` | 23 unit tests (planted `.git/config` programs never run; range read from git objects); prototype vs library vs `nexus explain` give the same marks on the two NTI-53 study diffs | `HistoryTest/runs/2026-12-13_025649Z_explain-outline_7301dcc`, `..._030001Z_explain-outline-parity_7301dcc` | pass |
| NTI-86 terminal pager | `long_approval_details_are_paged_not_cut` and the whole `claude-rust-core` suite, 457 passed | `HistoryTest/runs/2026-12-12_222635Z_approval-pager_4efaec8` | pass |
| CLI-9 packaging | deb installs `/usr/bin/nexus` + `/usr/bin/nexus-develop`, `--version` from PATH, removed on uninstall | `HistoryTest/runs/2026-12-07_223020Z_claude-rust-package_6a3c510` | pass |

Still for the PC pass: NSIS/MSI install of the programs, CLI-3 Windows Job and macOS Seatbelt, CLI-5 music (MusicGen
licence must be accepted by the owner), CLI-7 pick from the owner's model list.
