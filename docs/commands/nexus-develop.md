# Command reference: `nexus-develop`

The Develop board from a terminal or an MCP client. First piece (`CLI-1`) of the planned `nexus` terminal CLI; see
[the plan](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) and [the Develop tab](../features/develop-tab.md).

Source: `claude-rust/core/src/bin/nexus-develop.rs`. Build: `cargo build -p claude-rust-core --bin nexus-develop`
(from `claude-rust/`).

## Synopsis

```text
nexus-develop [--nexus-data-dir=PATH] show [--project ID] [--json]
nexus-develop [--nexus-data-dir=PATH] converge --project ID --folder DIR [--require-failing-test] [--dry-run] [--json]
nexus-develop [--nexus-data-dir=PATH] act ACTION 'JSON' | -
nexus-develop [--nexus-data-dir=PATH] mcp [--read-only] [--thread=ID]
nexus-develop [--nexus-data-dir=PATH] mcp [--read-only] --channel=NAME
nexus-develop [--nexus-data-dir=PATH] channel list | allow NAME [--actions=a,b] | revoke NAME
nexus-develop [--nexus-data-dir=PATH] actions
nexus-develop [--nexus-data-dir=PATH] coord show [--project ID] [--json]
nexus-develop [--nexus-data-dir=PATH] coord act ACTION 'JSON'
nexus-develop [--nexus-data-dir=PATH] coord queue --project ID [--resource ID] [--json]
nexus-develop [--nexus-data-dir=PATH] --thread=ID coord context
nexus-develop [--nexus-data-dir=PATH] coord export --project ID --to DIR [--privacy public|private]
nexus-develop [--nexus-data-dir=PATH] coord import --project ID --from DIR
nexus-develop [--nexus-data-dir=PATH] locks show [--folder DIR] [--json]
nexus-develop [--nexus-data-dir=PATH] locks claim [--folder DIR] [--minutes N] [--wait SECONDS] PATH...
nexus-develop [--nexus-data-dir=PATH] locks release [--folder DIR] [PATH...]
nexus-develop [--nexus-data-dir=PATH] locks unlock [--folder DIR] LOCK | --holder ID | --all
nexus-develop [--nexus-data-dir=PATH] locks reset [--folder DIR]
nexus-develop [--nexus-data-dir=PATH] budget create [--turns N] [--tokens N] [--seconds N] [--project ID] [--label TEXT]
nexus-develop [--nexus-data-dir=PATH] budget show [ID] [--project ID] [--json]
nexus-develop [--nexus-data-dir=PATH] budget extend ID [--turns N] [--tokens N] [--seconds N]
nexus-develop [--nexus-data-dir=PATH] budget pause|resume|close ID
nexus-develop [--nexus-data-dir=PATH] events list|wait [--after CURSOR] [--project ID] [--thread ID] [--store S] [--kinds a,b] [--limit N] [--timeout S] [--json]
nexus-develop [--nexus-data-dir=PATH] queue offer|list|run|land|withdraw ...
nexus-develop [--nexus-data-dir=PATH] automation list|show|log|example|add|update|approve|run|run-due|pause|resume|rm|dismiss|nudge ...
nexus-develop commands [--area board|coord|window|guards|program] [--json | --file]
nexus-develop docs check|scaffold|index|changes|summary|changelog|runs|roadmap [--root=DIR] [--docs=NAME] [--history=NAME] [--json] [--write]
nexus-develop docs changes --base=REV [--write] [--json]
nexus-develop docs memory-verify DIR
nexus-develop [--nexus-data-dir=PATH] docs threads --project=ID [--hours=N] [--json]
nexus-develop [--nexus-data-dir=PATH] docs settings show|set --project=ID ['JSON']
nexus-develop -h | --help
```

**Privileges:** none; run as your normal user. Root or Administrator is never needed and not recommended, because
the board lives in your own data folder.

## Subcommands and options

| Item | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `show` | – | – | Prints a short summary per project (states, priorities, checks). | Read-only. |
| `show --project ID` | `pj_` + 16 hex | all projects | One project only. | Id format checked. |
| `show --json` | – | off | The whole board (or project) as JSON. | Includes check output tails; do not paste into public places without reading. |
| `act ACTION JSON` | an action name and a JSON object, or `-` to read the JSON (1 MiB max) from stdin | – | Applies one action **as the person** (same validation as the app). | `checkApprove` / `checkRun` are not available here: approval needs the app's native dialog. |
| `mcp` | – | – | Serves MCP over stdin/stdout (JSON-RPC 2.0, one message per line, protocol `2025-06-18`). Tools: `develop_read {projectId?, full?, budgetTokens?}`, `develop_act {action, payload}`. The summary shows at most 40 items per state. | Every MCP call runs **as the model**: cannot remove projects, change routing, approve/run checks, confirm credits or force done. Messages over 1 MiB are refused. A text with a key, a token or a password in it is refused as a whole; the answer never repeats it. A note attached to a thread and a thread summary go into prompts, so they are refused over MCP too. At most 60 changes a minute for all MCP servers of this data folder together (reads do not count). |
| `mcp --read-only` | flag | off | Offers only the read tools. Works with `--thread` and `--channel` too. With any other subcommand it is a usage error (exit 2). | Every board and coordinator change is refused, rule suggestions included, and so are path locks and offers to the merge queue. **It is a guard rail, not a wall:** an agent that can start programs can still run `nexus-develop act`, which acts as you, or edit the file. Reading the inbox shows how many messages wait and does not mark them read. |
| `budgetTokens` in `develop_read` and `coord_read` | whole number, 32-32000 | 1,500 for each project of the summary (1,000 on a channel); 3,250 for the context | Keeps the board summary or the coordinator context below that many tokens. Whole lines are shown, and the last line says how many were left out. A line longer than its whole share, such as instructions in one paragraph, ends at a word with `[...]`. Instructions, items and checks share the budget. | An estimate of 4 characters per token, so a real tokenizer can count more. Not for `full`, `inbox` or `memory`. With a budget no waiting messages are added to the answer. |
| `mcp --thread=ID` | `th_` + 16 hex | off | Binds the model to one thread and adds the [coordinator](../features/coordinator-workflows.md) tools `coord_read {what: context\|inbox\|memory\|full, name?, budgetTokens?}` and `coord_act {action, payload}`. New messages for the thread are appended to every tool result (no polling), except to answers with a budget. | The model acts only as that thread (cannot speak for another, order queues unless it is the coordinator, or take person-only actions). A rule it suggests or a memory note it writes waits for you and is in no prompt until you accept it. Messages are shown with `trust` first; only `trust="person"` is the person. |
| `--class=automation` (with `mcp --thread=ID`) | `agent`, `automation` | `agent` | This session queues for shared resources as automation, behind people and agents, whatever the model asks for. Use it for scheduled or unattended models (SHP-17). | Can only lower the class; `human` is refused. |
| `actions` | – | – | Lists the action names. | – |
| `automation …` | see [below](#automation-steps-with-limits-shp-20) | – | Approved automations with a token and a time limit. | Inside an agent's run only `list`, `show`, `log`, `example` and `nudge` work. |
| `commands` | `--area A`, `--json`, `--file` | all areas, text | Every command with its arguments and where it is ([below](#commands-the-command-catalog-shp-22)). | Read-only; opens no store. |
| `mcp --channel=NAME` | channel name: 1-32 of `a-z 0-9 -`, starting with a letter or digit | off | Serves MCP to a **chat channel bot** (Telegram, Matrix, Signal bridge, …) (`DEV-20`). Same framing as `mcp`; tools `develop_read {projectId?}` (summary only) and `develop_act {action, payload}` limited to the channel's actions. | Refused (exit 1) unless the person ran `channel allow NAME`; the allowance is re-read on **every** message, so `revoke` takes effect at once. Runs as the model actor, at most 20 changes a minute, every call logged (name, action, ok; never the text). Cannot be combined with `--thread`. |
| `channel list` | – | – | Lists allowed channels and their actions. | Read-only. |
| `channel allow NAME [--actions=a,b]` | name; actions from `itemAdd,itemUpdate,itemMove,noteAdd,noteUpdate`, and the tools `quality,reviewFindings` ([SHP-10](#findings-what-an-outside-reviewer-found-shp-10)) | `itemAdd,noteAdd` | Allows a channel (at most 16). Running it again replaces the action list. | Person right: run it yourself. `quality` shows the channel what checks found in your folders. Any other action name is refused; remove/approve/routing are never possible from a channel. |
| `channel revoke NAME` | name | – | Turns the channel off. | Takes effect on the bot's next message. |
| `coord show` | `--project ID`, `--json` | all, text | Roles, statuses and resource queues; also the rules and memory notes that wait for you; `--json` prints the whole coordinator store. | Read-only. JSON holds message texts. |
| `coord act ACTION JSON` | coordinator action + JSON object | – | One [coordinator action](../files/coord-store.md#actions) **as the person** (e.g. `resourceCreate`, `ruleAdd`, `directivePost`, `decisionAnswer`, `settingsSet`, `ruleAccept`, `memoryAccept`). | Person rights: use it yourself, do not hand it to a model. |
| `coord queue` | `--project ID`, `--resource ID`, `--json` | project required | Who holds each shared resource and who waits, with class (human, agent, automation), time left, whether it is stopped, and how often a thread was moved aside (SHP-17). | Read-only; it changes nothing, not even expired leases. Unknown or misspelled flags are refused (exit code 2). |
| `coord context` | needs `--thread=ID` | – | Prints what that thread is told each turn (role, procedure, standing rules, queues, memory index). | Read-only. |
| `coord import` | `--project ID --from DIR` | – | Learns from another project's export: verifies the folder first, then adds each topic note as a read-only `imp-<name>` memory note. | Any verification problem refuses the whole folder; notes are another project's data, shown as imported. |
| `coord export` | `--project ID --to DIR [--privacy public\|private]` | privacy `private` | Writes the project's memory to `DIR` in the shared `docs/project-memory/` layout plus `manifest.json` (SHA-256 per file). | `DIR` must exist, be absolute and not a link; only generated file names are written; a link in place of a file is refused. Both levels remove keys, tokens and passwords; `public` also removes e-mail addresses, home folders, private addresses and the other `R01`-`R10` rules of the settings share. A text that still holds a secret afterwards is left out and says so. No rule finds everything: read a `public` export before you commit it. |
| `work` | `--project ID --check ID --root DIR --goal TEXT --endpoint URL --model NAME` | – | The local-model work loop (`CWF-10`, `crate::work_loop`): the model plans up to 6 board items, worker threads (1-4) write one item each in a fresh context, the approved check decides, failures go back. The run adds its threads to the project's board (one for the run, one per worker below it) and closes them when it ends; the project's coordinator stays the one you chose. When no project file changed since a round the check already judged (SHA-256 over every file, skipping .git/target/node_modules/__pycache__/.venv), that result is replayed instead of running the check again and the workers are told nothing changed (arena AR-15). `PYTHONDONTWRITEBYTECODE=1` is set for the check so stale bytecode never judges a rewritten file. Prints a JSON report (`editsApplied`, `checksReplayed` among the counts); exit 0 when the check passed. | Runs **only** the check you approved in Develop (its argv + work folder digest must match), without a shell, environment cleared except PATH/HOME/LANG. Model files are written only to the item's paths inside `DIR`, never to the check's own files, never through links. `--endpoint` must be https or http on 127.0.0.1/localhost; a key comes only from `NEXUS_WORK_API_KEY`. |
| `work --workers N` | 1-4 | 2 | Worker threads (items are handed out in turn). | Bounded. |
| `work --rounds N` | 1-5 | 3 | Check rounds; after a failure the check output (as data) goes to every worker. | Bounded. |
| `work --max-tokens N` | 64-8192 | 1024 | Answer length per model call. | Bounded. |
| `work --map-chars N` | 0-32768 | 0 (off) | DEV-10, projects larger than the model's context: a "project map" of up to N characters (function/class signatures of the other source files with their first doc line, the most relevant files and lines first) goes to the planner and to each worker, so a worker can use code it does not see in full. Recommended 4000-8000. | Bounded walk (4,000 files, depth 8, 512 KiB per file), no links followed (CWE-59, CWE-400); file text is shown as data. |
| `work --warm` | flag | off | `CWF-15`: on `nexus-runtime`, each worker keeps its KV after an answer (`nexus_linger_secs` 300) and resumes it on its next round (`nexus_resume`), so the shared prompt prefix is not prefilled again; prints `warm: N prompt tokens resumed` to stderr. Answers are the same as without it (the runtime reuses only identical prefixes). Use only with `nexus-runtime`: other OpenAI-compatible servers may refuse the extra fields. Measured -34% seconds per model call on Qwen2.5-Coder 1.5B. | Linger ids are single-use 128-bit ids issued to this client only; only a 32-hex id is kept and sent back (CWE-20). |
| `work --whole-files` | flag | off | DEV-10 comparison switch: show every item file whole and accept only whole-file `FILE:` answers, as before delta repair. Without it, a file longer than 12 KiB is shown as an outline (its top-level `def`/`class`/`fn` lines with line numbers) plus the blocks that mention the item's words, and the worker changes it with `EDIT: <path>` blocks (`<<<<<<< SEARCH` exact lines `=======` new lines `>>>>>>> REPLACE`, at most 16 per answer); a SEARCH that matches zero or several times is refused and the reason goes back to the worker next round. | EDIT paths pass the same checks as `FILE:` writes (safe relative path, item's own files only, check files protected, no links followed, 2 MiB cap; CWE-22, CWE-59). |
| `work --candidates N` | 1-8 | 1 (off) | ACC-1, accuracy over speed: when a round's check fails, ask up to N-1 more **sampled** answers per worker item (seed per round/item/try), apply each, run the approved check, keep the first that passes and roll the files back otherwise. Report adds `candidateCalls`, `candidateWins`. Measured on 80 LCB easy problems with Qwen2.5-Coder-1.5B: 13.75% → 42.5% pass; all 80 problems together took about 2.75x the time and 3.8x the tokens. A problem whose first answer passes costs nothing extra, so one whose first answer fails costs more than this average ([feature page](../features/accuracy-modes.md)). | Bounded (8). Each candidate runs only the approved check, same file rules as `FILE:`/`EDIT:` answers; files are snapshotted and restored byte for byte, so a failed candidate leaves nothing behind (CWE-20, CWE-22). |
| `work --candidate-temperature T` | 0-2 | 0.8 | Sampling temperature for the extra candidates (the first answer keeps 0.2). | Clamped and sent with 3 decimals. |
| `runner` | `--project ID --threads ID[,ID..] --endpoint URL --model NAME` | – | Background thread runner (`CWF-14`, `crate::coord_runner`): keeps 1-16 coordinator threads alive without a window. It waits for `message` events ([`events`](#events-wait-for-a-change-shp-13)) and, only when one of its threads has unread mail, runs that thread's next turn on the model (coordination context + trust-labelled new messages). The model acts through ```` ```nexus-coord ```` JSON blocks: `reply {to, text, status?}`, `send`, `statusSet`, `queueJoin`, `queueLeave`, `release`, `renew`, `decisionAsk`, `ruleSuggest`, `memoryWrite`, `relay`. Text outside blocks goes to the coordinator as a note. A turn that dies or fails after it took its messages is held for review ([SHP-11](../features/durable-turns.md)). Threads without a role get a worker role. Prints `{"turns", "modelCalls"}` at the end. | Each block is applied as `Who::Model{thread}`: no speaking for other threads, no person-only actions (rules, directives, resources, settings, decision answers), store send limits apply. Allow-list first (CWE-20); 8 blocks per answer, 6 turns per thread per minute (CWE-400). Runs no commands. Endpoint and key rules as for `work`. |
| `runner --max-turns N` | whole number | 0 (forever) | Stop after N turns in total. | – |
| `runner --once` | flag | off | One pass over the threads' unread mail, then exit (for scripts and cron-free tests). | – |
| `runner --max-tokens N` | 64-8192 | 1024 | Answer length per model call. | Bounded. |
| `runner --budget ID`, `work --budget ID` | `bg_...` | none, or the inherited one | `SHP-14`: every model call is paid from this [budget](../features/task-budgets.md). When it is used up the command stops with exit code 1 and says how to go on; `work` leaves its items blocked, `runner` leaves unread messages unread. | Inside a budgeted run another budget is refused (CWE-770). |
| `runner --show-answer` | flag | off | Writes each raw model answer to stderr (debugging). | The answer may repeat message text: keep such logs local. Control characters are escaped (CWE-117). |
| `--nexus-data-dir=PATH` | absolute path | Linux `$XDG_DATA_HOME` or `~/.local/share` + `/dev.nexusengine.nexus-desktop`; macOS `~/Library/Application Support/dev.nexusengine.nexus-desktop`; Windows `%APPDATA%\dev.nexusengine.nexus-desktop` | The NEXUS Desktop data folder (Develop › Project shows the exact path). | Relative paths are refused (CWE-427). |
| `-V`, `--version` | – | – | Prints `nexus-develop <version> (<build>)` and exits 0; `<build>` is the start of the Git commit it was built from, or `unknown` (used by the installer packaging, CLI-9). | – |
| `-h`, `--help` | – | – | Usage. | – |

**Coordinator actions:** `roleSet`, `statusSet`, `send`, `relay`, `personSay`, `inbox`, `resourceCreate`,
`resourceRemove`, `queueJoin`, `queueLeave`, `queueOrder`, `release`, `renew`, `ruleAdd`, `ruleSuggest`, `ruleAccept`,
`ruleRetire`, `decisionAsk`, `decisionAnswer`, `decisionWithdraw`, `directivePost`, `settingsSet`, `memoryWrite`,
`memoryRemove`, `memoryAccept`, `memoryDecline` (fields in [the coordinator store reference](../files/coord-store.md)).

**Environment variables read:** `HOME`, `XDG_DATA_HOME` (Linux), `APPDATA` (Windows), only to find the default data
folder. **Exit codes:** `0` ok, `1` refused or failed (message on stderr), `2` usage error.
**Files of the MCP limits** (in `<data folder>/develop/`): `mcp-rate-limit.json` (60 changes a minute) and
`channel-rate-NAME.json` (20 a minute for one channel). They outlast a restart. A damaged file counts as a full minute.
**Output:** `show` prints text or JSON; `act` prints `{"ok":true,"value":…,"rev":N}`; `mcp` prints JSON-RPC lines.

## `locks`: which agent changes which path (SHP-1)

Agents ask for a path before they change it; see [agent path locks](../features/agent-path-locks.md). The locks are an
agreement between agents, not protection. These commands act as **you**. Models use the MCP tool `path_locks`, which
exists only on a server started with `--thread=ID` and acts only for that thread.

| Command or option | Argument | Default | What it does | Security |
|---|---|---|---|---|
| `locks show` | – | – | Who holds which path until when, and who waits. | Read-only. |
| `locks claim PATH...` | 1 to 32 paths in the folder; `.` is the whole folder | – | Locks the paths for you: all or none. | Agents leave them alone; other programs do not ask. |
| `locks release [PATH...]` | your paths | all of yours | Gives them back. | Only your own locks. |
| `locks unlock LOCK` | the `lk_...` id from `show` | – | Takes one lock away from its holder. | That agent may still be working on the file. Noted in the audit log (NIST AU-2). |
| `locks unlock --holder ID` / `--all` | `th_...`, `run_...` or `person` | – | Takes all locks of one holder, or all locks of the folder, away; their places in line too. | As above. |
| `locks reset` | – | – | Moves the lock table aside as `.damaged.json` and starts an empty one. For a table that cannot be read. | Takes every lock of that folder away, also from a readable table. |
| `--folder DIR` | folder | the current folder | Which project folder. | Must exist. |
| `--minutes N` | 1-60 | 15 | When your lock ends. | Bounded. |
| `--wait SECONDS` | 1-3600 | do not wait | Waits in line that long. A wait that can never end is refused at once. | Bounded. |
| `--json` | flag | text | The table as JSON. | – |

Exit codes: `0` done, `1` refused (the path is taken, a bad path, a damaged table), `2` wrong use.

## `overlap`: who plans to change what (SHP-4)

Shows early that agents in different worktrees plan to change the same code; see
[overlap reports](../features/overlap-reports.md). A hint: it stops nothing. No special rights needed.

| Command | What it does |
|---|---|
| `overlap announce PATH.. [--symbol NAME]` | Say what you plan to change (paths below the current folder; `.` is all of it). Prints who else plans the same |
| `overlap withdraw [PATH..]` | End your plans in this checkout; without a path all of them |
| `overlap report [--json]` | All plans of the repository, and where two of them meet |
| `overlap staged [--json]` | Your staged files that somebody in another checkout plans to change |
| `overlap clear KEY` | Drop an announcer that is gone; KEY is from `report` |

`--folder DIR` names another checkout (default: the current folder). Exit codes: 0 done, also when plans meet; 1 refused; 2 wrong usage.
`report` shows folder paths of your computer, so look at the text before you share it.

MCP tool `overlap` (only with `--thread=ID`): `{op: announce | report | staged | withdraw, paths?, symbol?, folder?}`. With
`--read-only` only `report` and `staged`. It acts as the bound thread and cannot drop the plans of others.

```bash
nexus-develop overlap staged --json | jq -r '.hits[].path'
```

## `dream`: sum up the day (SHP-25)

Turns what a project's coordinator noted lately into memory proposals; see [sum up the day](../features/day-consolidation.md).
The person's: a command that an agent run started is refused.

| Command | What it does |
|---|---|
| `dream run --project ID [--hours N]` | Looks back N hours (1 to 168, default 24) and proposes notes. Prints `{proposed, left, by, why}` |
| `dream show --project ID` | The settings as JSON |
| `dream set --project ID [--daily HH:MM \| --off]` | Once a day from that time (UTC), or not (default) |
| `dream set --project ID --endpoint URL --model NAME [--budget ID]` | A model writes the notes. Only `http` on this computer; without a budget it is not limited beyond one call of 5 minutes and 1,500 tokens |
| `dream set --project ID --rules` | Fixed rules again, no model |
| `dream run-due` | Runs what is due, in all projects. For a timer, for example every 15 minutes |

Exit codes: 0 done, 1 refused or a run failed, 2 wrong usage. When the model gives no answer, the rules are used and `why` says so.

```bash
nexus-develop dream run --project pj_0123456789abcdef
nexus-develop dream set --project pj_0123456789abcdef --daily 02:00
```

## `findings`: what an outside reviewer found (SHP-10)

Findings of a review that ran outside NEXUS, for you to look at; see
[review service](../features/review-service.md). They wait in Develop, Plan, Triage. No special rights needed.

| Command | What it does |
|---|---|
| `findings add --project ID [FILE \| -] [--reviewer NAME]` | Reads JSON or a SARIF report (1 MiB, 50 findings) from the file or standard input. One bad finding and nothing is added |
| `findings list --project ID [--json]` | The findings that you have not taken out of Triage |

JSON: `{"findings": [{"title", "severity", "detail"?, "path"?, "line"?, "cwe"?}]}`, or only the list. `severity` is `critical`,
`high`, `medium`, `low` or `info`; `path` is relative to the project. Exit codes: 0 done, 1 refused, 2 wrong usage.

MCP tools, with `--thread=ID`, or for a channel that you allowed them by name (then `projectId` is required):

* `quality {op: plan | findings, kind?, folder?}`: the checks that fit the folder, or what their SARIF reports say. It starts
  nothing. Also with `--read-only`. At most 10 calls a minute.
* `review_findings {findings, reviewer?}`: as `findings add`. Not with `--read-only`.

```bash
semgrep --config auto --sarif > review.sarif
nexus-develop findings add --project pj_0123456789abcdef review.sarif --reviewer semgrep
nexus-develop channel allow my-app --actions=quality,reviewFindings
```

## `budget`: what agents may spend (SHP-14)

See [task budgets](../features/task-budgets.md). These commands act as **you**. Inside a run that has a budget they are
refused, except `show`.

| Command or option | Argument | Default | What it does | Security |
|---|---|---|---|---|
| `budget create` | at least one limit | – | Makes a budget and prints its id. | At most 200 budgets. |
| `budget show [ID]` | `bg_...` | all | Used, limit and state. | Read-only. |
| `budget extend ID` | at least one limit | – | Adds to limits that the budget has. | Lets agents spend more. Audited (NIST AU-2). |
| `budget pause ID` / `resume ID` | `bg_...` | – | No new calls, and calls again. A call that is running still ends. | Audited. |
| `budget close ID` | `bg_...` | – | Ends it for good. | Audited. |
| `--turns N` | 1-100000 | no limit | Model calls. | The exact limit. |
| `--tokens N` | 1-10000000000 | no limit | Tokens the server reports, else estimated. | Can end a little over the limit. |
| `--seconds N` | 1-31536000 | no limit | Model time. | Each request gets what is left as its time limit. |
| `--project ID` | `pj_...` | none | Shows the budget with this project; with `show`: this project's budgets and those without a project. | – |
| `--label TEXT` | up to 100 characters | `budget` | A name for you. | Control characters are refused (CWE-150). |
| `--json` | flag | text | The budgets as JSON. | – |

**Environment:** `NEXUS_BUDGET_ID` is set by a budgeted run for the programs it starts; do not set it yourself.
Exit codes: `0` done, `1` refused, `2` wrong use.

## `events`: wait for a change (SHP-13)

Tells scripts and agents that the board, the coordinator or the merge queue changed, so they never poll. No special rights;
read-only. How it works: [Develop events](../features/develop-events.md).

| Option | Values | Default | What it does |
|---|---|---|---|
| `list` | – | – | Prints the events after the cursor at once. |
| `wait` | – | – | Returns as soon as a matching event exists, or at the timeout. Without `--after` it waits for what happens from now on. |
| `--after` | `INSTANCE:SEQ` from an earlier answer | start of the file (`list`), now (`wait`) | Only newer events. |
| `--project` | `pj_` + 16 hex | all | Only this project. |
| `--thread` | `th_` + 16 hex | all | Only events that touch this thread or were caused by it. |
| `--store` | `board`, `coord`, `queue` | all | Only this store. |
| `--kinds` | up to 32 action names, separated by commas | all | For example `message,itemMove,landed`. |
| `--limit` | 1-500 | 500 | Most events in one answer; `more` says that there are others. |
| `--timeout` | 0-86400 seconds | 60 | `wait` only. |
| `--json` | flag | off | `{cursor, reset, more, events[]}`. |

Exit codes: 0 something new (`list`: read), 3 nothing new before the timeout, 4 the cursor is from an older event file (read
the stores once, go on from the new cursor), 1 failed, 2 wrong usage.

```sh
C=$(nexus-develop events list --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["cursor"])')
nexus-develop events wait --after "$C" --kinds landed --timeout 3600 && echo "something landed"
```

MCP (`mcp --thread=ID` only): `events_wait {after?, kinds?, mine?, timeoutSecs?: 0-50}`, always limited to the thread's own
project (NIST AC-4, CWE-639). Events hold ids and action names, no texts.

## `queue`: local merge queue (SHP-24)

Tests offered commits together and lands them on a local branch. It never pushes. How it works and how it is secured:
[merge queue](../features/merge-queue.md). Run it as your normal user. These commands act **as the person**; do not hand
them to a model, give it the MCP tool instead.

| Command and option | Values | Default | What it does | Security notes |
|---|---|---|---|---|
| `offer --project ID --repo DIR --commit REV --title TEXT` | ids, a folder, a commit id, branch or `HEAD`, up to 200 characters | – | Offers one exact commit. | The commit is resolved now; a branch that moves later changes nothing. |
| `offer --target BRANCH` | a local branch | `main`, else `master` | The branch it is for. | – |
| `offer --thread ID` | `th_` + 16 hex | the person | Offers for a thread of that project; it gets the messages. | – |
| `list [--project ID]` | – | all queues | Shows offers, states, reasons and conflict files. | Titles, names and output come from offered code. |
| `run --repo DIR` | a folder of the repository | – | Tests the waiting offers of one branch. | Runs the approved check on offered code. |
| `run --target BRANCH` | a local branch | the branch of the first waiting offer | – | – |
| `run --check ID` | `ck_` + 16 hex | the check of the last run | – | Refused when it is not approved, or changed since. |
| `run --max-checks N` | 1-64 | 16 | Most check runs in this run. | Bounds time (CWE-400). |
| `run --sandbox auto\|on` | `auto`, `on` | `auto` | `auto` uses the sandbox when there is one. `on` refuses without one. | **On Windows there is none: with `auto`, offered code runs with your rights.** |
| `run --allow-net` | flag | off | The check may use the network. | Offered code could send data out. Use it only when the check needs it. |
| `land --repo DIR [--target BRANCH]` | – | the only ready branch | Moves the local branch to the tested commits and prints the push command. | Refuses when the branch moved or its checkout has changes. |
| `withdraw OFFER` | `of_` + 16 hex | – | Takes an offer back. | – |
| `--json` | flag | off | JSON instead of text, for every command. | – |

Exit codes: 0 done, 3 the run ended but offers were returned or still wait, 1 refused or failed, 2 wrong usage. Progress of
`run` goes to stderr.

```sh
nexus-develop queue offer --project pj_0123456789abcdef --repo . --commit HEAD --title "Retry limit"
nexus-develop queue run --repo . --check ck_0123456789abcdef --sandbox on && nexus-develop queue land --repo .
```

MCP (`mcp --thread=ID` only): `merge_queue {action: offer|list|withdraw, commit?, title?, target?, folder?, offerId?}`. The
model sees and withdraws only its own offers and can offer only from repositories in the project's folders. It cannot run
or land (NIST AC-6).

## `automation`: steps with limits (SHP-20)

Fixed steps (pull, check, agent) that run only as you approved them. Fields of the definition and rules:
[features/automations.md](../features/automations.md).

| Command | What it does |
|---|---|
| `list [--project ID] [--json]` | All automations with their state and plan. |
| `show ID [--json]` | What it does, step by step, its open question and its SHA-256. |
| `log ID [--json]` | The last 50 runs with steps, tokens and a redacted log. |
| `example` | Prints a definition to start from. |
| `add FILE`, `update ID FILE` | Saves a definition (64 KiB at most; `-` reads standard input). A changed text loses its approval. |
| `approve ID` | Shows it and waits for a typed `yes`. Refused without a terminal. |
| `run ID [--json]` | Starts an approved automation and waits for its end. |
| `run-due` | Runs what the plan says is due. For cron, a systemd timer or Task Scheduler. |
| `pause ID`, `resume ID` | Pause stops the plan and ends a run that is on its way. |
| `rm ID`, `dismiss ID` | Removes it with its runs; dismisses its question. |
| `nudge ID [TEXT]` | Leaves a question for the person. Starts nothing; also for agents. |

Environment: `NEXUS_API_KEY`, the key of the agent steps' endpoint, never stored. Exit codes: 0 done, 1 refused or failed,
2 usage, 3 the run ended but did not pass. The store is `develop/automations.json` in the data folder.

```bash
nexus-develop automation run au_0123456789abcdef --json | jq .result
*/10 * * * * nexus-develop automation run-due      # a line for crontab
```

## `needs-you`: what waits for you (SHP-19)

What waits for you over all projects, then what runs, then what is done ([page](../features/needs-you.md)). No special
rights: it reads and writes the NEXUS data folder of your user.

| Form | What it does | Security |
|---|---|---|
| `nexus-develop needs-you [--project ID] [--all] [--json]` | The list. `--project` keeps one project (rows without a project stay); `--all` also shows snoozed rows; `--json` prints `{rows, waiting, snoozed, unread, notice}` | Texts are redacted and cut; an agent may look |
| `needs-you answer KEY (NUMBER \| TEXT)` | KEY is in the list. A decision takes the number of an option, from 1; a question takes a text | Counts as your word. Refused for a program that an agent started |
| `needs-you snooze KEY [--for TIME]` | Hides the thread until it asks something new. TIME: `5m` to `30d` | Same |
| `needs-you wake KEY` | Shows it again | Same |

Exit codes: 0 done, or nothing waits; 3 the list has something that waits; 1 failed; 2 usage.

```bash
nexus-develop needs-you || test $? -eq 3
nexus-develop needs-you --json | jq -r '.rows[] | select(.state == "waiting") | .key'
```

## `mods`: UI mods (SHP-21)

Status items, side panels and palette commands from JSON files ([page and format](../features/ui-mods.md)). No special
rights: it reads the `mods` folder of your NEXUS data folder and writes which ones are on.

| Form | What it does | Security |
|---|---|---|
| `nexus-develop mods [list] [--json]` | Every mod, what it adds and whether it is on. `--json` prints `{folder, leftOut, mods}` | Names the real command behind each label |
| `mods folder` | Prints the folder for `NAME.json` files | |
| `mods example` | Prints a mod to start from | |
| `mods check FILE` | Checks a file (`-` = standard input) | Switches nothing on |
| `mods on NAME` | Switches it on for the text the file has now | Refused for a program that an agent started; a changed file is off again |
| `mods off NAME` | Switches it off | Same refusal |

Exit codes: 0 done, 1 refused or failed, 2 usage.

```bash
mkdir -p "$(nexus-develop mods folder)"
nexus-develop mods example > "$(nexus-develop mods folder)/release.json"
nexus-develop mods on release
nexus-develop mods list --json | jq -r '.mods[] | select(.changed) | .name'     # changed since you said yes
```

## `commands`: the command catalog (SHP-22)

Lists every Develop, Coordinator and guard-rail command: title, arguments, whether only the person may use it, and where
it is in the terminal, over MCP and in the desktop's palette. A place without the command shows the reason.
See [features/command-catalog.md](../features/command-catalog.md).

| Option | Values | Default | What it does |
|---|---|---|---|
| `--area A` | `board`, `coord`, `window`, `guards`, `program` | all | Only this part. |
| `--json` | – | off | `{"version":1,"commands":[...]}` instead of text. |
| `--file` | – | off | The desktop's copy of the whole table (`claude-ui/src/shared/command-catalog.json`); `--area` has no effect. |

Exit codes: 0, or 2 for an unknown option or area. No environment variables. In the text, `[name: kind]` may be left out.

```bash
nexus-develop commands --area coord
nexus-develop commands --json | jq -r '.commands[] | select(.personOnly) | .id'
nexus-develop commands --file > claude-ui/src/shared/command-catalog.json
```

## `docs`: the documenter and summaries

Added 2026-12-07 (plan [`DOC-8`](../roadmap/DOCUMENTER-AND-SUMMARIES-PLAN.md), feature page
[documenter](../features/documenter.md)). Works on any project folder; the data folder is only used by `settings`.
Nothing is written unless `--write` is given, and nothing is ever overwritten (new files only, a dated section at the
top of the changelog / security log, or the region between `nexus-docs:index` markers).

| Item | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `docs check` | – | – | Layout findings `DK-C01`..`DK-C09` (missing index/changelog/security log, missing page folders, pages not in the index, broken index links, feature pages missing sections, changelog not newest first, security-log entries missing fields or still drafts, links to missing HistoryTest runs, scripts without a command page). Exit `1` when an `error` finding exists. | Read-only. Document text is cleaned of control/bidi characters before it is printed (CWE-117). |
| `docs scaffold` | `--name=TEXT` | folder name | Lists (or with `--write` creates) the layout: `docs/README.md` with index markers, `CHANGELOG.md`, `SECURITY-LOG.md`, `_TEMPLATE.md` pages for features/commands/configuration/files, `roadmap/ROADMAP.md`, `HistoryTest/README.md`. | New files only (`O_EXCL`); an existing file is never touched. |
| `docs index` | – | – | Prints (or with `--write` saves) a generated table of the layout's pages that the index does not link yet, between `<!-- nexus-docs:index:start -->` and `:end -->` in `docs/README.md` (appended once when the markers are missing). | Only the marked region is replaced; `\|` escaped in cells (CWE-74). |
| `docs changes` | `--base=REV` (required) | – | Drafts from `git log`/`git diff BASE..HEAD`: a dated changelog section (Added/Changed/Removed/Areas/Commits/Evidence; Areas counts the files per code area, e.g. `crates/nexus-runtime`: 3 added, 2 changed, DOC-15), stub pages for new top-level scripts, `src/bin/*.rs` and config files, and a security-log DRAFT when security-relevant paths changed. `--write` inserts them; `--json` prints them. | `REV` must be a plain revision (no leading `-`, no `..`), git runs with a fixed argument list and `core.fsmonitor=false` (CWE-78, CWE-88). Drafts are marked `TODO(docs)` / `TODO(security)` and `docs check` reports them until a person finishes them. |
| `docs summary` | `--days=N`, `--model-prompt` | 7, off | Project summary in Markdown (or `--json`): what it is (README), docs coverage, roadmap totals, changelog sections and HistoryTest runs in the window, security-log totals, layout findings. Extractive: no model writes it. `--model-prompt` prints instead the DOC-12 prompt that asks a model for a short overview from this summary (nothing is sent; paste it into a chat or use the Docs panel button). | Read-only. The prompt fences the summary and names it as data, not instructions (OWASP LLM01); lines are cleaned (CWE-117) and the digest is capped at 24,000 characters (CWE-400). |
| `docs changelog` | `--since=YYYY-MM-DD`, `--limit=N` | all, 20 | Changelog digest as JSON (sections with item counts per kind and evidence links). | Read-only. |
| `docs runs` | `--since=YYYY-MM-DD` | all | Run digest from `HistoryTest/INDEX.csv` as JSON (verdicts, top areas, latest failed or partial runs). | Read-only; CSV parsed with quotes (RFC 4180). |
| `docs roadmap` | `--json`, `--totals` | text | Roadmap census with the same rules as P2P-AI `scripts/universal_roadmap_inventory.py` (Sources table of `docs/roadmap/UNIVERSAL-ROADMAP.md`, else every page in `docs/roadmap/`), task ids and goal rows (`G-nn`). | Source links that leave the project or pass a link are refused (CWE-22/59). |
| `docs memory-verify DIR` | a `docs/project-memory/` folder | – | Checks a project-memory copy (`nexus-project-memory/v1`): allow-listed names, SHA-256 of every listed file, unlisted files, links, caps; lists the topic notes as data. Exit `1` on any problem. | Integrity check (NIST SI-7); notes are untrusted text from another project. |
| `docs threads` | `--project=ID`, `--hours=N`, `--json` | 24 h | One folded summary of the project's coordinated threads (DOC-13): each thread once with its latest status and progress, hand-offs/turns/expired leases and open decisions since then, resource holders and queues. Reads the coordinator store in the data folder. | Read-only. Model-written message texts are cleaned, truncated and shown with their trust level (OWASP LLM01). |
| `docs settings show` | `--project=ID` | – | Prints the project's documenter settings (`nexus-docs-settings/1`). | Read-only. |
| `docs settings set` | `--project=ID 'JSON'` | – | Saves settings **as the person** ([docs settings store](../files/docs-settings-store.md)). | Person-only; not reachable from `mcp` (NIST AC-6). |
| `--root=DIR` | folder | current folder | The project folder. Canonicalised once; must be a folder. | Links below it are never followed. |
| `--docs=NAME`, `--history=NAME` | relative name | `docs`, `HistoryTest` | Layout folder names. | 1..4 parts of `[A-Za-z0-9._-]`, no `..`. |

Examples:

```bash
# What is missing in this repository's docs?
nexus-develop docs check --root="$PWD"
# Start the layout in a new project (dry run first, then create)
nexus-develop docs scaffold --root="$HOME/src/my-app" --name="My app"
nexus-develop docs scaffold --root="$HOME/src/my-app" --name="My app" --write
# Draft the changelog for everything since the last release tag, then insert it
nexus-develop docs changes --base=v1.2.0
nexus-develop docs changes --base=v1.2.0 --write
# One-page project summary for the last two weeks
nexus-develop docs summary --days=14
nexus-develop docs summary --model-prompt > overview-prompt.txt   # DOC-12: prompt for a model-written overview
# Roadmap totals in the census format, and a project-memory integrity check
nexus-develop docs roadmap --totals
nexus-develop docs memory-verify "$PWD/docs/project-memory"
```

## `audit`: security, optimization and latency plans

Added 2026-12-07 (plan [`QAH-2`](../roadmap/QUALITY-HUB-PLAN.md), feature page [quality hub](../features/quality-hub.md)).
Read-only: lists the project folder (no file content is read), looks up tools on `PATH` without running them, and
prints. Needs no data folder.

| Item | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `audit plan` | `--json` | text | Stacks found (with their shallowest folders), and per kind (security, optimize, latency) the catalog tools that fit, with the exact command, work folder, installed or missing, network use; reference counts. `--json` prints schema `nexus-audit-plan/1` including the three review prompts. | Commands are catalog constants; folder names only become work folders after `check_rel` (CWE-22, CWE-78/88). Links skipped (CWE-59); walk capped at 30,000 entries, depth 6 (CWE-400). |
| `audit prompt` | `--kind=security\|optimize\|latency` (required) | – | Prints the AI review prompt for that kind (paste it into any model, or use Develop › Quality which adds check results). | The prompt names repository text as data (OWASP LLM01). |
| `audit findings` | `--json` | text | Reads the SARIF reports (`nexus-audit-<tool>.sarif`) that the catalog tools wrote in their work folders and prints each finding: level, CWE ids, file:line, rule, message (`--json`: schema `nexus-audit-findings/1`). | Only fixed report names under planned folders, no links, 8 MiB cap, JSON only (CWE-22/59/400/502). |
| `audit links` | `--kind=K` | all kinds | Tab-separated references that apply to the stacks: kind, stack, title, URL. | Constant https URLs. |
| `audit head` | – | – | Prints the commit the folder's current branch points at (QAH-15; what the after-commit re-audit compares). Exit 1 when the folder is not a plain git checkout or has no commit. | Reads `.git/HEAD`, the ref file or `packed-refs` only; git is not run (no hooks or config, CWE-78); ref names allow-listed before they become paths (CWE-22); links on the way refused (CWE-59); reads capped (CWE-400). |
| `audit gitignore` | `--write` | dry run | Says whether `.gitignore` ignores the audit reports; with `--write` appends `# NEXUS audit reports` + `nexus-audit-*.sarif` (QAH-16). | The only `audit` command that writes: append only, a constant line, a linked `.gitignore` is refused (CWE-59), a missing one is created with O_EXCL (CWE-367). |
| `--root=DIR` | folder | current folder | The project folder; canonicalised once. | Must be a folder. |

Exit codes: `0` ok, `1` folder missing, `2` usage (unknown subcommand or kind).

```bash
# Which scanners fit this repository, and are they installed?
nexus-develop audit plan --root="$PWD"
# The security review prompt for a model of your choice
nexus-develop audit prompt --kind=security --root="$HOME/src/my-app"
# Language-specific references for latency work, as TSV
nexus-develop audit links --kind=latency
# Keep the scanners' SARIF reports out of git (dry run first)
nexus-develop audit gitignore --root="$PWD" && nexus-develop audit gitignore --root="$PWD" --write
```

## `converge`: compare the code with the plan (NTI-82)

Added 2026-12-13 (plan [`NTI-82`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md), feature page
[Converge](../features/develop-converge.md)). Compares the folder with the acceptance lines (`file:`, `symbol:`,
`test:`, `text:`, `check:`) of the project's plan, todo, goal and roadmap items and, unless `--dry-run`, adds one
`Left: <title>` triage item for each item that is not built yet. Runs **as the person**.

| Item | Argument | Default | What it does | Security notes |
|---|---|---|---|---|
| `--project ID` | `pj_` + 16 hex (required) | – | The board project whose items are checked. | Id format checked before the board is read; exit 2 otherwise. |
| `--folder DIR` | existing folder (required) | – | The project's code. Resolved once (`canonicalize`) and must be a directory. | Read only: no command, build or test runs (CWE-78); links not followed, secret files skipped, reads stay inside (CWE-59, CWE-22); 100,000 names, 1 MiB per file, 48 MiB in total (CWE-400). |
| `--dry-run` | flag | off | Report only; the board is not written (same revision after). | – |
| `--require-failing-test` | flag | off | For a left item with no `test:` line, the new item's first checklist line asks for a failing test first. | – |
| `--json` | flag | text | Prints `{ok, converge: report, rev}` (fields in the feature page). Text output: one summary line, a note when code files were not read or the folder was cut, then each left item with its missing lines and why. | The report holds item titles and file paths from the board and folder; read before sharing. |

Exit codes: `0` ok, `1` unknown project or board error, `2` usage (unknown flag, bad project id, `--folder` not an
existing folder). Environment: none read. Converge never changes or closes an existing item; a second run does not add
an item again while the first "Left:" item is open.

```bash
# What is left, without changing the board
nexus-develop converge --project pj_0123456789abcdef --folder "$HOME/src/shop" --dry-run
# Add the Left items; ask for a failing test first where an item names no test
nexus-develop converge --project pj_0123456789abcdef --folder "$HOME/src/shop" --require-failing-test
# Machine-readable report, e.g. for a script that counts left items
nexus-develop converge --project pj_0123456789abcdef --folder "$PWD" --dry-run --json | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["converge"]["left"]))'
```

In the desktop window the same report comes from Develop › Plan · Todos · Goals · Roadmap › **Converge with the
code** (bridge action `converge`); a model may ask for it only inside the project's Bypass permissions window. Not
offered over `mcp`.

## Actions

`projectCreate`, `projectUpdate`, `projectRemove`, `threadCreate`, `threadUpdate`, `threadRemove`, `noteAdd`,
`noteUpdate`, `noteRemove`, `itemAdd`, `itemUpdate`, `itemMove`, `itemRemove`, `checkAdd`, `checkUpdate`,
`checkRemove`, `checkRevoke`, `creditAdd`, `creditUpdate`, `creditRemove`, `routingSet`, `activityClear`.
Fields of each are in [the board file reference](../files/develop-board.md).

`nexus-develop commands --area board` lists them with their arguments, and `nexus-develop --help` names them all.

`boardImport` (G-20, 2026-12-08, person only, not offered over MCP) reads the P2P-AI IDE Agent workspace's export
(`develop-export/v1`, "Share with NEXUS Develop") into a project. Pass the export as the JSON, optionally with a
top-level `"projectId"` to import into another project than the one the records name:

```sh
nexus-develop act boardImport - < ide-export.json
```

Records keep their ids (`it_`/`ck_`/`nt_` + the IDE's 16 hex), so importing again updates them. Check approvals and
results are never imported (approve again here; a changed command loses an approval made here); an item marked done
arrives in `review`; any invalid record refuses the whole import. Output: `{projectId, from, added, updated,
approvalsCleared, doneToReview}`. Contract: P2P-AI-IDE `docs/features/develop-parity-contract.md`.

## Examples

Basic:

```bash
nexus-develop show
```

Common (add a goal with a checklist, then start it):

```bash
nexus-develop act itemAdd '{"projectId":"pj_0123456789abcdef","kind":"goal","title":"Ship the CLI","priority":2,"checklist":["Agent loop","Media commands"]}'
nexus-develop act itemMove '{"id":"it_0123456789abcdef","state":"now"}'
```

### Use the NEXUS board from any IDE or terminal

1. Start with reading only. Register this server in the IDE (Claude Code, Kimi Code, Hermes or any other MCP client):

   ```json
   { "mcpServers": { "nexus-develop": { "command": "nexus-develop", "args": ["mcp", "--read-only"] } } }
   ```

2. When the agent should also write, choose one way:
   - as a thread of the project: `"args": ["--thread=th_0000000000000001", "mcp"]` (`nexus-develop show --json` lists
     the threads). The agent gets the board and the coordinator tools and acts only as that thread.
   - as a channel with the few actions you allow: `nexus-develop channel allow my-ide --actions=itemAdd,noteAdd`, then
     `"args": ["mcp", "--channel=my-ide"]`. A channel can add and change items and notes, nothing else.
3. See what waits for you with `nexus-develop coord show --project pj_0123456789abcdef`, then accept or decline:

   ```bash
   nexus-develop coord act ruleAccept '{"id":"ru_0123456789abcdef"}'        # or ruleRetire
   # the hash stands in `coord show`: it makes sure that you accept the text you read
   nexus-develop coord act memoryAccept '{"projectId":"pj_0123456789abcdef","name":"build-notes","hash":"0123456789abcdef"}'
   nexus-develop coord act memoryDecline '{"projectId":"pj_0123456789abcdef","name":"build-notes"}'
   ```

In a terminal without MCP, `nexus-develop show` reads the board and `nexus-develop act` changes it as you.

Advanced (a client that reads and writes the board, with the data folder named):

```json
{ "mcpServers": { "nexus-develop": { "command": "nexus-develop", "args": ["--nexus-data-dir=/home/you/.local/share/dev.nexusengine.nexus-desktop", "mcp"] } } }
```

Piping a large note from a file:

```bash
jq -n --rawfile b notes.md '{projectId:"pj_0123456789abcdef",kind:"research",title:"Findings",body:$b}' | nexus-develop act noteAdd -
```

Chat channel (advanced, `DEV-20`): let a local Telegram/Matrix bridge add goals texted from a phone.

```bash
nexus-develop channel allow phone            # itemAdd + noteAdd only
nexus-develop channel allow phone --actions=itemAdd,noteAdd,itemMove
# in the bot's MCP client config:
nexus-develop --nexus-data-dir=/home/me/.local/share/dev.nexusengine.nexus-desktop mcp --channel=phone
nexus-develop channel revoke phone            # off again, at once
```

Coordinator workflows (advanced): a coordinator and two workers share the owner's PC.

```bash
D=--nexus-data-dir=/home/me/.local/share/dev.nexusengine.nexus-desktop
nexus-develop $D coord act roleSet '{"projectId":"pj_0123456789abcdef","threadId":"th_00000000000000c0","role":"coordinator"}'
nexus-develop $D coord act resourceCreate '{"projectId":"pj_0123456789abcdef","name":"Owner PC","capacity":4,"order":"fair"}'
# the person needs the PC now: allow take-over once, then take it, look, give it back
nexus-develop $D coord act resourceSet '{"resourceId":"rs_…","takeover":true}'
nexus-develop $D coord act queueJoin '{"resourceId":"rs_…","note":"using the PC"}'
nexus-develop $D coord queue --project pj_0123456789abcdef
nexus-develop $D coord act release '{"resourceId":"rs_…"}'
# emergency stop and resume
nexus-develop $D coord act resourceStop '{"resourceId":"rs_…"}'
nexus-develop $D coord act resourceResume '{"resourceId":"rs_…"}'
nexus-develop $D coord act ruleAdd '{"projectId":"pj_0123456789abcdef","text":"Threads notify each other; never poll.","quote":"threads notify each other rather than background checks"}'
# each model's MCP client config starts its own server, bound to its thread:
nexus-develop $D --thread=th_0000000000000001 mcp
nexus-develop $D coord export --project pj_0123456789abcdef --to /home/me/repo/docs/project-memory --privacy private
```

### Local-model work loop (`work`, CWF-10)

```bash
# 1. the person adds and approves the check in Develop (or: act checkAdd, then approve in the window)
# 2. serve a local model on this computer
nexus-runtime serve --models-dir ~/models --port 11500 &
# 3. run the loop: one planning thread + 2 workers, up to 3 check rounds
nexus-develop work --project pj_0123456789abcdef --check ck_0123456789abcdef --root /abs/path/to/project \
  --goal "Write calc.py and strutil.py so check.py passes." --endpoint http://127.0.0.1:11500 --model coder15
# accuracy over speed (ACC-1): up to 4 answers per failing item, first one the check passes wins
nexus-develop work --project pj_0123456789abcdef --check ck_0123456789abcdef --root /abs/path/to/project \
  --goal "Fix the failing tests." --endpoint http://127.0.0.1:11500 --model coder15 --candidates 4
```

**What you see in Develop.** Each run adds threads to the project: `Work loop: <first line of the goal>`, which plans
and hands out the items, and one thread per worker below it. Each board item names the thread that did it. When the
check passed, the threads and items are `done`. When the last round failed, or the run stopped with an error, the
threads are `waiting` and the items `blocked`, so nothing looks as if somebody still worked on it. These threads hold no
chat messages: the run's messages are in the coordinator store and the files are in your project folder. Archive
them like any other thread.

**Roles.** The threads of a run register as workers. The report's `coordinator` field names the run's own thread; it is
not the project's coordinator. A run never takes that role from the chat you gave it to (NIST AC-6). Earlier versions
did: the chat became a worker and the finished run stayed the coordinator. If that happened in your project, give the
role back once: `nexus-develop coord act roleSet '{"projectId":"pj_…","threadId":"th_…","role":"coordinator"}'`.

**Limit.** A run that is stopped from outside (Ctrl+C, a closed terminal, a power cut) cannot close its threads: they stay
`active` until you set another state in Develop.

### Background thread runner (`runner`, CWF-14)

```bash
# keep the desktop-check thread alive while nobody has it open; it answers when mail arrives
nexus-develop runner --project pj_0123456789abcdef --threads th_00000000000000d1 \
  --endpoint http://127.0.0.1:11500 --model qwen2.5-7b-instruct
# one pass only (scripts): answer whatever is waiting, then exit
nexus-develop runner --project pj_0123456789abcdef --threads th_00000000000000d1,th_00000000000000d2 \
  --endpoint http://127.0.0.1:11500 --model coder15 --once --show-answer
```

Exit codes for `runner`: 0 stopped normally (`--once` done or `--max-turns` reached), 1 store or endpoint error, 2
usage. Measured 2026-12-07 on CPU: the runner wakes and applies a turn in about 20 s with Qwen2.5-Coder 1.5B, but
0.5B-1.5B models carry out only part of a two-step ask (one block per answer; wrong addressee or echoed text), so
use a 7B or larger model for real threads ([run](../../HistoryTest/runs/2026-12-07_074455Z_coord-runner-real_f776a54/RUN.md),
[scripted checks](../../HistoryTest/runs/2026-12-07_074446Z_coord-runner_f776a54/RUN.md)).

Exit codes for `work`: 0 the check passed, 1 refused (unapproved check, no usable plan, endpoint error) or the check
still failed after the last round, 2 usage. Measured 2026-12-07 on CPU: Qwen2.5-Coder 1.5B Q8_0 passed a two-file
task in round 1 with 3 model calls (about 1-2 minutes); Qwen2.5 0.5B did not produce a usable plan
([run](../../HistoryTest/runs/2026-12-07_072332Z_work-loop-real_b1f13d3/RUN.md)).
