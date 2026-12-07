# Command reference: `nexus-develop`

The Develop board from a terminal or an MCP client. First piece (`CLI-1`) of the planned `nexus` terminal CLI; see
[the plan](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) and [the Develop tab](../features/develop-tab.md).

Source: `claude-rust/core/src/bin/nexus-develop.rs`. Build: `cargo build -p claude-rust-core --bin nexus-develop`
(from `claude-rust/`).

## Synopsis

```text
nexus-develop [--nexus-data-dir=PATH] show [--project ID] [--json]
nexus-develop [--nexus-data-dir=PATH] act ACTION 'JSON' | -
nexus-develop [--nexus-data-dir=PATH] mcp [--thread=ID]
nexus-develop [--nexus-data-dir=PATH] actions
nexus-develop [--nexus-data-dir=PATH] coord show [--project ID] [--json]
nexus-develop [--nexus-data-dir=PATH] coord act ACTION 'JSON'
nexus-develop [--nexus-data-dir=PATH] --thread=ID coord context
nexus-develop [--nexus-data-dir=PATH] coord export --project ID --to DIR [--privacy public|private]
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
| `mcp` | – | – | Serves MCP over stdin/stdout (JSON-RPC 2.0, one message per line, protocol `2025-06-18`). Tools: `develop_read {projectId?, full?}`, `develop_act {action, payload}`. | Every MCP call runs **as the model**: cannot remove projects, change routing, approve/run checks, confirm credits or force done. Messages over 1 MiB are refused. |
| `mcp --thread=ID` | `th_` + 16 hex | off | Binds the model to one thread and adds the [coordinator](../features/coordinator-workflows.md) tools `coord_read {what: context\|inbox\|memory\|full, name?}` and `coord_act {action, payload}`. New messages for the thread are appended to **every** tool result (no polling). | The model acts only as that thread (cannot speak for another, order queues unless it is the coordinator, or take person-only actions). Messages are shown with `trust` first; only `trust="person"` is the person. |
| `actions` | – | – | Lists the action names. | – |
| `coord show` | `--project ID`, `--json` | all, text | Roles, statuses and resource queues; `--json` prints the whole coordinator store. | Read-only. JSON holds message texts. |
| `coord act ACTION JSON` | coordinator action + JSON object | – | One [coordinator action](../files/coord-store.md#actions) **as the person** (e.g. `resourceCreate`, `ruleAdd`, `directivePost`, `decisionAnswer`, `settingsSet`). | Person rights: use it yourself, do not hand it to a model. |
| `coord context` | needs `--thread=ID` | – | Prints what that thread is told each turn (role, procedure, standing rules, queues, memory index). | Read-only. |
| `coord export` | `--project ID --to DIR [--privacy public\|private]` | privacy `private` | Writes the project's memory to `DIR` in the shared `docs/project-memory/` layout plus `manifest.json` (SHA-256 per file). | `DIR` must exist, be absolute and not a link; only generated file names are written; a link in place of a file is refused. Review before committing a `public` export. |
| `--nexus-data-dir=PATH` | absolute path | Linux `$XDG_DATA_HOME` or `~/.local/share` + `/dev.nexusengine.nexus-desktop`; macOS `~/Library/Application Support/dev.nexusengine.nexus-desktop`; Windows `%APPDATA%\dev.nexusengine.nexus-desktop` | The NEXUS Desktop data folder (Develop › Project shows the exact path). | Relative paths are refused (CWE-427). |
| `-h`, `--help` | – | – | Usage. | – |

**Coordinator actions:** `roleSet`, `statusSet`, `send`, `relay`, `personSay`, `inbox`, `resourceCreate`,
`resourceRemove`, `queueJoin`, `queueLeave`, `queueOrder`, `release`, `renew`, `ruleAdd`, `ruleSuggest`, `ruleAccept`,
`ruleRetire`, `decisionAsk`, `decisionAnswer`, `decisionWithdraw`, `directivePost`, `settingsSet`, `memoryWrite`,
`memoryRemove` (fields in [the coordinator store reference](../files/coord-store.md)).

**Environment variables read:** `HOME`, `XDG_DATA_HOME` (Linux), `APPDATA` (Windows), only to find the default data
folder. **Exit codes:** `0` ok, `1` refused or failed (message on stderr), `2` usage error.
**Output:** `show` prints text or JSON; `act` prints `{"ok":true,"value":…,"rev":N}`; `mcp` prints JSON-RPC lines.

## Actions

`projectCreate`, `projectUpdate`, `projectRemove`, `threadCreate`, `threadUpdate`, `threadRemove`, `noteAdd`,
`noteUpdate`, `noteRemove`, `itemAdd`, `itemUpdate`, `itemMove`, `itemRemove`, `checkAdd`, `checkUpdate`,
`checkRemove`, `checkRevoke`, `creditAdd`, `creditUpdate`, `creditRemove`, `routingSet`, `activityClear`.
Fields of each are in [the board file reference](../files/develop-board.md).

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

Advanced (let Claude Code, Kimi Code, Hermes or any MCP client plan on the board):

```json
{ "mcpServers": { "nexus-develop": { "command": "nexus-develop", "args": ["--nexus-data-dir=/home/you/.local/share/dev.nexusengine.nexus-desktop", "mcp"] } } }
```

Piping a large note from a file:

```bash
jq -n --rawfile b notes.md '{projectId:"pj_0123456789abcdef",kind:"research",title:"Findings",body:$b}' | nexus-develop act noteAdd -
```

Coordinator workflows (advanced): a coordinator and two workers share the owner's PC.

```bash
D=--nexus-data-dir=/home/me/.local/share/dev.nexusengine.nexus-desktop
nexus-develop $D coord act roleSet '{"projectId":"pj_0123456789abcdef","threadId":"th_00000000000000c0","role":"coordinator"}'
nexus-develop $D coord act resourceCreate '{"projectId":"pj_0123456789abcdef","name":"Owner PC","capacity":4,"order":"fair"}'
nexus-develop $D coord act ruleAdd '{"projectId":"pj_0123456789abcdef","text":"Threads notify each other; never poll.","quote":"threads notify each other rather than background checks"}'
# each model's MCP client config starts its own server, bound to its thread:
nexus-develop $D --thread=th_0000000000000001 mcp
nexus-develop $D coord export --project pj_0123456789abcdef --to /home/me/repo/docs/project-memory --privacy private
```
