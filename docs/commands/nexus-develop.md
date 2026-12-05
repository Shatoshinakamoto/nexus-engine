# Command reference: `nexus-develop`

The Develop board from a terminal or an MCP client. First piece (`CLI-1`) of the planned `nexus` terminal CLI; see
[the plan](../roadmap/DEVELOP-TAB-AND-NEXUS-CLI-PLAN.md) and [the Develop tab](../features/develop-tab.md).

Source: `claude-rust/core/src/bin/nexus-develop.rs`. Build: `cargo build -p claude-rust-core --bin nexus-develop`
(from `claude-rust/`).

## Synopsis

```text
nexus-develop [--nexus-data-dir=PATH] show [--project ID] [--json]
nexus-develop [--nexus-data-dir=PATH] act ACTION 'JSON' | -
nexus-develop [--nexus-data-dir=PATH] mcp
nexus-develop [--nexus-data-dir=PATH] actions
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
| `actions` | – | – | Lists the action names. | – |
| `--nexus-data-dir=PATH` | absolute path | Linux `$XDG_DATA_HOME` or `~/.local/share` + `/dev.nexusengine.nexus-desktop`; macOS `~/Library/Application Support/dev.nexusengine.nexus-desktop`; Windows `%APPDATA%\dev.nexusengine.nexus-desktop` | The NEXUS Desktop data folder (Develop › Project shows the exact path). | Relative paths are refused (CWE-427). |
| `-h`, `--help` | – | – | Usage. | – |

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
