# NTI-69: every approval surface, read against one rule

Plan row: `NTI-69` (done 2026-12-12) in
[`roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md`](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md). Follow-up: `NTI-86`.
Related: [`features/command-risk.md`](../features/command-risk.md) (NTI-81), `NTI-68` (refusals stick for the run).

## 1. The rule

When NEXUS asks the person to allow something, the **raw action comes first and in full** (the exact argument
list, file change, tool arguments, URL or element), and any text a model, page or tool wrote is **labelled** as
such. A shortened copy of the raw action is not allowed: a request that cannot be shown whole is refused (the
desktop's dialog pager already did this, `approvals::layout_dialog_detail`, CWE-451). The terminal must not let
written text move the cursor or hide lines (CWE-150).

## 2. Method

Read every place in nexus-engine (main at `6118af03`) that asks a person before acting: `ApprovalRequest`
constructions in `claude-rust/core/src` (44, including tests and the shared `describe.rs` builders), the `Approver`
implementations of the `nexus` agent (`agent_cli`, `agent_stream`, `agent_tools`), the MCP gateway's owner
approvals (`packages/mcp-gateway/src/host/approvals.ts`), the MCP-NX approval card (`crates/nexus-proxy/src/mcp_nx/
approval.rs`), MCP-NX elicitation (`elicit.rs`) and the browser agent (`browser_agent.rs`, `bin/nexus-browse.rs`).
For each, noted who starts it, what is shown first, whether anything is cut, and whether written text is labelled.

## 3. Audit table

| # | Surface | Started by | Raw action shown first and whole? | Written text labelled? | Finding | Fixed in this change |
|---|---|---|---|---|---|---|
| 1 | Desktop dialogs for settings and setup (`config.set`, import, reset, key removal, model pull, program check, folder attach, connection save/enable, update install, project-memory export, voice, settings share) | the person | yes: values in full through `describe::quote(.., FULL)`, paged | no model text | none | - |
| 2 | Desktop `workspace.apply` (a Develop chat's file change) | a model proposes, the person saves | yes: file, folder, line counts, first changed lines; the whole diff is on the Chat page | the dialog shows no model text | none | - |
| 3 | Desktop `develop.checkApprove` (a check to run) | a model, the person or an imported workflow | **no**: the title was "Allow the check *name* to run?" with the proposer's chosen name, and each argument was cut at 300 characters | **no** | a model-chosen name could make `rm -rf ~` read like "run unit tests"; a long argument could hide its end | yes: the title names the program, the program and every argument come first and whole, the name follows as "Name (written by a model / you / an imported GitHub Actions workflow)", and NTI-81 adds a warning line for destructive commands |
| 4 | Desktop `develop.bypassSet` | the person | yes | no model text | its "still asked" list was stale after NTI-81 | yes: names deleting, overwriting, history-rewriting and publishing commands |
| 5 | Desktop `mcp.call` (a Develop chat calls a connector tool) | a model | partly: tool and connector first, but the arguments (the model-written action) were cut at 600 characters | yes ("A Develop chat asked for this tool") | padding could push the harmful part past 600 characters | yes: arguments shown in full; the pager refuses what does not fit on 8 pages |
| 6 | Desktop `mcp.signIn` | the person | yes: connector host, sign-in host | the scopes come from the server and are labelled "Access asked" | none | - |
| 7 | Desktop `connections.complete` (send Develop chats to a remote service) | the person | yes: host, connection, model, what is sent | no model text | none | - |
| 8 | Desktop `localMcp.save` / start (a local connector program) | the person | partly: each argument was cut at 200 characters and the whole line at 1,200 | no model text | the end of a long command line could be hidden | yes: the whole command line; NTI-81 also refuses deleting or publishing command lines |
| 9 | `nexus` agent `FILE:` approval (Ask mode) | a model | **no**: only "Rewrite a.py: 10 -> 12 lines" | n/a | the person approved a write without seeing it | yes: the change itself (unified-style lines, first 40, each at most 160 characters, then "N more diff lines not shown") |
| 10 | `nexus` agent `EDIT:` approval | a model | yes: `-`/`+` lines (8 per block) | n/a | the model-written lines reached the terminal unfiltered: an ESC sequence could erase or rewrite the lines above the question | yes: every terminal question and detail goes through `agent_cli::terminal_safe` (control, zero-width and direction characters dropped) |
| 11 | `nexus` agent `RUN:` approval | a model | yes: the argv as JSON (escapes kept visible) | n/a | (NTI-81: harm not named) | NTI-81: WARNING line, asked every time; `terminal_safe` too |
| 12 | `nexus` agent tool call (`agent_tools`, `--tools`) | a model | yes: tool id, server-owned side-effect level, arguments (2,000 characters, control characters dropped) | n/a | arguments past 2,000 characters are cut | yes (`NTI-86`, 2026-12-12): arguments shown whole up to their 16 KiB cap, paged 40 lines at a time, question after the last page (`agent_cli::ask_paged`) |
| 13 | `nexus --stream` approvals (`agent_stream::LineApprover`) | a model | as 9-12 | n/a | same terminal escape issue as 10 | yes: `terminal_safe` |
| 14 | MCP gateway owner approvals (`/v1/approvals`, `/v1/approvals/decide`) | a model's tool call is held | yes: server, tool and exact arguments in the API answer | no model text | **no desktop view listed them**: the gateway and `agent_tools` say "approve it in NEXUS Desktop", but only the API with the approver token could | yes (`NTI-86`, 2026-12-12): Activity › Held tool calls lists them with whole arguments; approve only with **Run once** in the native dialog, built from the gateway's own record; the approver token stays in the shell ([held tool calls](../features/held-tool-calls.md)) |
| 15 | MCP-NX destructive tool card (CAP-289) | a model's tool call | the card carries tool, level and the arguments' SHA-256, not the arguments; the client must show the arguments it sent | no model text | no desktop renderer yet | no: moved to row `NTI-103` (no production route reaches the desktop; found while building `NTI-86`) |
| 16 | MCP-NX elicitation choice card | a model's tool call misses an argument | tool and parameter, then candidate values with the model's probabilities | the reason is fixed server text | none (the person picks a value; nothing runs on the card) | - |
| 17 | Browser agent (`nexus-browse` on the terminal, signed one-use cards) | a model's click or form submit | yes: risk kind, URL, element, form action and field names (never typed values) | page text was shown unlabelled (display-safe already) | page-written text could read like the agent's own words | yes: "element (page text)", "detail (page data)" |

Out of scope here: the frozen Electron twin (`claude-electron`) shows the same texts as rows 1 and 2 (pinned by
`claude-rust/core/tests/parity.rs`); P2P-AI remote-hands scopes live in the P2P-AI repository.

## 4. What changed (code)

- `claude-rust/core/src/agent_cli.rs`: `terminal_safe()` used by `TerminalApprover`; `write_detail()` for `FILE:`.
- `claude-rust/core/src/agent_stream.rs`: `LineApprover` cleans the same way.
- `claude-rust/core/src/develop_bridge.rs`: check dialog order, title and labelled name; Bypass text.
- `claude-rust/core/src/mcp_bridge.rs`, `local_mcp_bridge.rs`: raw arguments in full (`describe::FULL`).
- `crates/nexus-proxy/src/bin/nexus-browse.rs`: page text labelled.

## 5. Open follow-ups

- `NTI-86`: a desktop **Approvals** view for the gateway's held calls (row 14) and MCP-NX cards (row 15), showing
  server, tool and the full arguments first, with the same pager; and a pager or "show all" key for long tool
  arguments in the terminal (row 12).

## 6. Test evidence

Unit tests: `agent_cli::tests::approvals_show_the_change_and_print_no_escapes`,
`local_mcp_bridge::tests::connector_dialog_shows_the_whole_command_line`, and the whole claude-rust-core suite.
Archived run: [`HistoryTest/runs/2026-12-12_215507Z_approval-surfaces_9f1508a`](../../HistoryTest/runs/2026-12-12_215507Z_approval-surfaces_9f1508a/RUN.md) (406 passed, 0 failed).
