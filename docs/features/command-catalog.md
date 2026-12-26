# One command catalog: terminal, MCP and palette from one table (SHP-22)

Plan row SHP-22 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26. The idea is Sheprd's
(CREDITS.md); no code was copied.
Command reference: [commands/nexus-develop.md](../commands/nexus-develop.md#commands-the-command-catalog-shp-22).

## 1. Overview

Develop and the Coordinator can be used from the terminal, by a model over MCP and in the desktop. Each of the three had
its own list of commands, and they drifted apart. Now one table names every command: its title, its arguments, who may
use it and where it is. Where a command is missing in one of the three, the table says why.

## 2. How it works

```mermaid
flowchart LR
  T["command_catalog.rs (the table)"] --> H["nexus-develop --help, actions, commands"]
  T --> M["MCP: action lists of develop_act and coord_act"]
  T --> J["claude-ui/src/shared/command-catalog.json"]
  J --> P["Command palette: a form, or the right panel"]
  S["develop.rs, coord.rs: the actions and rights"] -. "test compares" .-> T
```

- **Terminal:** the action lists of `--help` are made from the table. `nexus-develop commands` prints all of it.
- **MCP:** the `action` lists of `develop_act` and `coord_act` are made from the table.
- **Desktop:** the palette (Ctrl+K) has a section Develop. Board and coordinator commands open a form with one field for
  each argument. Commands that need a panel, for example "Run a check", open that panel.
- **Tests** fail when an action of the stores or of the desktop is not in the table, when a place is left out without a
  reason, when the table and the stores disagree about rights, and when the desktop's copy is old.

To add a command: add its line to `COMMANDS` in `claude-rust/core/src/command_catalog.rs`, then run
`nexus-develop commands --file > claude-ui/src/shared/command-catalog.json`.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The table gives a model a right it did not have | The table only describes. `develop.rs`, `coord.rs` and the desktop bridge check every call as before; a test compares both | NIST AC-3, AC-6 |
| A name from outside starts something | The palette and `openCommand` accept only names of the table, and a form only opens for commands that have one | CWE-749 |
| Filled-in fields smuggle in more | Only the arguments of the command are taken, with their type and at most 64 KiB; the store checks them again | CWE-20, CWE-915, OWASP ASVS V5.1 |
| Hostile project names in the form | Everything is shown as text | CWE-79 |

The form acts as the person, like the buttons do. Commands that need a native dialog have no form; their panel asks.

## 4. How to use it

```bash
nexus-develop commands                      # everything
nexus-develop commands --area coord         # the coordinator's commands
nexus-develop commands --area board --json  # for a script
```

Desktop: press Ctrl+K, type for example "queue" or "goal", choose the command, fill in the form, press Run. The form also
shows the words for the terminal.

## 5. Dependencies

None added.

## 6. Limitations and known risks

- The table covers `nexus-develop` and the actions of Develop. The commands of `nexus` itself are not in it.
- A form asks for ids (`it_…`, `th_…`) as text. Copy them from the panel or from `nexus-develop show --json`.
- Titles in the palette are English only, like the board's own words.

## 7. Troubleshooting

| You see | Do |
|---|---|
| Test `the_desktop_is_built_with_this_table` fails | Run the command from section 2 and commit the file |
| Test `every_store_action_is_in_the_table_and_nothing_else` fails | Add the new action to the table |
| "Check this field" in a form | A needed field is empty, a number is not a whole number, or JSON is damaged |

## 8. Test evidence

`claude-rust/core/src/command_catalog.rs` (unit tests), `claude-rust/core/tests/command_catalog_cli.rs` (the real program),
`claude-ui/tests/command-catalog.test.ts`; run [`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md).
