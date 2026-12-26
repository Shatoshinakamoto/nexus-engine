# Develop events: wait for a change instead of polling (`SHP-13`)

Status: **Built** for the engine (2026-12-26); not yet tried on Windows or macOS. Plan row:
[`SHP-13`](../roadmap/SHEPRD-CONCEPTS-PLAN.md). Used by the [merge queue](merge-queue.md), the
[coordinator](coordinator-workflows.md) runner and the [Develop tab](develop-tab.md).

## 1. Overview

Scripts, models and the app window had to read the board or the coordinator again and again to notice a change. Now every
change adds a short line to one **event file**. A reader keeps a **cursor** (`INSTANCE:SEQ`) and makes one call that waits
until something newer exists. The owner's rule is: threads are told, they do not poll.

An event says *that* something changed, never *what it says*: a number, a time, the store (`board`, `coord` or `queue`),
an action name, the project, who did it and the ids it touches. Read the details from the store itself.

## 2. How it works

```mermaid
flowchart LR
  B[board change] --> L[(events.jsonl)]
  C[coordinator change] --> L
  Q[merge queue change] --> L
  L --> CLI[nexus-develop events list / wait]
  L --> MCP[MCP tool events_wait, own project only]
  L --> R[coordinator runner]
  L --> W[Develop page: eventsWait]
```

- `claude-rust/core/src/event_log.rs` appends to `<data>/develop/events.jsonl` after the store was saved, under its own
  file lock, so numbers are unique across processes. The file starts again at 1 MiB with a new `INSTANCE`.
- A waiting reader looks at the size and time of the file on this computer. It reads the file only when they changed.
  No network and no model call is involved.
- **`reset`**: when the cursor belongs to an older file, a line is damaged, an append failed, or the store has a revision
  that no event explains (an older program wrote it), the answer says `reset`. The reader then reads the stores once and
  goes on from the new cursor. It never misses a change silently.
- The change itself comes first. An append that fails does not fail or undo the change.
- Desktop: `develop.act eventsWait` (`core/src/queue_bridge.rs`) and `claude-ui/src/lib/developEvents.ts`. The Develop page
  refreshes the board, the Coordinator panel and the Merge queue card when another thread, terminal or window changes them.

**Cost:** one append took 58 to 74 µs, a whole board change with its event 1.4 to 1.9 ms (two measurements, debug build, cloud
machine).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A bound model reads another project's activity | the project comes from the stores, never from the tool call; other projects' events are left out; a thread nobody knows is refused | CWE-639, NIST AC-3, AC-4 |
| Private text in the event file | ids and action names only; no titles, messages or notes | CWE-532, CWE-200 |
| A caller files an event under another project | the project is taken from the record that changed | CWE-345 |
| Hostile cursors, action names, numbers | closed formats, checked before use | CWE-20 |
| A huge file, a reader that never ends | 1 MiB file, 500 events per answer, 50 s per tool or window call, 24 h at most per terminal call | CWE-400, CWE-770 |
| Two processes write at once; a crash in the middle of a line | file lock; a damaged tail is detected and gives `reset` | CWE-362, CWE-354 |
| A page that asks without pause | the follower waits at least 1 s after an empty early answer and up to 60 s after failures | CWE-834 |
| Other users of the computer read it | owner-only folder and file | CWE-732, NIST SC-28 |

These controls follow the named standards; that is not a formal compliance claim.

## 4. How to use it

```sh
# where are we now?
nexus-develop events list --json            # keep "cursor"
# wait up to 10 minutes for a message to one thread, then act
nexus-develop events wait --after CURSOR --thread th_00000000000000aa --kinds message --timeout 600 --json
```

Exit codes: 0 something new, 3 nothing new, 4 `reset`, 1 failed, 2 wrong usage. All options:
[command page](../commands/nexus-develop.md#events-wait-for-a-change-shp-13).

A model with a bound MCP server (`nexus-develop --thread=ID mcp`) calls `events_wait {after?, kinds?, mine?, timeoutSecs?}`.

## 5. Dependencies

None new (`serde_json` and the standard library). No advisory check was needed.

## 6. Limitations and known risks

- A crash between saving a store and writing its event is noticed at the next change of that store, not before.
- Changes that belong to no known project have an empty project. Bound threads do not see them.
- An MCP server answers one call at a time. While `events_wait` waits, other tool calls of that model wait too.
- The chat of an open thread still looks at its coordinator file every 4 seconds (`CWF-8`); it was not changed here.
- Only stores on this computer. Events are not sent to other machines.
- Windows and macOS are not tested yet (SHP-PC-13).

## 7. Troubleshooting

| You see | Reason | Do |
|---|---|---|
| exit code 4 or `reset: true` | the event file started again | read the stores once, use the new cursor |
| `events_wait` is not in the tool list | the MCP server is not bound to a thread | start it with `--thread=ID` |
| "after must be a cursor from an earlier answer" | the cursor was changed | use the `cursor` text exactly as given |

## 8. Test evidence

[`2026-12-26_142517Z_develop-queue_4d7f852`](../../HistoryTest/runs/2026-12-26_142517Z_develop-queue_4d7f852/RUN.md) (pass: 769 Rust and 737 UI tests, 0 failed); the run before it, [`2026-12-26_142143Z_develop-queue_1d5e9c3`](../../HistoryTest/runs/2026-12-26_142143Z_develop-queue_1d5e9c3/RUN.md), failed on a short lock clash, since fixed. Unit tests in `event_log.rs`; `core/tests/events_cli.rs` uses real processes: two that write at once, one that
waits for another, and a bound model that sees only its own project.
