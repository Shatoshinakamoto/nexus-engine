# Agent path locks (SHP-1)

**Status:** Experimental. Plan row: [SHP-1](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{path_locks,guards_cli,guards_bridge}.rs`, `claude-ui/src/components/develop/DevelopGuards.tsx`.

## 1. Overview

Two agents that work in one folder can overwrite each other's files. With path locks an agent asks for a path before
it changes it. The other agent is told who has it, works on something else or waits in line, and gets the path when it
is free.

**These are advisory locks between programs that cooperate. They are not a security boundary.** An editor, a shell
command or a program that does not ask can still write to a locked file.

## 2. How it works

| Who asks | When | When the path is taken |
|---|---|---|
| `nexus` and `nexus schedule` | before each file change, before you are asked about it | the change is refused; the model is told who has the file and to work on something else |
| `nexus-develop work` | each worker thread, before it is given an item | the item waits, no model call is made for it, the other items go on |
| Models on `nexus-develop --thread=ID mcp` | with the tool `path_locks` (`claim`, `release`, `list`) | the answer names the holder; with `wait: true` the thread gets a place in line |
| You, in the window | when you save a file in Workspace | the save is refused with the holder's name (`E_PATH_LOCKED`) |
| You, in a terminal | `nexus-develop locks claim` | the command says who has it, or waits with `--wait` |

* A lock covers a path and everything below it. `src` and `src/a.rs` conflict; `src/foo` and `src/foobar` do not.
  Upper and lower case are the same on Windows and macOS.
* A claim of several paths gets all of them or none.
* A lock ends when its run ends, also after an error, and after 15 minutes without work (1 to 60 minutes with
  `--minutes`). A run that is still working renews it.
* Who asked first is served first. A later claim that would overtake a waiter is refused, so a claim on a whole folder
  is not starved by small ones.
* A wait that can never end is refused at once: before a thread waits, the program follows who waits for whom, and
  names the circle. Then one of the threads has to give something back.
* Nobody polls. A thread on MCP learns with its next tool result that it is its turn.
* After you said yes to a file change, the file is read once more. If it changed while the question was open, nothing
  is written. This also catches programs that use no locks.

```mermaid
flowchart LR
  A[nexus / work / schedule] -->|claim| T[(lock table of the folder)]
  M[model on MCP, bound to one thread] -->|path_locks| T
  W[Save in the window] -->|claim| T
  P[person: CLI or window] -->|unlock| T
  T --> L[audit log]
```

### Files

In `<NEXUS data folder>/develop/path-locks/`, one set per project folder. The name is the SHA-256 of the folder's
real path.

| File | What it holds |
|---|---|
| `<hash>.json` | the table: `rev`, `leases` (id, path, holder, turn, note, since, until), `waiters`, `news` for threads |
| `<hash>.lock` | present while a program changes the table |
| `<hash>.audit.jsonl` | one line per grant, release, expiry and unlock, with time and holder; no task text |
| `<hash>.damaged.json` | a table that could not be read, kept by `locks reset` |

Limits: 512 locks and 64 waiting claims per folder, 128 locks per holder, 32 paths per claim.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Two processes both think they have a path | every change is load, check, save under one operating-system lock file; the save is atomic | CWE-362, CWE-367 |
| A model acts for another thread or takes a lock away | the holder is the `--thread` the server was started with, never an argument; there is no unlock tool; the tool does not exist without a thread | CWE-639, CWE-862, NIST AC-3, AC-6 |
| A model reaches into another project | only the folders of the thread's own project are accepted | CWE-22, CWE-639 |
| Path tricks (`..`, absolute, drive letters, links) | one checked, normalised form; anything else is refused | CWE-22, CWE-59 |
| Filling the table | the limits above; oversized claims are refused before the table is read | CWE-400, CWE-770 |
| Deadlock | exact check for a circle before a wait is accepted | CWE-833 |
| A script in the window unlocks | the app asks in a native dialog that shows the path and the holder from the table | CWE-1021, NIST AC-3 |
| A damaged table | nothing is written until you run `locks reset`; the old table is kept | CWE-636 (fail closed) |
| Who did what | audit log | NIST AU-2, AU-3 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

Nothing has to be switched on. See and change locks in the window under **Develop, Coordinator, Locked paths**, or:

```bash
cd ~/my-project
nexus-develop locks show
nexus-develop locks claim docs              # keep agents out of docs/ for 15 minutes
nexus-develop locks claim --minutes 60 --wait 120 src/api
nexus-develop locks release                 # give all of your own locks back
nexus-develop locks unlock lk_0123456789abcdef   # take one away from an agent
```

All options: [nexus-develop](../commands/nexus-develop.md#locks-which-agent-changes-which-path-shp-1).

## 5. Dependencies

No new ones. `serde_json` and `sha2` were in the crate already.

## 6. Limitations and known risks

* Advisory only, see above. Commands that a model runs (`RUN:`) do not ask for locks.
* A folder and a folder inside it have separate tables. Two agents started in `repo` and in `repo/sub` do not see each
  other's locks. Git worktrees are separate folders, which is right: they hold separate files.
* A killed run cannot give its locks back. They end after the idle time, or you unlock them.
* `nexus --no-save` still uses locks; without a NEXUS data folder there are none, and `nexus` says so at the start.
* On macOS two spellings of an accented letter (composed and decomposed) count as two paths.
* Not tried on Windows yet (SHP-PC-E1).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `... is held by thread th_... until ...` | wait, or look with `locks show` and take it away with `locks unlock` |
| `waiting would never end` | the threads wait for each other: one has to release what it has |
| `The lock table is damaged` | `nexus-develop locks reset`; nothing is written in that folder before that |
| `... changed in the meantime` | someone else saved the file while you were asked; the model reads it again |

## 8. Test evidence

Run [`2026-12-26_142219Z_claude-rust_cd9490f`](../../HistoryTest/runs/2026-12-26_142219Z_claude-rust_cd9490f/RUN.md) (Linux, pass): the unit tests of
`path_locks`, `guards_cli`, `agent_cli`, `work_loop` and the bridge, and `core/tests/guard_rails_cli.rs`, which starts
the real programs: six processes that claim one path at the same time, a forged holder, path escapes, a deadlock
attempt, a run that is killed while it holds a lock, and a damaged table.
