# Session index (SHP-16)

**Status:** Experimental. Plan row: [SHP-16](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{traces,mind_cli,mind_bridge}.rs`, `claude-ui/src/components/develop/DevelopTraces.tsx`.

## 1. Overview

Find out where an agent did something: search the sessions on this computer, ask which session changed a file, see how much
happened on a day, and copy receipts for a report.

## 2. How it works

```mermaid
flowchart LR
  N[Sessions of nexus] --> R[Mask keys, leave out tool results]
  C[Claude Code, if on] --> R
  X[Codex, if on] --> R
  R --> I[One small file for each session]
  I --> S[Search, file, days, receipts]
```

* The index is read when you ask for it (**Read new sessions** or `nexus traces index`). Nothing runs in the background.
* Kept: your messages and the agent's, the names of changed files, the folder, the model, days and token counts. **Left out:
  results of tools and the content of files.**
* A session whose file is gone leaves the index with the next run.

**Files.** `<NEXUS data folder>/develop/traces/`. Limits: the newest 500 sessions of each program, 64 KiB of text and 500 file
names each, 64 MiB of one session file.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Keys and passwords in sessions are copied | nexus-redact runs before anything is written; long messages are cut at a line end, so that no key is cut in two | CWE-312, CWE-532 |
| Another program's sessions are read without your wish | off by default for each program; in the window switching on asks in a native dialog | NIST AC-3 |
| An agent reads the sessions of other projects | models get none of the actions; commands of an agent run are refused | NIST AC-6, CWE-200 |
| Links lead out of the session folders; names lead out of the index | links are not followed, keys are checked | CWE-59, CWE-22 |
| Huge or damaged session files | the limits above; lines that are not JSON are skipped | CWE-400 |
| Markup and control characters in sessions | plain text in the window, cleaned in the terminal | CWE-79, CWE-150 |
| Receipts tell too much | no text, titles, folders or file names | CWE-200 |

The home folder is written as `~`. Nothing is sent anywhere. This describes controls. It is not a claim of compliance, which
needs a formal assessment.

## 4. How to use it

In the window: **Develop**, **Plan**, card **Agent sessions**. Press **Read new sessions**, then search, or name a file. The
switches for Claude Code and Codex appear after the first search. In a terminal:

```bash
nexus traces sources claude-code on
nexus traces index
nexus traces search parser test
nexus traces file src/parser.rs
```

All options: [nexus traces](../commands/nexus.md#nexus-traces-shp-16).

## 5. Dependencies

None new.

## 6. Limitations and known risks

* The redactor knows common shapes of secrets only. Anything else you typed into a session is in the index as text.
* Chats of the Develop page and of the Chat page are not in the index; they are kept by the window, not in files of `nexus`.
* Changed files are known from the editing tools (`Edit`, `Write`, `MultiEdit`, `NotebookEdit`, `apply_patch`, the edits of
  `nexus`). A file that a shell command changed is not seen.
* Claude Code and Codex can change their file format at any time; then sessions are missing or have less in them.
* Days are UTC. Tokens of Claude Code include cached ones.
* Not tried on Windows and macOS yet (SHP-PC-E16).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `No session fits.` | `nexus traces index`; check `nexus traces sources` |
| `left out 2` after an index run | those files could not be read, or the run read 1 GiB already; run it again |
| `The settings of the session index are damaged.` | `nexus traces delete --all`, then switch the sources on again |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `traces` and the bridge, `core/tests/mind_cli.rs` and `claude-ui/tests/develop-mind.test.ts`.

The idea is from Sheprd ([CREDITS.md](../../CREDITS.md)); no code was copied.
