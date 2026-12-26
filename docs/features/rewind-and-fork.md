# Rewind and fork (SHP-9)

**Status:** Experimental. Plan row: [SHP-9](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{rewind_fork,trees_cli,trees_bridge}.rs`, `claude-ui/src/lib/rewind.ts`,
`claude-ui/src/components/develop/{RewindFork,ChatRewind,DevelopRuns}.tsx`.

## 1. Overview

For the moment after an agent went the wrong way, or when you want to try a second idea:

* **Rewind** puts a stopped `nexus` session, or a Develop chat, back to just before one of your prompts. If you type
  `rewind files`, the files go back too, to the [checkpoint](turn-checkpoints.md) of that moment.
* **Fork** starts a new session or chat in a new [agent worktree](agent-worktrees.md). It begins with an excerpt of the
  conversation that you have read and can change. It is text: **no step of the agent runs again.**

## 2. How it works

```mermaid
flowchart LR
  P[your prompt] --> K[session and checkpoint id remembered] --> T[agent turn]
  T --> R{rewind}
  R -->|with typed words| F[checkpoint restored; files of now saved first] --> C[session or chat cut]
  R -->|without| C
  C --> U[undo until the next prompt]
  T --> X{fork}
  X --> D[draft excerpt] --> E[you read and edit] --> W[new worktree and new session]
```

**A `nexus` session** remembers its last 20 prompts in `<NEXUS data folder>/cli/sessions/<id>.rewind.json`: for each the
session as it was before, and the id of the checkpoint of that turn's start, when automatic checkpoints are on. The file
is at most 8 MiB; the oldest prompts give way. `nexus sessions rm ID` deletes it with the session.

**A Develop chat** lives in the window's encrypted vault. When automatic checkpoints are on for its first folder, each
message you send takes one and remembers its id. Removed messages stay in memory until your next message, a second rewind
or the end of the app.

**With files,** the restore comes first. If it is refused (another branch, a merge or rebase in progress, a checkpoint that
is gone) or you decline, the conversation stays as it was too.

**What was spent stays spent:** tokens, time and [budget](task-budgets.md) are not given back, and a fork goes on with the
same budget.

**The excerpt** has the speakers `--- You`, `--- Assistant` and `--- Tool step (not run again): NAME TARGET`. File
contents, command output, tool arguments, thinking and attachments are left out. A message is cut at 8 KiB. When the
whole is over 32 KiB, the oldest messages are left out and the first line says how many. In a forked run the model gets it
before the task, named as background. In a forked chat it waits in the message box, and nothing is sent until you do.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Files replaced by a slip | the words `rewind files`, compared by the core; in the window a native dialog too; in a script `--yes` | CWE-862, NIST CP-10 |
| Work lost by a rewind | the files of now are saved as a checkpoint first; the conversation can be put back | NIST CP-9 |
| An agent rewinds or forks by itself | commands that an agent run started are refused, and no tool or model in the window reaches the actions | NIST AC-6 |
| A rewind races a running turn or a second rewind | the session's lock, the same that a run holds | CWE-362 |
| A turn that waits for your review is hidden | such a session is refused until you decide ([durable turns](durable-turns.md)) | CWE-694 |
| A tool call runs twice through a fork | the excerpt is text only, and there is no code that runs from it | OWASP LLM06 |
| Text in a message poses as a speaker or gives orders | a line that starts with `---` gets a space in front; the model is told that it is background, which lowers the risk and does not remove it | CWE-116, OWASP LLM01 |
| Secrets go along into the new session | the redactor runs over the draft and again over your text; it knows common shapes only | CWE-312 |
| Oversized or broken files and excerpts | size caps before parsing; an excerpt that is too long is refused, not cut | CWE-400, CWE-770 |
| The window names a session of another project | only sessions that worked in the attached folder | CWE-639 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

In the window, in a Develop chat: **Go back** on one of your messages, **Fork…** on an answer. For runs of the terminal
program: **Develop, Plan, Runs of nexus** (shown when the folder has such sessions).

```bash
nexus checkpoint auto on                       # once, so that files can go back later
nexus sessions prompts 0123456789abcdef
nexus sessions rewind 0123456789abcdef --before 2 --files
nexus sessions rewind 0123456789abcdef --undo

nexus sessions fork 0123456789abcdef > excerpt.txt    # read and edit it
nexus sessions fork 0123456789abcdef --agent "second idea" --excerpt excerpt.txt
```

All options: [nexus](../commands/nexus.md#go-back-in-a-session-or-fork-it-shp-9).

## 5. Dependencies

Git, which must be installed. No new packages.

## 6. Limitations and known risks

* Sessions remember prompts since this version; older ones start with their next
  prompt, and so does a session that `nexus schedule` made.
* A restore is for the whole checkout, your own later changes too. Ignored files and files whose names look like secrets
  stay as they are.
* A fork starts from the last commit. Changes that are in no commit are not in the new worktree.
* The rewind file holds the same private text as the session, unencrypted, readable by your user only.
* A large excerpt can be too much for a small model. Shorten it.
* Undo brings the conversation back, not the files. For those, restore the checkpoint that the rewind names.
* A terminal chat of `nexus --live` is a session like any other; text typed into an answer is not a prompt of its own.
* Not tried on Windows and macOS yet (SHP-PC-E9).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `No checkpoint was taken for that prompt` | go back without the files; for later prompts `nexus checkpoint auto on` |
| `This session is in use by another nexus program.` | wait for the run or stop it |
| `This session holds a turn for your review.` | `nexus sessions resend ID` or `nexus sessions drop ID` |
| `There is no rewind to take back.` | a new prompt ended it |
| `needs --endpoint, --model and a task` after a rewind to the first prompt | give a prompt: `nexus --resume ID "PROMPT"` |
| `The excerpt is longer than 32 KiB.` | shorten it |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `rewind_fork` and the bridge, `core/tests/trees_cli.rs` (real programs: rewind with files, fork,
four rewinds at the same time) and `claude-ui/tests/develop-trees.test.ts`.
