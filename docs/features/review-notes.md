# Review notes (SHP-6)

**Status:** Experimental. Plan row: [SHP-6](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{review_notes,mind_cli,mind_bridge}.rs`,
`claude-ui/src/{lib/diffRows.ts,components/develop/ReviewNotes.tsx}`.

## 1. Overview

You read the changes that an agent proposes and write short notes at the lines they are about. All notes together become
one numbered message, with the file, the line number and the line itself, so the agent knows what "this" means.

## 2. How it works

```mermaid
stateDiagram-v2
  [*] --> New: add a note
  New --> Sent: chat is idle, goes into the message box
  New --> Waiting: chat is answering
  Waiting --> New: Take back
  Waiting --> Sent: the answer has ended
  Sent --> Changed: change its text
  Changed --> Sent: send again
```

* Only new and changed notes go. When there are none, the button offers all of them again.
* Numbers count from 1 and are not used twice, so "3" in the agent's answer keeps its meaning.
* In a chat, the message goes into the message box behind what you have typed. You read it and send it yourself; a note
  counts as sent once it is in the box.
* **A chat that waits for your answer gets no notes**, because they could be taken for that answer. You can only copy them.
  This is so when it has proposals or tool calls that wait, an open question in the coordinator, or the status waiting.
* In a terminal, `nexus notes` keeps notes for the checkout and prints the message for you to pipe into a run.

**Files.** `<NEXUS data folder>/develop/review-notes/<folder key>/<thread id or terminal>.json`. Limits: 200 notes, 4,000
characters each, 500 characters of a quoted line, 256 KiB for one message; notes over that stay unsent.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| A line that an agent wrote poses as your words | quotes are one line, in a fence that they cannot close, and named as file text and not instructions | OWASP LLM01, CWE-74 |
| Notes answer an agent's question by accident | the shell looks at the chat's state itself; the window can only make it stricter; an unreadable state counts as waiting | NIST AC-3 |
| An agent writes notes in your name | a model gets none of the actions; in the terminal the commands of an agent run are refused | NIST AC-6, CWE-862 |
| Paths outside the project, or lines of files with secrets | relative paths without `..`, no links, no quotes from files such as `.env`; secrets are masked in quotes and refused in notes | CWE-22, CWE-59, CWE-312 |
| Markup in paths, lines and notes | plain text in the window, control characters removed | CWE-79, CWE-150 |
| Two programs change the notes at once; floods | one lock and one-step saves; the limits above | CWE-362, CWE-400 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

In the window: open a chat in **Develop** whose answer proposes file changes, open a file's diff, pick a line and write the
note. The card **Review notes** above the message box shows all of them. In a terminal, at the top of the checkout:

```bash
nexus notes add src/parser.rs:42 "Use the limit from the config."
nexus notes add src/parser.rs "Split this file."
nexus notes prompt | nexus --endpoint http://127.0.0.1:11435 --model NAME -
```

All options: [nexus notes](../commands/nexus.md#nexus-notes-shp-6).

## 5. Dependencies

Git for `--old` only. No new packages.

## 6. Limitations and known risks

* The diffs of a chat's proposed changes take notes. The diffs of checkpoints and of Explain do not yet.
* A line number is that of the moment you wrote the note. The quoted line helps the agent when lines have moved.
* A note counts as sent when it goes into the message box, even if you delete the message there; send all again then.
* Deleting a chat leaves its file with notes in the data folder.
* Not tried on Windows and macOS yet (SHP-PC-E6).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `that chat waits for your answer; answer it first` | answer the question, the proposal or the tool call |
| `That file is not in the last commit.` | leave out `--old` |
| `The file with the review notes is damaged.` | `nexus notes clear --all` |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `review_notes` and the bridge, `core/tests/mind_cli.rs` and `claude-ui/tests/develop-mind.test.ts`.

The idea is from Sheprd ([CREDITS.md](../../CREDITS.md)); no code was copied.
