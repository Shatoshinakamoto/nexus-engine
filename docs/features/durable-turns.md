# Durable turns: what was sent when a program died (SHP-11)

Plan row SHP-11 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26. The idea is Sheprd's
(CREDITS.md); no code was copied.
Command reference: [commands/nexus.md](../commands/nexus.md#held-turns-shp-11).

## 1. Overview

A run can die in the middle of a turn: power cut, crash, closed terminal, Ctrl+C. Then nobody could tell whether the
question had reached the model or whether a command had run. Now NEXUS writes down each turn before it sends it. After a
crash the open turn is **held for review**. It says "not sent" or, when it may have gone out, "dispatch uncertain".
Nothing held is sent again until you say so.

## 2. How it works

```mermaid
stateDiagram-v2
  [*] --> queued: written to disk
  queued --> sent: written to disk, then the call starts
  sent --> answered
  sent --> failed: the call returned an error
  queued --> held: program died (not sent)
  sent --> held: program died (dispatch uncertain)
  held --> resent: you say "send again"
  held --> dropped: you say "drop"
```

- Written down: every model call of a `nexus` run, of a scheduled run and of `nexus-develop runner`; every command the
  model runs; every tool call that is not read-only; the coordinator actions of a background answer.
- The journal is `<data folder>/cli/turns/<session or thread id>.jsonl`. It keeps the time, where the turn came from
  (you, a message, a schedule), the prompt's SHA-256 and length, and the paths of attached files. For commands and tool
  calls it keeps their redacted text.
- A program holds a lock of the operating system on its session. The lock ends with the program, so "held" never means
  "still running". Two programs cannot use the same session at once.
- **Send again** for a `nexus` session goes on with the run. The model gets a note about what was interrupted and is told
  to check before it repeats a command. The command itself is not started again by NEXUS.
- **Send again** for a background thread makes its messages unread; the thread answers them in a new turn.
- `nexus schedule` saves the next time before a run starts. The next tick of cron does not repeat a run that died.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A question, payment or deployment goes out twice | Open turns are never retried by code; `--resume` refuses while something is held; each held turn is decided once | CWE-694 |
| The journal knows less than the other side | "Sent" is on the disk (`sync_data`) before the call. If it cannot be written, the call is not made | CWE-636, NIST SI-17 |
| Two programs work on one session | Operating-system file lock | CWE-362, CWE-667 |
| Private text in one more file | No prompt text, only hash and length; redaction; owner-only files in the data folder, never in the project; finished journals go after 30 days | CWE-532, CWE-538, CWE-276, NIST SC-28 |
| Journal files as attack input | Ids checked before use as names, no links followed, size limits, control characters removed; damaged lines count as "uncertain", not as finished | CWE-22, CWE-59, CWE-400, CWE-150 |
| A model decides for you | The desktop actions refuse a model. Going on with a run asks in a native dialog with Cancel as the default, and is logged | NIST AC-3, AC-6, AU-2, OWASP LLM06 |

## 4. How to use it

```bash
nexus sessions held                  # what is held, and why
nexus sessions resend tn_…           # or the session id: send again and go on; run options may follow
nexus sessions drop tn_…             # leave it; nothing is sent
```

In the desktop: **Develop › Agents & swarm › Held for review**, above Usage. The card appears only when something is
held. "Send again" of a run starts it without a terminal, so its questions are answered no and the model's commands do
not run. To answer them yourself, use the terminal.

## 5. Dependencies

None added.

## 6. Limitations and known risks

- Ctrl+C during a model call also leaves a held turn, since the question may have arrived.
- "Dispatch uncertain" says what is unknown. NEXUS cannot ask the model server or a tool whether it got the call.
- An error returned by the call counts as finished (`failed`), also a timeout after sending. One exception: a provider's
  usage limit puts the question back to "not sent" ([SHP-15](usage-limit-switch.md)). For background threads an
  error keeps the turn held, because their messages are already taken.
- File changes are not in the journal; each one is written whole. Look at `git diff`. An answer that arrived but was not
  worked through is asked for again when you go on.
- Not recorded: runs with `--no-save`, `nexus sessions compact`, your own `--check` and challenge checkers.
- The hash of a short, guessable prompt can be guessed. The file is readable only by you.
- "Send again" in the desktop uses `NEXUS_API_KEY` from the desktop's environment. Without it, an endpoint that needs a
  key refuses the run.

## 7. Troubleshooting

| You see | Do |
|---|---|
| "this session holds 1 turn(s) for your review" | Decide with `nexus sessions resend` or `drop`, then go on |
| "This session is in use by another nexus program" | Close the other terminal, or wait until its run ends |
| "The messages of that turn are gone" | They were cleaned up; write to the thread again |
| "Could not write the session's journal, so nothing was sent" | Free disk space or check the data folder's rights |

## 8. Test evidence

`claude-rust/core/src/turn_journal_tests.rs`, `claude-rust/core/tests/shp11_durable_turns.rs` (kills the real programs
between "sent" and "answered" and counts the requests at the server), `claude-ui/tests/held-turns.test.ts`; run `HistoryTest/runs/2026-12-26_144404Z_engine-lease-rail-turns_ce6bca4`.
Windows is not tested yet (SHP-PC-E11).
