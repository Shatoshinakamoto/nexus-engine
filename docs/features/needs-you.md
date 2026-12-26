# Needs you: what waits, what runs, what is done (SHP-19)

Plan row SHP-19 in [SHEPRD-CONCEPTS-PLAN.md](../roadmap/SHEPRD-CONCEPTS-PLAN.md), built 2026-12-26 for this computer. The
idea is Sheprd's (CREDITS.md); no code was copied.

## 1. Overview

Several agents, runs and automations work at the same time, and each asks its questions in its own place. This list puts
them together, over all projects: first what waits for you, then what runs, then what was finished in the last three
days. You answer in the row. A chat that is too busy can be snoozed until it asks something new.

## 2. How it works

| Row | Comes from | Answer in the row |
|---|---|---|
| decision | An open decision of a thread | Its options; the recommended one is marked |
| question, blocker | The last question of a thread that you have not written to since | A text to the thread |
| held | Turns [held for review](durable-turns.md), also after a [usage limit](usage-limit-switch.md) | Send again, Drop |
| automation | A missed run, a nudge, an approval ([automations](automations.md)) | Run now, Dismiss |
| rule | A rule that a thread suggests | Accept, Decline |
| memory | A note that an agent outside wants to write | Read it in Develop › Coordinator |
| thread | Status of a coordinator thread: blocked and review wait for you, done is done, the rest runs | Open the chat |
| tests | A running [test rail](test-rail.md) | none |

- **Snooze** hides the whole thread, or the row when it has no thread. A question that comes later ends the snooze. In a
  terminal you can also give a time. After 30 days a snooze ends by itself.
- **Notification**: the status bar shows "Needs you: 3", and a short message says "3 things need you." It never says who
  or what.
- **Other machines**: rows come in through one interface (`Source` in `needs_you.rs`), and each row names its machine.
  This build has one source, this computer.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| The list becomes a way around a check | It has no rights of its own; each answer is the action of the store that asked, with its checks and dialogs | NIST AC-3 |
| An agent answers for you | The desktop actions refuse a model; `answer`, `snooze` and `wake` refuse a program that an agent started | NIST AC-6, OWASP LLM06 |
| Somebody else reads your screen | Notifications have a number, no text | CWE-200, NIST AC-11 |
| Keys or control characters in a question | Redacted, cleaned, at most 300 characters | CWE-532, CWE-150, CWE-79 |
| A damaged file hides a question | A bad snooze file hides nothing; a store that cannot be read is named in the list | CWE-390 |
| Two programs write at once | Lock file, whole writes, owner-only, at most 500 snoozes | CWE-362, CWE-276, CWE-770 |

## 4. How to use it

Desktop: **Develop › Agents & swarm**, first card, or the button in the status bar.

```bash
nexus-develop needs-you                                  # exit code 3 when something waits
nexus-develop needs-you answer decision:dc_0123456789abcdef 2
nexus-develop needs-you answer question:ms_0123456789abcdef "Use the blue one"
nexus-develop needs-you snooze thread:th_0123456789abcdef --for 2h
```

## 5. Dependencies

None added.

## 6. Limitations and known risks

- This computer only. Rows of other machines need a transport between machines, which does not exist yet.
- No notification of the operating system: the app has no such part. You see the message only in the window.
- A thread outside the coordinator shows only when its board status is "waiting". Chats that just stream are not listed.
- The status bar looks every 30 seconds, the open card every 10 seconds.
- A question can hold sensitive words that no redaction pattern knows. They show in the list, not in a notification.

## 7. Troubleshooting

| You see | Do |
|---|---|
| "That row is gone" | It was answered elsewhere; list again |
| "could not read: coordinator" | The file is damaged or locked; open Develop › Coordinator for the reason |
| A snoozed chat is back | It asked something new, or 30 days are over |

## 8. Test evidence

`claude-rust/core/src/needs_you_tests.rs`, `claude-rust/core/tests/shp19_needs_you.rs` (the real program, eight at once),
`claude-ui/tests/needs-you.test.ts`; run [`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md). Windows is not tested yet (SHP-PC-E19).
