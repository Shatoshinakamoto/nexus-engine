# Develop › Teams: a project's chats at a glance

Status: **Experimental**. Part of the [Develop tab](develop-tab.md). Code:
`claude-ui/src/components/develop/DevelopTeams.tsx` and `claude-ui/src/lib/teams.ts`.

## 1. Overview

A larger piece of work often runs in several chats at once: one main chat and a few subthreads, each with a part of the
work. **Teams** shows them on one page, so you do not have to open every chat to see how far it is:

- which chat is the main one (the orchestrator), and which model answers it;
- for every subthread: whether it is answering right now, works, waits, is blocked, is ready for review or is done, and
  what it waits on;
- which chats need a decision from you;
- which subthreads are finished, with a button that opens one more chat to bring their files together.

Teams is a view. It shows chats and starts new ones when you press a button. It does not hand out work, does not start
chats on its own and does not use other people's computers.

## 2. How it works

```mermaid
flowchart LR
  B[Develop board<br/>threads of the project] --> S[lib/teams.ts<br/>buildMissionControlSnapshot]
  C[Coordinator notes<br/>roles, status, steps] --> S
  A[Chats of this window<br/>who is answering now] --> S
  S --> V[Teams page]
  V -->|New subthread| N[new chat below the main chat]
  V -->|Start a merge chat| M[mergeChatPrompt<br/>files the finished chats proposed]
  M --> T[new chat, text in the message box<br/>you read it and send it]
```

- **Main chat.** The thread that has the coordinator role in this project, or else the project's first chat.
- **Subthreads.** Every other thread that is below another one, is a subagent or swarm thread, or has a role in the
  coordinator notes. Archived threads are left out.
- **State.** A chat whose model is writing now is shown as **answering**. A chat that is `done` on the board is done.
  Otherwise the coordinator notes decide (`working`, `waiting`, `blocked`, `review`, `done`), and a chat without notes
  is `waiting`.
- **Steps.** The percentage counts the finished steps of the list that the chat keeps itself. A chat without a list shows
  no number.
- **Model and place.** The second line of a card names the model and what answers the chat: this computer's engine, or a
  saved Connection by its id. A thread without messages in this app says so; a run of
  [`nexus-develop work`](../commands/nexus-develop.md#local-model-work-loop-work-cwf-10) from a terminal looks like this.
- **Waits for your decision.** Shown when an answer ended while its chat was closed and it left board changes or
  connector calls that need your yes. See
  [Answers that end while their chat is closed](develop-tab.md#answers-that-end-while-their-chat-is-closed-2026-12-26).
- **Merge chat.** **Start a merge chat** makes a chat called "Sync & Merge" and puts a message into its box. The message
  names the finished chats, names the files that more than one of them proposed, and holds the newest version of each
  proposed file, whole. A file that does not fit into 60,000 characters is named instead of cut. Nothing is sent until you
  press Send. A merge chat is not offered for merging itself.

## 3. How it is secure

Threat model: titles, notes and files were written by models and may hold instructions; the person decides from what this
page shows, so a label must not claim more than the app knows.

| Threat | Control | Reference |
|---|---|---|
| A proposed file carries instructions for the model of the merge chat | Every file is put in a fence longer than any backtick run in it and labelled as data; titles are kept on one line; you read the message before you send it | OWASP LLM01 |
| A merge overwrites files nobody looked at | Nothing is written from this page. The merge chat proposes files like any chat: each one is shown as a difference and saved only after you press **Keep** and confirm it in the app's own dialog. The app checks that the path stays in the attached folder and that the file did not change meanwhile | CWE-22, CWE-367, OWASP LLM06 |
| A label makes a chat look safer or further than it is | The place is taken from the chat's model id, and the page does not call an engine "local", because some engines also offer cloud models. "Finished" says that the chat is done or ready for review, not that its files were tested. No sandbox, peer or cost is shown, because the app does not know them | CWE-451 |
| A chat takes the main role | Only the person hands out the coordinator role; a model registers as a worker | NIST AC-6 |
| Very long chats or many files | The message is limited to 60,000 characters of files and 50 names per list | CWE-400 |
| Changes of a chat that ends out of sight | They are handled for that chat's own project only, at most once, with the same confirmations as in an open chat | CWE-362, CWE-863 |

This is code written to these controls; it is not an assessment or a compliance claim.

**Before you send a merge message,** look at the model in the chat's bar. If it belongs to a Connection, the message
goes to that service, with the files of all finished chats, also of chats that ran on this computer.

## 4. How to use it

1. Open **Develop**, pick a project, and open **Work › Teams · Mission Control**.
2. Press **New subthread**. A chat opens below the main chat. Tell it its part of the work and send the message. Start more
   for other parts; they can answer at the same time.
3. Come back to Teams. Cards change to **answering** while a model writes. Press **Refresh** to read the coordinator notes
   again.
4. Open a chat with **Waits for your decision** and apply or dismiss what it asks for.
5. When subthreads are finished, attach the project folder if you have not yet, and press **Start a merge chat**. Read the
   message, check the model, and send it.
6. Look at each file the answer proposes. Press **Keep** for the ones you want.

A chat counts as finished when its status on the board is `done`, or when its coordinator status is `review` or `done`.
You can set the board status in the chat's header.

## 5. Dependencies

No new dependency. The page uses the React version `claude-ui` already has, the Develop board and the coordinator store
([coord-store.md](../files/coord-store.md)). There was nothing new to check for known vulnerabilities.

## 6. Limitations and known risks

- Not built yet: subthreads on other people's computers, a spending cap for that, a choice of sandbox for tools, and
  running subthreads in a fixed order.
- Subthreads of a project work in the same folder. Two chats that change the same file can undo each other's work; the merge
  message names such files only when both chats proposed them.
- The merge message holds files that chats **proposed** in this app. Files that a command, an external tool or
  `nexus-develop work` wrote are not in it.
- The model makes the merge. Check the result; the page does not run tests for it.
- The coordinator notes are read when the page opens and when you press **Refresh**. Whether a chat is answering is
  always current.
- What waits for your decision is kept in memory and is gone after you close NEXUS Desktop.
- A chat counts as a merge chat when its title starts with "Sync & Merge". If you rename one, it is treated like any other
  subthread.

## 7. Troubleshooting

| What you see | What to do |
|---|---|
| "Coordinator sync" with a message | The coordinator notes could not be read. The cards show what the board says. Press **Refresh**. |
| A card says "No messages in this app" | The thread never had a chat here, for example a run from a terminal. Its board items show what it did. |
| A finished chat is missing from **Merge the finished subthreads** | It is a merge chat, or it has no messages in this app. |
| "(its chat proposed no file)" in the merge message | The chat changed files in another way or only talked about them. Add what is missing before you send. |
| "Attach the project folder first" | Without an attached folder a chat cannot propose files. Attach it in Checks, Credits or Chat › Workspace; the app asks before it attaches. |
| The main chat is not the one you expect | Give the role to another chat: `nexus-develop coord act roleSet '{"projectId":"pj_…","threadId":"th_…","role":"coordinator"}'`. |

## 8. Test evidence

The rules above are written as tests in `claude-ui/tests/teams.test.ts`, `claude-ui/tests/develop-replies.test.ts` and
`claude-ui/tests/thread-activity.test.ts`, and `claude-ui/tests/ui-smoke.mjs` opens the view in a browser with demo data.
The run `HistoryTest/runs/2026-12-26_170050Z_claude-desktop_1b55740/` archives both on Linux: 804 tests of the page passed
and 351 browser checks passed. A click-through in the desktop app still has to be done and archived.
