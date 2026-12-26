# Repository notes (SHP-5)

**Status:** Experimental. Plan row: [SHP-5](../roadmap/SHEPRD-CONCEPTS-PLAN.md#4-rows). Code:
`claude-rust/core/src/{repo_notes,mind_cli,mind_bridge}.rs`, `claude-ui/src/components/develop/DevelopRepoNotes.tsx`.

## 1. Overview

Short notes about a repository that you would otherwise tell every agent again: how to build it, what not to touch, why
something is the way it is. The notes are Markdown files. All worktrees of a repository share them, and so does
P2P-AI-IDE when it is installed for the same user. Agents get them only after you switch that on, and an agent can only
propose a note.

## 2. How it works

```mermaid
flowchart LR
  P[you] -->|save| N[(notes, Markdown)]
  N -->|MEMORY.md, own limit| Q[prompt]
  N -->|notes that fit the message, own limit| Q
  Q --> A[nexus run or Develop chat]
  A -->|NOTE block| W[(proposals)]
  W -->|you accept| N
```

* `MEMORY.md` goes into every prompt first. Other notes go in when their words fit your message, best first, at most five.
* The two parts have a limit each (4,000 and 6,000 characters; 0 to 20,000), so a long `MEMORY.md` never pushes the
  matching notes out.
* The Markdown files are the only truth. The word index is made in memory for each question, so there is none to repair.
* Every question names one repository, through the folder that you are in or attached. There is no search over all.
* **Files.** `<NEXUS data folder>/repo-memory/<repository key>/notes/*.md`, beside them `nexus-settings.json` and
  `nexus-proposals.json`. When P2P-AI-IDE already has notes of this repository, or is installed and there are none yet, its
  folder is used, so both programs show the same notes. The switch for agents is NEXUS's own.
* Limits: 200 notes, 32 KiB each, 20 proposals.

Who gets the notes: `nexus "TASK"` in this repository, and the messages you send in a Develop chat whose first attached
folder is in it. Scheduled runs, automations and `nexus-develop work` do not get them.

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| An agent plants text that steers later agents | it can only propose, never for `MEMORY.md`; you see the whole text first; off by default | OWASP LLM01, LLM06, NIST AC-6 |
| A note says "ignore your rules" | the block names itself as data and each note is in a fence that it cannot close | OWASP LLM01 |
| A password ends up in a note or a prompt | text with a secret is refused; what another program wrote is masked before it goes into a prompt | CWE-312 |
| Names such as `../x`, links, pipes, very large files | closed pattern for names, plain files only, caps | CWE-22, CWE-59, CWE-400 |
| Two programs write at once, or you accept a text that changed | one lock of the operating system for both programs; every save, delete and accept names the version it is about | CWE-362, CWE-367 |
| Notes of one project show up in another | the store is opened for one repository only | CWE-639 |

This describes controls. It is not a claim of compliance, which needs a formal assessment.

## 4. How to use it

In the window: **Develop, Plan, Repository notes**. In a terminal, inside the repository:

```bash
echo "Run make check before a commit." | nexus memory save MEMORY.md
nexus memory use on
nexus memory preview "why does the build fail?"   # exactly what a prompt gets
nexus memory proposals
nexus memory accept 0123456789abcdef
```

All options: [nexus memory](../commands/nexus.md#nexus-memory-shp-5).

## 5. Dependencies

Git, which must be installed. No new packages.

## 6. Limitations and known risks

* The matching is by words, not by meaning, and knows no word forms.
* In a chat over a Connection the notes go to that service, like your message.
* The redactor knows common shapes of secrets only. Do not write secrets into notes.
* Any program of your user can change the files.
* Notes stay on this computer; they are not in the repository.
* Sharing with P2P-AI-IDE was made from its documented file format; opening the same notes in both on Windows and macOS is
  not tried yet (SHP-PC-E5).

## 7. Troubleshooting

| Message | What to do |
|---|---|
| `The note was changed meanwhile. Read it again.` | open the note again, then make your change |
| `The person has not switched repository notes on for agents.` | `nexus memory use on` |
| `Another program is saving notes. Try again.` | wait a moment |
| `only the person can do that` | an agent started the command; type it yourself |

## 8. Test evidence

[`2026-12-26_200027Z_claude-rust_ba9fe5b`](../../HistoryTest/runs/2026-12-26_200027Z_claude-rust_ba9fe5b/RUN.md): the unit tests of `repo_notes`, `agent_cli` and the bridge, `core/tests/mind_cli.rs` (a run with and without
notes, eight processes at once, refused input) and `claude-ui/tests/develop-mind.test.ts`.

The idea is from Sheprd ([CREDITS.md](../../CREDITS.md)); no code was copied.
