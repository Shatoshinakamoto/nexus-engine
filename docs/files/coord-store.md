# File reference: the coordinator store (`develop/coord.json`)

**What:** the store of [coordinator workflows](../features/coordinator-workflows.md): thread roles and status,
messages between threads, shared-resource queues, standing rules, decisions, project memory notes and per-project
settings, plus a short log.
**Where:** `<NEXUS Desktop data folder>/develop/coord.json`, with `coord.lock` next to it while a change is written.
The data folder is owner-only (0700 on Unix; the user's profile on Windows).
**Read and written by:** `claude-rust/core/src/coord.rs` through [`nexus-develop`](../commands/nexus-develop.md)
(`coord …` as the person, `mcp --thread=ID` as a model). Nothing else should write it.
**Added:** 2026-12-07 by the owner's request to build their coordinator workflow into NEXUS.

## Format

Pretty-printed JSON, UTF-8, at most 8 MiB; version 1. A damaged or over-cap file is refused, never repaired silently.

| Key | Type | Cap | Description |
|---|---|---|---|
| `version`, `rev` | number | – | Format version (1) and change counter. |
| `roles` | list | 2,000 | `{threadId "th_…", projectId, role coordinator\|worker, title ≤200, titleOrigin? ("remote agent" for a title set over MCP; such a title is not in the thread's context), status working\|waiting\|blocked\|review\|done, waitingOn ≤200, progress [{text, state todo\|doing\|done}] ≤24, updatedAt}`; one coordinator per project. |
| `messages` | list | 5,000 | `{id "ms_…", projectId, from (thread, person, system), to (thread or person), kind note\|relay\|turn\|handoff\|directive\|decision\|lease-expired\|moved-aside\|stopped, trust person\|model\|system, text ≤8,000, cites [{messageId, text, at}] ≤8, relayedBy?, origin?, at, deliveredAt?}`. |
| `resources` | list | 64 | `{id "rs_…", projectId, name, capacity 1-64, leaseSecs 60-86,400 (default 3,600), order fifo\|fair\|manual, backfill, takeover (default false), paused (default false), holders [{id "ls_…", threadId, class, units, note, since, until}], queue [{threadId, class, front, units, note, joinedAt, skipped}] ≤64 joins, heldMs [[thread, ms]], movedAside [[thread, times]], createdAt}`. `class` is human\|agent\|automation; `threadId` is `person` for the person, and only the person is `human` (a file that says otherwise is refused). Files from before SHP-17 have no `class`, `front`, `takeover`, `paused`, `movedAside` or lease `id`: they load as agents with take-over off. |
| `rules` | list | 500 active, 500 retired | `{id "ru_…", projectId ("" = every project), text ≤2,000, quote ≤4,000 (the person's own words), saidAt, status active\|suggested\|retired, addedBy, origin? ("remote agent" for a suggestion that came in over MCP)}`. At most 50 suggestions wait per project; they take no place from the active rules. When a 501st rule is retired, the oldest retired one goes. |
| `decisions` | list | 1,000 | `{id "dc_…", projectId, threadId, question ≤300, options [{label ≤40, consequence ≤200}] 2-4, recommended, reason ≤200, reversible (default false), status open\|answered\|auto\|withdrawn, chosen?, at, answeredAt?}`. |
| `memory` | list | 200 | `{projectId, name (slug a-z 0-9 -, ≤64), description ≤80, body ≤4 KB, updatedAt, updatedBy}`. |
| `proposedMemory` | list | 50 per project; with all waiting suggestions 3 MiB | Notes written over MCP that wait for the person, in the form of `memory`. In no prompt and no export. A file from before 2026-12-26 has no such key; that is fine. |
| `settings` | list | – | `{projectId, autoDecide (default false), copyCoordinator (default false), replyBudget (0..20, default 2, 0 = off; CWF-12)}`. A file with a budget above 20 is refused. |
| `log` | list | 500 | `{at, who, text ≤300}`. |

Times are milliseconds since the Unix epoch.

## Actions

Every text of every action is checked for keys, tokens and passwords (`nexus_redact::find_secret`). A hit refuses the
whole action; nothing is stored and the answer does not repeat the secret.

| Action | Who | Payload | Effect |
|---|---|---|---|
| `roleSet` | person; model for its own thread as worker | `projectId, threadId?, role?, title?` | Registers a thread; only the person makes a coordinator (the old one becomes a worker). |
| `statusSet` | own thread / person | `threadId?, status?, waitingOn?, progress?` | Status, what it waits on, progress lines. |
| `send` | own thread / person | `from?, to (thread id \| coordinator \| person), text, cites? [person message ids], reason? (progress \| result \| blocker \| question)` | One message; 30 per thread per minute; same project only. To the person, `reason` (default progress) becomes the message kind; past the reply budget a progress message is refused until the person writes to that thread (CWF-12). | |
| `relay` | coordinator / person | `messageId, to, note?` | Passes a message on, keeping its sender as `origin` and copying person words into `cites`. |
| `personSay` | person | `projectId, to?, text` | Records the person's own words (citable). |
| `inbox` | own thread / person | `threadId?` | Delivers up to 8 new messages: `{messages, rendered, more}`; `rendered` is the trust-labelled text the MCP server appends to tool results (CWF-8 uses it to wake a desktop thread). |
| `resourceCreate` / `resourceRemove` | person | `projectId, name, capacity?, leaseSecs?, order?, backfill?, takeover?` / `id` | Shared resource. |
| `resourceSet` | person | `resourceId, takeover` | Turns the take-over on or off for this resource (SHP-17). |
| `resourceStop` / `resourceResume` | person | `resourceId` | Emergency stop: every lease ends, nothing is granted until Resume; waiters keep their place. Works even when the message store is full. |
| `queueJoin` / `queueLeave` | own thread / person | `resourceId, threadId?, units?, note?, class? (agent \| automation)` | Wait for or take units; granted at once when they fit. The person without a `threadId` joins as himself or herself, class human; a thread is agent unless it lowers itself. The answer has `leaseId` and, after a take-over, `movedAside`. Leaving grants to the others what fits now. |
| `queueOrder` | coordinator / person | `resourceId, order [thread ids]` | New order inside each class (a `fair` queue becomes `manual`); nobody is ordered before a higher class; grants what fits. |
| `release` / `renew` | holder (person may release any) | `resourceId, threadId?, leaseId?` | With `leaseId` only that lease is meant: a late call for a lease that ended is refused. Release grants the next waiters and posts "your turn" + a handoff note to the coordinator. |
| `ruleAdd` / `ruleAccept` / `ruleRetire` | person | `projectId?, text, quote?` / `id` | Standing rules. |
| `ruleSuggest` | person; a thread with a role, for its own project | `projectId?, text, quote?` | A suggested rule (not sent to threads until accepted). |
| `decisionAsk` | own thread / person | `threadId?, question, options, recommended, reason?, reversible?` | Auto-decided only if `autoDecide` is on and `reversible` is true. |
| `decisionAnswer` | person | `id, chosen` | Sends the answer to the asking thread as person words. |
| `decisionWithdraw` | asking thread / person | `id` | Withdraws an open decision. |
| `directivePost` | person | `projectId, text, saveAsRule?` | Person words to every thread not done. |
| `settingsSet` | person | `projectId, autoDecide?, copyCoordinator?, replyBudget? (0..20)` | Project switches. |
| `memoryWrite` / `memoryRemove` | person; a thread with a role, in its own project | `projectId, name, description, body` / `projectId, name` (a thread can leave `projectId` out) | Project memory notes. Over MCP a written note goes to `proposedMemory`, and `memoryRemove` takes back only a note that still waits. |
| `memoryAccept` / `memoryDecline` | person | `projectId, name, hash` / `projectId, name` | Moves a waiting note into `memory` (it replaces a note of the same name), or drops it. `hash` stands in `coord show` and in the `proposedMemory` of the view. When the note changed after you read it, the hash no longer fits and the note keeps waiting. |

## Export layout (`coord export`)

```text
<DIR>/README.md                 how to read the folder, privacy level
<DIR>/PROJECT-INSTRUCTIONS.md   the board's project instructions (person-written)
<DIR>/STANDING-RULES.md         active rules, dated, with the person's words as > quotes
<DIR>/memory/MEMORY.md          index: one line per note, a Markdown link to the note file plus its description
<DIR>/memory/<name>.md          front matter name/description/metadata.modified, then the body
<DIR>/manifest.json             {"schema":"nexus-project-memory/v1","snapshot_utc","privacy","redaction_rules":[…],"files":[{"path","sha256","bytes"}]}
```

`redaction_rules` names what ran: `nexus-redact:keys` for a private export; `nexus-redact` and `R01`-`R10` for a public
one. A text that still holds a secret after that is left out with a note in its place.

Agreed 2026-12-07 with the thread that copies Claude's project memory into each repository
(`scripts/sync_project_memory.py` there does its own redaction for public repositories).

## Import (`coord import`)

`nexus-develop coord import --project ID --from DIR` reads another project's export (this layout). The folder must
pass `docs_kit::verify_memory_folder` (schema, allow-listed names, SHA-256 of every file, no unlisted files or links);
any problem refuses the whole folder. Each topic note becomes a memory note `imp-<name>` of the project, front matter
removed, control and bidi characters dropped, cut to 4 KB, `updatedBy: "import:<source>"`; threads see it marked
"imported from another project". Re-importing updates the same notes.

## Changing it safely

Change it only through `nexus-develop` (it validates, locks and counts revisions). To reset, stop every
`nexus-develop mcp` process and delete `coord.json`; the board is not affected. Back it up before hand edits; a file
that fails the checks is refused.

## Risks of misconfiguration

- Giving a model the person command (`coord act`) instead of an MCP server bound to its thread gives it person rights.
- Turning on `autoDecide` lets threads proceed on recommended options without you, for reversible steps only.
- A long `leaseSecs` lets a stuck thread hold the PC longer; the person can `release` any lease.
- Exporting with `--privacy public` into a public repository publishes every memory note: read them first.
