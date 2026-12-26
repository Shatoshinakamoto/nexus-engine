# File reference: the Develop board (`develop/board.json`)

**What:** the store of the [Develop tab](../features/develop-tab.md): projects, threads, notes, plan/todo/goal/
roadmap items, checks, credits, the routing policy and an activity feed.
**Where:** `<NEXUS Desktop data folder>/develop/board.json`, with `board.lock` next to it while a change is written.
The data folder is owner-only (0700 on Unix; the user's profile on Windows).
**Read and written by:** the app core (`claude-rust/core/src/develop.rs`, through `develop.get` / `develop.act`) and
[`nexus-develop`](../commands/nexus-develop.md). Nothing else should write it.
**Added:** 2026-12-05 by the owner's Develop-tab request.

## Format

Pretty-printed JSON, UTF-8, at most 16 MiB. Top level:

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `version` | number | 1 | 1 | Format version; another version is refused. |
| `rev` | number | 0 | ≥ 0 | Bumped on every change. |
| `projects` | list | [] | ≤ 64 | `{id "pj_…", name ≤200, description ≤16 Ki, workspaces ≤8 paths, docsFolder (relative), instructions ≤16 Ki (person-only), knowledge ≤32 entries: https link or relative path without `..` (person-only), starred, archived (person-only), createdAt, updatedAt}` |
| `threads` | list | [] | ≤ 4,000 | `{id "th_…", projectId, parentId?, title, kind chat|planning|brainstorm|research|credits|subagent|swarm, status active|waiting|done|archived, conversationId?, model, contextTokens, contextLimit, shrunkAt?, summary, starred}` |
| `notes` | list | [] | ≤ 4,000 | `{id "nt_…", projectId, kind brainstorm|research|credits|artifact, title, body ≤64 Ki, sources (http/https ≤64), threadId?, format ""|markdown|code|text|json|mermaid|csv, author person|model|imported}` and the fields below |
| `items` | list | [] | ≤ 8,000 | `{id "it_…", projectId, kind plan|todo|goal|roadmap, title, detail ≤16 Ki, state triage|queued|now|blocked|review|done|cancelled, priority 0-3, order, parentId?, dependsOn ≤64 ids, threadIds, checkIds, checklist [{text, done}] ≤64, milestone, author person|model|imported}` and the fields below |
| `checks` | list | [] | ≤ 500 | `{id "ck_…", projectId, name, argv 1-64 words ≤4 Ki each, workdir (relative), timeoutSecs 1-3600 (default 600), source person|model|github-actions|imported, approvedDigest?, lastRun?}` and the fields below |
| `credits` | list | [] | ≤ 4,000 | `{id "cr_…", projectId, name, url (http/https), licence, kind code|idea|data|model|tool|paper, usedIn, evidence, status suggested|confirmed|rejected, source person|model|scan}` |
| `tombstones` | list | [] | ≤ 2,000, the oldest go first | What is left of deleted items, checks and notes: `{id, projectId, kind item|check|note, deletedAt, rev}`. No title or text. They go away with their project. |
| `routing` | object | see below | – | Routing policy. |
| `activity` | list | [] | last 500 | `{at, actor person|model, text ≤300}` |

All times are milliseconds since 1970 (UTC). Ids are two letters, `_`, 16 lowercase hex characters from the OS
random generator.

**Fields for the hand-off folder (FQK-42, added 2026-12-26).** Notes, items and checks also have:

| Key | Type | Default | Allowed | Description |
|---|---|---|---|---|
| `rev` | number | 0 | ≥ 0 | Goes up with every edit of this record. 0: not edited since this field exists; it counts as 1. |
| `origin` | text | left out | ≤ 200, one line | Which file the text came from, for example `imported file (demo.nexus-handoff, 2026-12-26)`. Only an import sets it. A model gets such items and checks in a block marked as imported data; the full JSON of the board starts with a sentence that says so. A model cannot approve such a check, not even with Bypass permissions. |
| `heldFields` | object | left out | ≤ 64 KiB, ≤ 8 levels, no control or direction characters | Fields of another program that NEXUS does not know. They go back out unchanged. Never shown in the window or to a model. |

Boards from before that date load unchanged. A NEXUS version from before that date drops these fields and `tombstones`
when it saves the board. Format of the folder: [nexus-handoff-format.md](nexus-handoff-format.md).

**Acceptance lines and "Left:" items (NTI-82, added 2026-12-13).** No new field: an item's `detail` and `checklist`
lines in the forms `file: PATH`, `symbol: NAME`, `test: NAME`, `text: "LITERAL" in PATH` and `check: NAME` are read by
[Converge](../features/develop-converge.md). Converge adds ordinary items with `kind` `todo`, `state` `triage`, a title
starting with `Left: `, `parentId` = the item it checked and the missing lines as `checklist`; items whose title starts
with `Left: ` are not checked themselves. Converge never edits or removes an item.

### Routing policy keys

| Key | Type | Default | Allowed | Security impact / recommended |
|---|---|---|---|---|
| `mode` | text | `auto` | auto, single, ladder, ladder-repeat, till-solved, fan-out, prompt-tier | `fan-out` sends a prompt to several nodes: more exposure of the prompt; prefer `ladder` for private work. |
| `backends` | list | all four | ollama, nexus, nexus-sliced, nexus-proxy | Narrow to the backends you trust. |
| `tiers` | list | 4 tiers | 1-8 `{name ≤60, backends ≥1, escalateBelow 0-1}` | – |
| `maxPasses` | number | 2 | 1-10 | Bounds work per request (CWE-400). |
| `lightShare` | number | 0.5 | 0.05-1 | Share of a volunteer used for light work. |
| `licences` | list | [] (any) | SPDX-like ids (letters, digits, `.`, `-`, `+`), ≤32 | Set it when your work must stay under compatible licences. |
| `devOrchestrator` | bool | false | – | Shows the Routing tab without a gateway connection. |

No key holds a secret; never put tokens in notes or check arguments (they are stored in plain JSON in your data
folder and checks run without your environment's keys anyway).

## Example (placeholders)

```json
{
  "version": 1,
  "rev": 3,
  "projects": [{ "id": "pj_0123456789abcdef", "name": "Demo", "description": "", "workspaces": ["/home/you/src/demo"], "docsFolder": "docs/develop", "createdAt": 1796480242842, "updatedAt": 1796480242842 }],
  "items": [{ "id": "it_0123456789abcdef", "projectId": "pj_0123456789abcdef", "kind": "goal", "title": "Ship it", "detail": "", "state": "queued", "priority": 2, "order": 1, "parentId": null, "dependsOn": [], "threadIds": [], "checkIds": ["ck_0123456789abcdef"], "checklist": [], "milestone": "", "author": "person", "createdAt": 1796480242842, "updatedAt": 1796480242842 }],
  "checks": [{ "id": "ck_0123456789abcdef", "projectId": "pj_0123456789abcdef", "name": "tests", "argv": ["cargo", "test"], "workdir": "", "timeoutSecs": 600, "source": "person", "approvedDigest": null, "lastRun": null, "createdAt": 1796480242842, "updatedAt": 1796480242842 }],
  "routing": { "mode": "auto", "backends": ["ollama", "nexus"], "tiers": [{ "name": "Tier 1", "backends": ["ollama"], "escalateBelow": 0.6 }], "maxPasses": 2, "lightShare": 0.5, "licences": ["MIT", "Apache-2.0"], "devOrchestrator": false }
}
```

## Changing it safely

Use the app or `nexus-develop act`; both validate and lock. A hand edit is read back through the same validation
(version, caps, ids, check shapes) and the app refuses a damaged file rather than guessing. Do not copy
`approvedDigest` values between checks: a digest only counts for the exact argv and folder it was made from.

Keys added on 2026-12-05 (Claude-desktop layout: `instructions`, `knowledge`, `starred`, `archived` on projects,
`starred` on threads, `format` and the `artifact` kind on notes) default to empty or false, so boards written before
that date load unchanged. Requested by the owner (Develop tab thread) for the Claude-desktop-style layout.

## Risks of misconfiguring it

- A world-readable copy (for example a backup) exposes plans and check output; keep it in owner-only folders.
- Removing `origin` by hand takes the "imported" mark from a text that somebody else wrote (CWE-345).
- Hand-setting `approvedDigest` bypasses the dialog for that exact command only; treat the file like a credential
  store for approvals.

## Channel allow-list (`develop/channels.json`) and log (`develop/channel-log.jsonl`)

**What:** the person's list of chat channels allowed to reach the board through `nexus-develop mcp --channel=NAME`
(`DEV-20`), and an append-only log of what those channels did. **Read and written by:**
`claude-rust/core/src/develop_channel.rs` (via `nexus-develop channel …` and the channel MCP server) only. The app
does not read either file. **Added:** 2026-12-07, owner's Develop plan row DEV-20 (OpenClaw-style channel access).

`channels.json`:

```json
{ "version": 1, "channels": [ { "name": "phone", "actions": ["itemAdd", "noteAdd"], "added": 1765090000 } ] }
```

| Key | Type | Allowed values | Meaning | Security impact |
|---|---|---|---|---|
| `name` | string | 1-32 of `a-z 0-9 _ -`, first a letter or digit | The name the bot passes as `--channel=` | Unknown names are refused (deny by default, NIST AC-3). |
| `actions` | array | subset of `itemAdd`, `itemUpdate`, `itemMove`, `noteAdd`, `noteUpdate` | What the bot may do | Any other name makes the whole file invalid and every channel refused (fail closed). Removing, approving and routing are never on the list (AC-6). |
| `added` | number | Unix seconds | When it was allowed | Informational. |

At most 16 channels. `channel-log.jsonl` holds one line per call: `{"t", "channel", "action", "ok"}`; it never
stores message or payload text (CWE-532), so it can be shared to show what a bot did.

**Changing it safely:** use `nexus-develop channel allow|revoke`; a hand edit is checked the same way.
**Risk:** a channel bot is reachable by whoever can message that chat. Keep the action list to `itemAdd,noteAdd`
unless the chat is private to you, and revoke a channel you no longer use.
