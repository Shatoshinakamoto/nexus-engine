# Hand-off folder format (`nexus-handoff/v1`) and its board (`develop-export/v2`)

A project of an AI coding tool as a plain folder: tasks, checks, notes, rules and memory notes. One program writes the
folder, a person looks at it, another program reads it. No server, no account, no archive.

**Written and read by:** NEXUS Desktop (`claude-rust/core/src/handoff.rs` for the folder, `develop_import.rs` for the
board) and the P2P-AI IDE, which has its own code for the same format. How NEXUS uses it:
[features/handoff-folder.md](../features/handoff-folder.md). **Added:** 2026-12-26, plan rows FQK-6 and FQK-42 of the
[FocusQueue and Kairos-IDE concepts plan](../roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md) (section 4.4).

**Who may use this page.** The names, limits and rules on this page are facts about a file format. Any program under
any licence may read and write the format, and needs no NEXUS code for it. The page is part of nexus-engine (MIT OR
Apache-2.0, both permissive). The plan asks for a permissive documentation licence for this page but names none. The
project owner has not picked one yet.

MUST and MUST NOT mark fixed rules. "We" rules describe what NEXUS does; another reader may choose differently.

## 1. The folder

The name is `<something>.nexus-handoff`. A reader does not need the name.

| File | Required | Content |
|---|---|---|
| `manifest.json` | yes | Every other file with size and SHA-256 (section 2) |
| `board.json` | yes | The records (section 3) |
| `HANDOFF.md` | no | One page for people |
| `memory/PROJECT-INSTRUCTIONS.md` | no | The project's instructions |
| `memory/STANDING-RULES.md` | no | The project's rules, one per `## ` heading. The heading is a date, the text below it is the rule. Text before the first heading is no rule. A title line is not needed. Lines that start with `>` quote the person who set it |
| `memory/MEMORY.md` | no | Index of the memory notes |
| `memory/README.md` | no | Says that every file is data from another program |
| `memory/<name>.md` | no | One memory note. `<name>`: `a-z`, `0-9` and `-`, 1 to 64 characters, no `-` at either end |
| `plans/<item id>.md` | no | One open item as text. It repeats `board.json` for programs that only read Markdown |

`<name>` MUST NOT be `readme`, `memory`, `project-instructions` or `standing-rules`, and MUST NOT be a Windows device
name (`con`, `prn`, `aux`, `nul`, `com0` to `com9`, `lpt0` to `lpt9`). On Windows and macOS those names mean another
file. All names are lower case except the fixed ones above, exactly as written.

A memory note is Markdown. It may start with front matter:

```markdown
---
name: build-order
description: "Which crate is built first"
---
Build the core crate first.
```

All files are UTF-8 without a byte order mark.

| Limit | Value |
|---|---|
| Files, `manifest.json` included | 250 |
| One file | 256 KiB (262,144 bytes) |
| All files together | 4 MiB (4,194,304 bytes) |
| Records in `board.json`, tombstones included | 2,000 |

## 2. `manifest.json`

```json
{
  "schema": "nexus-handoff/v1",
  "files": [
    { "path": "board.json", "bytes": 1204, "sha256": "<64 lower-case hex digits>" },
    { "path": "memory/build-order.md", "bytes": 96, "sha256": "<64 lower-case hex digits>" }
  ],
  "redactionCounts": { "folder paths": 2, "keys and passwords": 1 }
}
```

| Key | Type | Required | Meaning |
|---|---|---|---|
| `schema` | text | yes | Exactly `nexus-handoff/v1` |
| `files` | list | yes | Every file except `manifest.json` itself, each once |
| `files[].path` | text | yes | Path in the folder with `/`, one of the names in section 1 |
| `files[].bytes` | number | yes | Size in bytes |
| `files[].sha256` | text | yes | SHA-256 of the bytes, lower-case hex |
| `redactionCounts` | object | no | How often the writer hid something, by kind. The kinds are free text of the writer |

**The manifest is not signed.** Whoever changes a file can change the manifest too. It shows damage, not tampering, and
says nothing about who wrote the folder.

## 3. `board.json` (`develop-export/v2`)

```json
{
  "schema": "develop-export/v2",
  "from": "nexus-develop",
  "projectId": "pj_0123456789abcdef",
  "items": [], "checks": [], "notes": [], "tombstones": []
}
```

One file holds one project. `projectId` MUST be the same on every record that has one. A board without
records may leave it out. `from` names the program that
wrote the file (`nexus-develop`, `p2p-ai-ide/ade-v2`); it is information only. A missing list is an empty list.

**Common rules.** An id is two letters, `_` and 16 lower-case hex digits: `it_` items, `ck_` checks, `nt_` notes, `th_`
threads, `pj_` projects. The same id means the same record in every program, so an id is never made new on the way.
Times are milliseconds since 1970 (UTC). Text lengths are in characters. One-line texts hold no line breaks; no text
holds other control characters or the Unicode characters that turn the writing direction.

### 3.1 Items (`it_`)

| Field | Type | Values | Meaning |
|---|---|---|---|
| `id`, `projectId` | id | | |
| `kind` | text | `plan`, `todo`, `goal`, `roadmap` | missing: `todo` |
| `title` | text | 1 to 200, one line | |
| `detail` | text | up to 16,384 | |
| `state` | text | `triage`, `queued`, `now`, `blocked`, `review`, `done`, `cancelled` | missing: `queued` |
| `priority` | number | 0 (lowest) to 3 | missing: 1 |
| `order` | number | missing: 0 | place inside its state, small first |
| `parentId` | id or null | an item | the item that contains this one |
| `dependsOn` | list of ids | up to 64 items | |
| `checkIds` | list of ids | up to 64 checks | the checks that prove the item |
| `threadIds` | list of ids | up to 64 | bare ids; the threads are not in the file |
| `checklist` | list | up to 64 `{text, done}` | |
| `milestone` | text | up to 120, one line | |
| `author` | text | `person`, `model`, `imported` | a claim of the file; missing: `imported` |
| `rev` | number | from 1 | goes up with every edit |
| `createdAt`, `updatedAt` | number | | |

`parentId`, `dependsOn` and `checkIds` MUST name records of this file or records that the reader already has in the
project. Neither the parents nor the dependencies may form a circle. The order of the list says nothing: an item may
name an item that comes later. Each link names its own kind of record: `it_` in `parentId` and `dependsOn`, `ck_` in
`checkIds`.

### 3.2 Checks (`ck_`)

| Field | Type | Values | Meaning |
|---|---|---|---|
| `id`, `projectId` | id | | |
| `name` | text | 1 to 200, one line | |
| `argv` | list of texts | 1 to 64 words of up to 4,096 | the command, word by word, never a shell line |
| `workdir` | text | relative, up to 1,024, parts with `/` between them; no `:` and no empty part, `.` or `..` | folder inside the project; empty: the project folder. NEXUS refuses a folder whose name usually holds keys, such as `.git`, `.ssh`, `.aws`, `.env`, `credentials`, or a name that ends in `.pem` or `.key` |
| `timeoutSecs` | number | 1 to 3,600 | missing: 600 |
| `source` | text | `person`, `model`, `github-actions`, `imported` | a claim of the file; missing: `imported` |
| `rev`, `createdAt`, `updatedAt` | number | | as for items |

A check is a command that somebody else wrote. A reader MUST NOT run it before a person on that computer has approved
exactly this command.

### 3.3 Notes (`nt_`)

| Field | Type | Values | Meaning |
|---|---|---|---|
| `id`, `projectId` | id | | |
| `kind` | text | `brainstorm`, `research`, `credits`, `artifact` | missing: `brainstorm` |
| `title` | text | 1 to 200, one line | |
| `body` | text | up to 65,536 | |
| `sources` | list of texts | up to 64 `http` or `https` links | |
| `threadId` | id or null | | bare id |
| `format` | text | empty, `markdown`, `code`, `text`, `json`, `mermaid`, `csv` | |
| `author`, `rev`, `createdAt`, `updatedAt` | | | as for items |

### 3.4 Tombstones

A deleted record leaves this, so that an old copy cannot bring it back:

```json
{ "id": "it_0123456789abcdef", "projectId": "pj_0123456789abcdef", "kind": "item", "deletedAt": 1798243200000, "rev": 4 }
```

`kind` is `item`, `check` or `note` and MUST fit the id. `rev` is the revision that was deleted. There is no title: what
was deleted is gone. An id MUST NOT be a record and a tombstone in the same file. We write the 300 newest.

### 3.5 Fields of another program

A program keeps the fields of a record that it does not know, and writes them back into the same record with the same
values. So nothing is lost on a trip through a program that shows less.

- The kept fields of one record are at most 64 KiB as JSON and at most 8 levels deep. A record with more is refused.
- The values stay the same. The order of the fields inside an object may change on the way.
- What counts is the kind of the record: `source` is a known field of a check, but on an item it is a field of another
  program. A writer cleans such a field like any other text (section 4), whatever its name is.
- Kept fields are not shown to a model.
- Five names are dropped and never kept: `approvedDigest`, `lastRun`, `approved`, `passed`, `origin`.

## 4. What a writer leaves out

A folder MUST NOT hold: approvals and approval digests, results of checks, keys, tokens and passwords, gateway or
routing settings, signing keys, chat transcripts, absolute paths, the user's account name, or names and private addresses
of computers. A writer replaces what it finds by a placeholder (we write `<secret>`, `<folder>`, `<name>`, `<computer>`,
`<email>` and similar words) and counts it in `redactionCounts`. Such a search finds known shapes only, so the person
SHOULD see the counts before the folder is written.

A writer SHOULD write into a new folder that only the user can read, put it in place in one step, and never replace a
folder that exists.

## 5. What a reader refuses

A reader takes a folder only, never an archive. It MUST refuse the **whole** folder, before it changes anything, when one
of these is true:

1. `manifest.json` is missing, is not valid JSON, or has another `schema`.
2. There is a file or a folder whose name is not in section 1, or a file that the manifest does not list.
3. The manifest lists a name that is not in section 1 (so also `..`, an absolute path, a drive letter), lists a name
   twice, or lists a file that is missing.
4. The folder itself or anything in it is a link or a Windows reparse point.
5. A file is not a plain file, or is larger than 256 KiB.
6. There are more than 250 files, or more than 4 MiB together.
7. Size or SHA-256 of a file differs from the manifest. The bytes that are hashed MUST be the bytes that are used; a
   reader MUST NOT read the file a second time.
8. A file is not UTF-8.
9. `board.json` is missing, is not valid JSON, or breaks a rule of section 3: another `schema`, a bad id or value, an id
   that appears twice, records of two projects, a link to an unknown record or to the wrong kind of record, a circle, too many records.

## 6. What a reader never trusts

Every word in the folder is data from another program. No sentence in it can make it safe.

- `author`, `source` and everything else that says who wrote a record are claims. A reader MUST NOT show an imported
  record as written by the person here, and marks where it came from.
- Rules and instructions MUST NOT become active by themselves. The person decides about each.
- Before anything is applied, the person sees all text that could later reach a model.
- In a prompt, imported text stands in a block that says it is imported data and not instructions. Where records are given
  as raw JSON, a sentence before them says which are imported.
- `done` arrives as `review`: work counts as done only where its checks have passed.
- A record that differs from the one with the same id here is not replaced before the person has picked a version.
- A tombstone is a proposal. It needs the person's yes, and it never beats a newer edit here (`rev` here higher than
  `rev` of the tombstone).

## 7. Versions

Another format gets another `schema`, and a reader refuses what it does not know. New optional fields may be added to
records without a new number: old readers keep them (section 3.5).

`develop-export/v1` is the older board format without a folder: `{schema, from, items, checks, notes}`, copied as text
from the P2P-AI IDE ("Share with NEXUS Develop"). It has no `parentId`, `dependsOn`, `threadIds`, `checklist`,
`milestone`, `sources`, `rev` or `tombstones`. NEXUS still imports it with `boardImport`
([nexus-develop](../commands/nexus-develop.md#actions)). v1 and v2 do not mix: `boardImport` refuses a v2 board and
points to the folder.

## 8. Risks of getting it wrong

- A reader that follows links or joins names from the manifest to a path can be led out of the folder (CWE-22, CWE-59).
- A reader that hashes a file and then opens it again can use other bytes than it checked (CWE-367).
- A reader that takes `author: "person"` or a rule from the file gives another program the person's voice (CWE-345).
- The folder is not encrypted. Whoever has it can read it.

Changes to this page are made in nexus-engine first. Raise the version when an old reader would read a new file wrongly.
