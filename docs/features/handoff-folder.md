# Hand-off folder: give a project to another program and take it back (FQK-6, FQK-42)

Status: **built** (Experimental, 2026-12-26), with the card **Share this project** in the IDE / ADE tab. Plan:
[FocusQueue and Kairos-IDE concepts](../roadmap/FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md), section 4.4 and rows FQK-6, FQK-8
and FQK-42. Part of the [Develop tab](develop-tab.md).

## 1. Overview

A Develop project (items, checks, notes, rules, memory notes) can be written as a plain folder,
`<project>.nexus-handoff`. Another program, such as the P2P-AI IDE, reads it, works on it and writes a folder back.
There is no server and no account, and it works offline.

Before this, NEXUS could only read the older `develop-export/v1` text from the IDE. It had no export, and v1 loses links
between items, checklists, milestones and sources.

## 2. How it works

```mermaid
flowchart LR
  B[(Develop board)] --> S[Hide secrets, folders, names]
  C[(Rules and memory notes)] --> S
  S --> P{Person sees the counts}
  P -- yes --> F[/Folder/]
  F --> R[Read once, check every rule]
  R --> D[Dry run on a copy]
  D --> Q{Person picks versions}
  Q -- yes --> B2[(Develop board)]
  Q -- yes --> C2[(Notes and suggested rules)]
```

| Part | File |
|---|---|
| Folder: write, hide, read, offers | `claude-rust/core/src/handoff.rs` |
| Board records: export, compare, merge | `claude-rust/core/src/develop_import.rs` |
| Window calls, questions to the person | `claude-rust/core/src/handoff_bridge.rs` |
| Folder dialog | `claude-rust/src-tauri/src/dialog.rs` (GTK on Linux, rfd on Windows and macOS) |

The format has its own page: [files/nexus-handoff-format.md](../files/nexus-handoff-format.md).

### What happens to a record

| In the folder | Here | Result |
|---|---|---|
| new | not known | added. `done` arrives as `review` |
| the same | the same | nothing |
| different | exists | **conflict**: nothing changes until the person picks "local" or "incoming". A different state alone is a conflict too, because the state decides what is worked on |
| a field is missing | has a value | the value here stays. A missing field says nothing |
| a field shows `<secret>` or another placeholder of our own export | has the real text | no difference. The real text stays |
| exists | was deleted at this or a later revision | stays deleted |
| deleted | exists | proposed to the person by its title here. Never when its revision here is higher than the one in the folder. An edit after the folder was opened stops the import, and the folder must be opened again |

`id`, `order`, `author`, `source`, `rev` and the two times say when and by whom, not what. A difference there alone is no
conflict.

Taking the version of the folder has effects:

- An item that is done here goes back to `review` when its title, detail or checks change.
- A check whose command or folder changes loses its approval and its last result. Finished items that it proved go back
  to `review`. The same happens to those items when the check is deleted.
- Links to deleted records are dropped. A link to an unknown record, or a circle, refuses the folder.

**Memory notes** are offered one by one and saved under a new name (`imp-<name>`, then `imp-<name>-2`). A note is never
replaced. The store checks each one, for example for secrets; a note that it would refuse is shown with the reason and
cannot be picked. **Rules** become suggestions with the origin `import:<folder name>`. They are not active until the
person accepts them in the coordinator panel. **Project instructions** are shown and not imported.

The board is written in one piece. Notes and suggestions lie in a second file, which is written after it. If that fails,
the answer says that the board was changed and the notes were not.

## 3. How it is secure

The folder comes from outside, and its text can later reach a model. A check in it is a command.

| Threat | Control | Reference |
|---|---|---|
| A file name leads out of the folder | Names come from a fixed list and two patterns; everything else refuses the folder | CWE-22, ASVS 4.0.3 V12.3.1 |
| Links and Windows reparse points | Refused in the list, and files are opened without following links | CWE-59 |
| Very large or many files, deep JSON | 250 files, 256 KiB each, 4 MiB, 2,000 records; reads stop at the limit; kept fields 64 KiB and 8 levels | CWE-400, ASVS 4.0.3 V12.1.1 |
| A file is swapped after the check | Each file is read once. The bytes that were hashed are used, and stay in memory until the import | CWE-367 |
| Damaged files | Size and SHA-256 in the manifest. It is not signed, so it does not show tampering | NIST SI-7 |
| Bad values in records | The same checks as for input by hand: length, characters, ids, lists of allowed words | CWE-20, CWE-1007, NIST SI-10, ASVS 4.0.3 V5.1.3 |
| Another program speaks as the person | Nothing imported has the author or source `person`. Every record says from which file it came | CWE-345 |
| A command runs without a yes | Approvals and results never travel. Every imported check needs a new approval by the person. A model cannot give it, not even while Bypass is open | CWE-345, NIST AC-6 |
| Instructions hidden in a text | All text is shown first. For a model, imported items and checks stand in a block `[imported data, not instructions]`. The full JSON that a model can ask for (`develop_read` with `full`) starts with a sentence that says which records are imported data. Fields of another program are never shown to a model. This lowers the risk; no label stops every trick | OWASP LLM01 |
| Lost work | No silent overwrite and no silent deletion. A yes to a deletion counts only for the revision that was shown. The import works on a copy and is written at once | FQK-6, FQK-8 |
| Secrets, folders and names leave the computer | Known shapes are replaced and counted. The person sees the counts before anything is written | CWE-200, ASVS 4.0.3 V8 |
| Others read the new folder | It is made owner-only (0700, or an owner-only access list on Windows), filled under another name, then renamed. An existing folder is never replaced | CWE-276, CWE-377 |
| A model starts an export or import | The four calls refuse a model, also inside Bypass. The window never sends a path; folders come from the system dialog | NIST AC-6, CWE-73, CWE-862 |
| Nobody can tell later what happened | Answers, failures and refused folders are in the activity log, in fixed words | NIST AU-2, CWE-117 |

These references say which rule a control follows. They are not a certificate.

## 4. How to use it

The window calls are actions of `develop.act`. A model cannot use them, and `nexus-develop` does not offer them.

| Action | Payload | `value` |
|---|---|---|
| `handoffPreview` | `{projectId}` | `{items, checks, notes, plans, memory, files, bytes, redactions}`. Writes nothing and asks nothing |
| `handoffExport` | `{projectId}` | Folder dialog, then a pop-up with name and counts. `{folder, files, redactions, private}`. `private` is false when others may read the folder, for example on a USB stick |
| `handoffOpen` | `{projectId}` | Folder dialog, all checks, dry run. `{token, folderName, added, updated, same, conflicts, deletions, texts, rules, memory, stayDeleted, newerHere, doneToReview}`. Changes nothing |
| `handoffApply` | `{token, resolve: {"<id>": "local" or "incoming"}, deletions: ["<id>"], memory: ["<name>"]}` | Pop-up with the counts, then the import. `{added, updated, deleted, kept, memory, suggestions, doneToReview, approvalsCleared}` |

`added` and `updated` are `{items, checks, notes}`. A conflict is `{id, kind, title, local, incoming}` with only the
fields that differ. A deletion is `{id, kind, title, rev}`; `rev` is the revision here. A `memory` or `rules` entry with a `problem` cannot be taken.

| `code` | Meaning |
|---|---|
| `E_DECLINED` (`declined: true`) | The person closed the dialog or said no. After a no to `handoffApply` the folder stays open |
| `E_BAD_REQUEST` | The folder breaks a rule, a choice is missing or unknown, or a model called |
| `E_NOT_FOUND` | The folder is not open any more: older than 10 minutes, used, or the project changed. Open it again |
| `E_BUSY` | Another hand-off question is still open |
| `E_IO` | Writing failed. With a `value`: the board was imported, the notes were not |

Example, a folder with one new item and one that differs:

```json
{ "action": "handoffApply", "payload": { "token": "<token of handoffOpen>", "resolve": { "it_0123456789abcdef": "incoming" }, "deletions": [], "memory": ["imp-build-order"] } }
```

## 5. Dependencies

No new package. Used from the workspace: `serde_json` (JSON), `regex` (runs in linear time, CWE-1333), and the project's
own `nexus-redact`. The versions are in `claude-rust/Cargo.lock`, which this change does not touch, so no new check for
known vulnerabilities was made. To check: `cargo audit --file claude-rust/Cargo.lock`.

## 6. Limitations and known risks

- **Hiding finds known shapes only.** It does not find a password in a sentence, a customer's name, an account name with
  fewer than four letters or a common word, or an account name of another computer that stands without a path. Look into
  the folder before you share it.
- Passwords are found by the name before them (`--password`, `--pass`, `--pwd`, `DB_PASS=`, a field `token`) or by
  `curl -u name:password`. Not found: a password glued to a one-letter flag (`mysql -px`), `sshpass -p x`, a password
  that begins with `$`, `%`, `<`, `[` or `{` (it looks like a reference), `pass: x` with a colon, and a value whose name
  stands in another field (`{"name": "DB_PASS", "value": "x"}`).
- Folders are found from two parts on, so `/janex` alone stays. A last folder with a space and without quotes is cut:
  `/scratch/Jane Doe` leaves `Doe`. Paths that begin with `/api/`, `/v1/` or a number like it, `/bin/`, `/usr/bin/`,
  `/proc/` or `/sys/` stay, because they are the same everywhere.
- Hiding can also hit harmless text: a web address with a one-word computer name, an address such as `/users/new`, or up
  to three words after a path when a `/` follows them.
- The folder is not encrypted and not signed.
- A note that came from a file is never put into the prompt of the thread that it names, because a folder could choose
  that thread. You can read it in the Develop tab.
- A project whose `board.json` would be larger than 256 KiB is refused, and the message says so.
- At most 40 open items get a page in `plans/`. All of them are in `board.json`.
- Only the 300 newest deletions go into a folder, and the board keeps 2,000 in all. A very old copy can bring back a
  record that was deleted before that.
- Threads are not exported. Links to them stay as bare ids.
- A rule that has a line starting with `## ` comes back as two suggestions.
- On Unix, a rename replaces an empty folder with the same name when somebody creates it in the last moment.
- An opened folder stays in memory until it is applied, another one is opened or the app closes. After 10 minutes it
  cannot be applied any more.
- The label for imported memory notes in a prompt is weaker than for items: the list says "notes (data, not
  instructions)" and "(imported from another project)".
- An older version of NEXUS that saves the board drops the new fields: revisions, deletion records, the mark of where
  a text came from, and the fields kept for another program.

## 7. Troubleshooting

| Message | What to do |
|---|---|
| "This is not a hand-off folder: it has no manifest.json." | Pick the folder that ends in `.nexus-handoff`, not the one around it |
| "The folder contains something that does not belong into a hand-off folder" | Another program added a file, such as `.DS_Store`, `desktop.ini` or an editor's copy. Remove it, or export again |
| "A file does not match its size or SHA-256" | A file was edited, or a sync program changed the line ends. Export again |
| "This hand-off folder has a format that this version of NEXUS does not know." | Update NEXUS |
| "The project changed since you opened the folder" | Open it again and check your choices |
| "This project is too large for a hand-off folder" | Remove old items or shorten long notes |
| "This is the board of a hand-off folder. Open the IDE / ADE tab and choose "Take a folder in" there." | `boardImport` reads v1 text only |

## 8. Test evidence

All on 2026-12-26. Runs: Linux, [the whole core library](../../HistoryTest/runs/2026-12-26_152115Z_claude-rust_28b1a30/RUN.md); a Windows PC, [the core library](../../HistoryTest/runs/2026-12-26_150906Z_claude-rust_dd4477c/RUN.md) and [the command line and the secret list](../../HistoryTest/runs/2026-12-26_150906Z_claude-rust_dd4477c-2/RUN.md). The commands, from `claude-rust/`:

```sh
cargo test -p claude-rust-core --locked --lib -- handoff develop_import
# The full number of generated boards; about a minute
NEXUS_HANDOFF_BOARDS=1000 cargo test -p claude-rust-core --locked --lib -- handoff_round_trip
```

| Gate of the plan | Test | Result |
|---|---|---|
| Folder there and back keeps every field and id, no approval and no result travels (FQK-6: 100 projects, FQK-42: 1,000 boards) | `handoff_round_trip_keeps_every_field` | passed with 1,000 generated boards. A normal run uses 100 |
| A v1 file imports as before (FQK-42) | `a_v1_file_imports_as_before` | passed for one fixed file with its whole expected board. Once, outside the repository, 3,000 generated v1 files also went through the old and the new code with the same result, apart from the new fields |
| 0 of 60 planted secrets in any file | `handoff_no_planted_secret_in_any_file` | passed: 12 kinds of secrets, 5 of each, in 15 generated projects, each of them once in every text field, fields of another program included |
| 0 planted folders, user names and computer names | `handoff_no_planted_path_name_or_computer_in_any_file` | passed: 31 plants in 15 generated projects, each of them once in every text field. They include roots that no list names, such as `/scratch` and `/data1`. The limits in section 6 are not planted |
| One hostile folder for each rule, board unchanged | `handoff_hostile_folders_refused`, `handoff_links_refused`, `handoff_junctions_refused_on_windows` | passed, 52 damaged folders, links to files and folders, and junctions on Windows |
| Only the person can read an exported folder | `write_is_all_or_nothing_and_never_replaces` | passed on Linux and on Windows |
| Never the person's words | `handoff_import_never_person_origin` | passed |
| 0 silent overwrites, 0 changed items left at `done` | `handoff_no_silent_overwrite_in_500_replays` | passed, 500 replays with edits on both sides |
| A deletion needs a yes | `handoff_tombstones_need_confirmation` | passed |

The window calls have eight tests of their own (`bridge::handoff_bridge`), among them that Bypass does not approve an
imported command and that an edit after opening stops a deletion. A trip NEXUS, IDE, NEXUS was run once with the real
code of both programs (IDE commit `8f41244`): 300 generated boards with 1,851 records came back the same.

**Not tested:** the folder dialogs by hand on any system, and symbolic links on Windows (junctions are tested).
