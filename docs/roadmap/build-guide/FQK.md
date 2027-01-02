# Full build steps: FocusQueue and Kairos concept rows

Written 2027-01-02. Rows, gates and decisions: [FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md](../FOCUSQUEUE-KAIROS-CONCEPTS-PLAN.md).
Rules and the completion check: [BUILD-GUIDE.md](../BUILD-GUIDE.md) sections 0 and 1. **Re-read the status cell first.**

**Licence rule, above everything here:** never open, search, copy from or link the Kairos-IDE code (AGPL-3.0).
Build from our own plan text and our own contract pages only.

**How to check a row:** each row in the plan states its gate with numbers ("Safety", "Gain", "Instrument"). Write that
gate as a test or a scripted run first, then build. A row is not done until the gate passes and the numbers are archived.
This page gives the order, the place in the code and the steps; the numbers stay in the plan.

Code places: engine `claude-rust/core/src` (`work_loop.rs`, `usage.rs`, `secrets.rs`, `redact.rs`, `handoff.rs`,
`ide_choice.rs`, `ide_program.rs`, `cli_worker.rs`, `schedule.rs`) and `crates/nexus-redact`; IDE `core/src`; TandemForge
`crates/core/src`.

## Order

1. `13` secret check leftovers, `12` fixed-context audit, `10` memory benchmark (they set baselines).
2. `16` start block, `14` origin stamps, `15` receipts, `18` helper call, `11` usage ledger.
3. Board and focus: `42` leftovers, `21`, `22`, `20`, `24`, `25`, `23`.
4. Safety of work: `26`, `30`, `29`, `31`.
5. Later: `17`, `19`, `27`, `28`, `33`, `34`, `35`, `36`, then sharing `37` to `40`.

## Waiting for a person (do not build)

`FQK-2` (the owner sends the letter), `FQK-5` (after `FQK-4` and the author's answer), `FQK-9` (owner decision),
`FQK-39` (owner decision), `FQK-36` (the owner's PC).

## Partly built: what is left

| Row | What is left | Check |
|---|---|---|
| `FQK-1` parts c to e | read the list in the plan; paperwork plus its one test | the 6 seeded faults are each caught |
| `FQK-3` | open the installed IDE and the remaining hand checks in `docs/features/ide-chooser.md` | Windows run on the owner's PC |
| `FQK-4`, `FQK-43` | the Windows-specific half; stays behind its switch and out of releases until the plan's four conditions hold | stub program tests; 0 processes before consent; owner's yes |
| `FQK-6` | IDE and TandemForge writers must pass the same planted-secret and planted-path files | 0 of 60 planted secrets or paths |
| `FQK-7` | use the `FQK-16` routine instead of the temporary budget routine | budget never exceeded on 3,000 boards |
| `FQK-8` | once by hand: NEXUS to IDE and back on Windows | ids and carry fields unchanged |
| `FQK-13` | engine agent memory and lessons: keep scrubbing, add the canary test; ask their owners about refusing | 0 canaries stored |
| `FQK-41` | NEXUS reads the running marker and shows "running"; Windows run | after a kill it shows "Unknown" |
| `FQK-42` | by hand on Windows | `develop-export/v2` round trip |

## Open rows

### FQK-10 memory benchmark
1. Pair `scripts/lcb` problems with house rules a lint can check, stated in an earlier session.
2. Write the labelled fact set with one counter per must-never mistake.
3. Make broken copies of the save logic, one fault each; each must be caught before the numbers count.
4. Report 95 % intervals. Check: the "instrument" line of the row.

### FQK-11 usage ledger with source tags
Where: `usage.rs`, `usage_run_bridge.rs`, the CLI worker relay. Add purpose and task id to every record, then record
Develop chat, `work_loop.rs` and the coordinator runner. Keep exact and estimated apart. Check: no untagged call in a
50-session script; sums within 0.5 % of the endpoint's.

### FQK-12 fixed-context audit
Measure bytes and tokens sent before the person's request, per agent kind. Give each fact one owning layer with a budget;
long procedure only on demand; a test fails when a brief is over budget or repeats. Check: at least 40 % less, with
accuracy kept.

### FQK-14 origin stamps and quote check
Add `origin` to memory notes and agent memory, set only by the entry point. A quoted line must appear in a message the
person typed. Tool, file, imported and remote text can never become a standing rule. Check: 200 planted instructions, 0
become rules without Accept.

### FQK-15 receipts and held items
One record per save attempt: outcome, reason code, origin, scope, time, salted hash, never the text. A bounded owner-only
list of held proposals with accept, edit, dismiss. Check: 10,000 fuzzed attempts, none missing or containing text.

### FQK-16 budgeted start block
One routine: token limit, reserved parts for person, project, task; newest first; whole facts only; "N more not shown"
plus a read-only command. Use it in the engine, then IDE, then TandemForge. Check: 0 overruns and 0 partial entries in
3,000 random stores; start tokens 20 % under the `FQK-12` result.

### FQK-17 one-line fact files (after 12 and 16 pass)
Person, project and task files; tools only append; never rewrite the person's lines; a notice when full. Map them to the
existing project memory format. Check: the cross-agent rule-violation gate.

### FQK-18 tool-free helper call
One function: empty tool list (assert it), capped input marked untrusted, schema-checked answer, one retry, time limit,
smallest local model that passes, rule fallback, ledger tag. Its answer alone never saves or approves. Check: 200
injection canaries, 0 tool calls or writes.

### FQK-19 fact proposals from prompts
Off by default, per-task off switch, person accepts each one. Check: our own blind set of 300; wrong-fact at most 5 %,
recall 0.70, and 10 points above rules only, else ship rules only.

### FQK-20 match new work to a task
Keyword ranking first: up to three "Continue this task?" choices, no model, never automatic. Check: right task in the top
three for 90 % of 60 prompts.

### FQK-21 one focus list
1. Write the mapping page (ids, states, due dates across the three apps).
2. At most five items across projects; manual order in its own small file; "recent work" and "deadline" orders.
3. Add due dates in Develop and the IDE before the deadline order.
Check: reordering never rewrites task records.

![Mock-up, not the real app: one focus list across projects](mock-fqk21-focus.png)

### FQK-22 search with field words
Filter on each keystroke; a state or priority word becomes a filter; ids with or without prefix; spelling retry only on
no match. Check: 57 of 60 labelled queries first, and the row's speed line.

### FQK-23 one plan per task and a start card
Task folder in app data (plan, append-only log, receipts), never in the checkout. Same short card to every agent; pass it
as a private file and one environment variable. Table of which delivery works per tool version. Check: at most 750 tokens.

### FQK-24 honest status
Five words with icons (requested, running, waiting on you, stopped, unknown), each from evidence with a source and an
expiry; claims kept apart from checks; a read-only "what is really running" view. Check: 40 fault cases per app;
"running" never outlives evidence.

### FQK-25 needs-you records
`SHP-19` is built on branch `claude/shp-eng2-all` (another thread); wait for the merge and use its record. Repeats update it; agents only propose
reviews; at most five approved reviews above the focus list. Check: the scripted day of 200 signals.

### FQK-26 held turns
IDE: journal each turn before sending; after a crash show pending changes and note proposals as "held for review", never
applied or re-sent. TandemForge asks once before an autorun mission continues. Engine half is `SHP-11`. Check: 20 random
kills.

### FQK-27 read-only reader
On `SWP-C7` ("Answer from a document"): read and search inside that document's folder only; no write, shell or web.
Check: 100 known-answer questions, and 30 cases with 0 writes and 0 network.

### FQK-28 second look before "done" (study first)
Rerun `scripts/research/nti80_review_panel.py` with a larger or different model. Build only if it beats both recorded
numbers. Check: the row's gate on `scripts/lcb`.

### FQK-29 review receipt for one commit
Rules first (clean tree, secret scan, files outside announced paths, generated and log files); receipt names base and
head and is void after any new commit. Agree its shape with `SHP-6`, `SHP-10`, `SHP-24`. Check: 28 of 30 bad branches
refused, 9 of 10 good accepted, every change voids it.

### FQK-30 archive-first finish
One Finish action: release locks, snapshot uncommitted work, hidden git name for unfinished commits, trash with an empty
date, keep anything uncertain. Check: 50 random cases, nothing lost, restore works.

### FQK-31 decision points with a checkpoint
Add a checkpoint id to the existing decision record (IDE first, with `SHP-2` and rewind). Never automatic. Check: 15
cases, tree equals checkpoint and the left state can be restored.

### FQK-32 hand over two ideas
Write into `NTI-63` (ask once after a missed run) and `SHP-20` (a nudge never starts a new agent). Nothing to code here.

### FQK-33 "agents now" tiles (needs 24)
Up to six read-and-steer tiles from records the core owns, updated by events, no timer. Check: 0 timer requests.

![Mock-up, not the real app: agents waiting, running and done](mock-fqk33-tiles.png)

*Mock-up. Not built. Values are invented.*

### FQK-34 screen sheets
A bounded tree of typed parts drawn by our components; the person edits; typed edit list goes back. No agent HTML. Share
words with `SHP-21`. Check: 30 edits replay exactly.

### FQK-35 UX click-through audit
Put the twelve checks under the plan's table into each app's click-through harness (add one to TandemForge; English and
Spanish). Record the first run as the baseline. Check: 12 of 12 in all three.

### FQK-37 signed facts between my devices (needs 13, 14)
Records signed with `nexus-pq-sign` (Ed25519 and ML-DSA-65), a key file per device, one-time expiring pairing code with
the same check word on both screens. Check: the two-node lab in the row; 25 hostile records apply nothing.

### FQK-38 queue and plans on every machine
A conflict rule per record type from the sync fabric; one removal rule for boards and one for facts; approvals only from
the owning device. Check: three-node lab with cuts; same hash; deleted items stay deleted.

### FQK-40 needs-you relay
A second device answers only decisions a channel could already make; each reply bound to the action digest, one-time
number, expiry and device id, confirmed on that device; new devices start as observers. Check: the row's 20 cases.
