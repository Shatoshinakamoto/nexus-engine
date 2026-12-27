# `nexus-embodb`

Command line and MCP server for the embodied intelligence databases
([`features/embodied-databases.md`](../features/embodied-databases.md)): screen atlas, task ledger and code graph.

**Privileges:** an ordinary user; never root, no GPU, no network. Database files are created mode 0600 on Unix; a
path that is a link is refused. `mcp --allow-write` lets the connected agent edit files under `--code-root`, so give
it the narrowest root that covers the task.

**Synopsis**

```
nexus-embodb <COMMAND> [FLAGS]
```

## Commands

| Command | Flags and arguments | What it does |
|---|---|---|
| `mcp` | `--vault FILE` + `--vault-key-dir DIR` (optional, both or neither; offers `vault_list` / `vault_check`, never values), `--atlas FILE` (optional), `--tasks FILE` (optional), `--skills FILE` (optional, needs `--atlas`), `--competence FILE`, `--trails FILE`, `--voices FILE`, `--saga FILE`, `--journal FILE` + `--journal-root DIR` (both or neither; EMB-18b), `--prospective FILE`, `--affordance FILE`, `--rehearsal FILE`, `--preferences FILE`, `--receipts FILE`, `--effector FILE`, `--doctwin-root DIR` + `--doctwin-db FILE`, `--demo-capture FILE`, `--world-atlas FILE`, `--vocal-gestures FILE`, `--body-schema FILE`, `--waits FILE`, `--curiosity FILE`, `--done-criteria FILE`, `--turn-taking FILE` (all optional), `--code-root DIR` (optional), `--code-db FILE` (optional; default: index in memory), `--allow-write` (off by default) | MCP server, JSON-RPC 2.0, one message per line on stdin/stdout. Only faculties given a flag are offered. Code/document roots stay outside HTTP endpoints. |
| `code-index` | `--root DIR` | Indexes and prints counts (`files`, `symbols`, `refs`, `skipped`) |
| `code-outline` | `--root DIR` `PATH` (relative to the root) | Symbols of one file with kind, lines, handle and SHA-256 |
| `code-find` | `--root DIR` `NAME` | Symbols with that exact name (max 100) |
| `code-bench` | `--root DIR` | EMB-3 measurement: index time, bytes per symbol read vs whole-file read, outline size |
| `atlas-stats` | `--atlas FILE` | Apps, states, edges, labelled states |
| `task-status` | `--tasks FILE` | The plan as a ✓ ✱ ✗ ⊘ ○ checklist plus counts |
| `task-add` | `--tasks FILE`, `--title TEXT` (1..512 B), `--parent ID`, `--needs ID` (repeatable), `--max-attempts N` (1..20, default 3) | Adds a step; refuses dependency cycles |
| `vox-info` | `--score FILE` (`.nxvox`, <= 4 MiB) | Validates a score; prints note count, length, syllable timing and the transposition that fits the human singing range |
| `vox-render` | `--score FILE`, `--out FILE` (must not exist), `--sample-rate HZ` (8000..48000, default 22050) | Writes a guide-tone WAV (mono 16-bit); never overwrites or follows an existing file |
| `task-verify` | `--tasks FILE` | Checks the event hash chain; prints the event count or `chain_broken` |
| `explain` | `--tasks FILE`, `--task-id N`, optional `--competence`, `--skills`, `--preferences`, `--affordance`, `--saga`, `--receipts`, `--app`, `--session`, `--pref-scope` | EMB-34 single-query trace joining a task to competence, preferences, affordances, saga steps and receipts |
| `doc-outline` | `--root DIR` `PATH` (relative to `--root`) | EMB-25 document twin handles (CSV/TSV cells, JSON/INI keys, Markdown headings/slides) |
| `doc-read` | `--root DIR` `HANDLE` | Reads one hashed cell/key/section/slide handle instead of the whole file |
| `journal-status` | `--journal FILE`, `--root DIR`, `--saga ID` (optional) | EMB-18b: a saga's steps (class, status) and approvals waiting for the person |
| `journal-approve` | `--journal FILE`, `--root DIR`, `--step ID` | The person approves one pending irreversible step. Never a model tool; the approval is bound to that saga and exact intent and used once |
| `journal-undo` | `--journal FILE`, `--root DIR`, `--saga ID` or `--since-minutes N` (1..10080) | Undoes newest first; stops at a step whose result changed since (the person's change is kept); lists compensations due and irreversible steps |
| `journal-bench` | `--scratch DIR` (must be empty), `--actions N` (1..5000, default 300), `--seed N` (default 18) | EMB-18b measurement on generated test data only |
| `saga-list` | `--saga FILE`, optional `--session`, `--limit N` | Lists recorded real-world actions, reversibility classes, and revert status |
| `effector-recommend` | `--effector FILE`, `--family NAME` | Recommends cheapest-first effector ladder order (`cli -> api -> mcp -> a11y -> pixels`) |
| `vocal-list` | `--vocal-gestures FILE` | Lists compact parametric vocal gesture programs (`laugh`, `hum`, `sigh`, `whistle`, `click`) |
| `vault-put` | `--vault FILE`, `--key-dir DIR`, `--name NAME` (lower-case dotted, <= 96 B), `--allow TARGET` (repeatable, required: `app:<id>`, `site:<host>` or `site:*.<domain>`, <= 32), `--ask-first` (off), `--max-per-day N` (1..1000, default 20), `--loosen` (off) | Stores or replaces a fact (EMB-17). When the fact exists, state all its rules again: if it would stop asking first or could be used more often per day, or if its old rules cannot be read, nothing is stored and the exit code is 1 (`rules_would_loosen`) unless you add `--loosen`. The VALUE is read from the first line of stdin (<= 4 KiB), never from an argument. Encrypted with AES-256-GCM and sealed together with the field's rules; key `embodb-vault.key` in `--key-dir` (created on first use, 0600 / owner-only ACL) |
| `vault-rules` | `--vault FILE`, `--key-dir DIR`, `--name NAME`, `--allow TARGET` (repeatable, required; replaces the old list), `--ask-first` (off), `--max-per-day N` (1..1000, default 20), `--loosen` (off) | Gives a stored fact new rules without typing the value again. Also needed once for each fact that a version before 2026-12-26 stored (`rules_not_sealed`): the rules in the file are not taken over, because they were not protected. All rules are stated anew, so repeat `--ask-first` and `--max-per-day` if the fact had them. Prints the old and the new rules; `old_proven` is false when the old ones come from an unsealed row. When the fact would stop asking first or could be used more often per day than before, nothing is changed and the exit code is 1 (`rules_would_loosen`) unless you add `--loosen`. A longer list of targets is not held back, because you type it out. For the person only, no MCP tool does it |
| `vault-list` | `--vault FILE`, `--key-dir DIR` | Names, rules and uses in the last 24 h; never values. A field whose rules cannot be trusted has `policy: null` and a `problem`: `rules_not_sealed` or `crypto` (changed in the file, or another key). A changed row does not hide the others; a name that is no field name is shown as `(unreadable name)` |
| `vault-forget` | `--vault FILE`, `--key-dir DIR`, `--name NAME` | Deletes a fact |
| `vault-check` | `--vault FILE`, `--key-dir DIR`, `--template FILE` (<= 64 KiB), `--target TARGET` | Which `{vault:<name>}` handles are ready, need approval, or are refused for that target; no values |
| `vault-scan` | `--vault FILE`, `--key-dir DIR`, `--file FILE` (<= 64 KiB) | Leak check: `leaked_fields` names the fields whose value appears in the file (transcript, log, pack), `unchecked_fields` those whose value could not be opened; never the values. The exit code is 0 only when nothing was found and every field could be opened: with a leaked field it is 1 (`fields_leaked`), with an unchecked one 1 (`fields_not_checked`), because the file may still hold that value. `too_short_fields` names the fields whose value has fewer than 4 bytes; they are not looked for and do not change the exit code |
| `vault-fill` | `--vault FILE`, `--key-dir DIR`, `--template FILE`, `--target TARGET`, `--approved` (off) | Executor side: fills every handle or none and PRINTS THE VALUES. For the person's own scripts or an executor, never for a model's tool loop. Each use is logged (name, target, time, outcome; no value) |
| `pack-key` | `--key-dir DIR` | Prints this machine's pack public key and, since 2026-12-13, the ML-DSA-65 key id (`pq_alg`, `pq_key_id`; `embodb-signing-mldsa65.pk8` is created owner-only next to the Ed25519 key) (creates the folder and `embodb-signing.key` on first use: 0600 on Unix, an owner-only ACL with inheritance off on Windows; a new key folder is owner-only too. An existing Ed25519 key that another account can read or change, or owns, is refused with `key_not_private` on Unix and on Windows, an ML-DSA-65 key with `bad_key`; since 2026-12-26 Windows does not lock such a file again by itself) (EMB-14) |
| `pack-export` | `--key-dir DIR`, `--out FILE` (must not exist), `--app ID` (repeatable, 1..64), `--atlas FILE`, `--skills FILE`, `--include-labels` (off); pack v2: `--app-fp APP=LABEL=KIND:VALUE` (repeatable; KIND `sha256-main-binary` with 64 hex or `package-id`), `--recipes FILE`, `--sounds FILE`, `--vocal FILE` (segment JSON, <= 64 MiB) | Writes a signed pack (v1, or v2 when any v2 flag is given) of what THIS machine learned about those apps (imported data is left out); prints the key, ML-DSA-65 key id, Merkle root and segments, `skills_left_out` (names of skills that send, pay or delete, that touch a screen of an app that was not chosen, or that open an app while `--atlas` is missing) and `names_left_out` (how many screen names came from other machines or are of unknown origin; 0 without `--include-labels`); both also give a warning on stderr. Steps that send, pay or delete are never in a pack. Every pack is hybrid-signed (Ed25519 + ML-DSA-65, both required; [hybrid-signatures](../features/hybrid-signatures.md)) |
| `pack-verify` | `--in FILE` (<= 64 MiB), `--trust HEX` (repeatable), `--key-dir DIR` (own key is trusted) | Checks signature, publisher, segment digests and Merkle root; imports nothing |
| `pack-import` | `--in FILE`, `--trust HEX` (repeatable), `--key-dir DIR`, `--atlas FILE`, `--skills FILE`, `--only atlas|skills` (repeatable) | Verifies, then merges: peer edge counts capped at 3, local edges keep theirs, labels only where free, skills start at zero runs. A peer's steps that send, pay or delete are left out and counted in `edges_refused` |

### Flag security notes

| Flag | Risk | Recommendation |
|---|---|---|
| `--allow-write` | the agent can record screens, change the plan and replace code under `--code-root` (hash-checked, undoable) | leave off for read-only help; use a dedicated root; keep the project under version control |
| `--code-root` | everything under it is readable by the agent (links and hidden folders are skipped) | do not point it at a home folder or a folder with secrets |
| `--trust` | packs from that key are imported (signature proves the publisher, not that the routes are right) | list only keys you got from the publisher in person or over a channel you trust; peer evidence is capped anyway |
| `vault-fill` | prints secret values to stdout | pipe straight into the executor; never run it from a model's tool loop or log its output |
| `--approved` | releases `ask_first` fields | pass it only after the person said yes for this fill |
| `--loosen` | the field may stop asking you, or be used more often per day | read the printed old rules first; not needed for tighter rules |
| `--allow site:*.<domain>` | any subdomain may receive the value | prefer exact hosts; wildcards only for your own domains |
| `--vault-key-dir` / `--key-dir` (vault) | the key decrypts every stored value | keep it in a private folder apart from backups of the vault file |
| `--journal-root` | the agent can write, move and delete files under it (each step undoable; files over 16 MiB need approval) | the narrowest folder that covers the task; never a home folder |
| `journal-approve` | releases one irreversible action | run it only after reading the pending intent |
| `--include-labels` | your own screen labels leave the machine | leave off unless the labels are meant to be shared |
| `--atlas` / `--tasks` / `--code-db` | files hold hashed screen structure, plan text, and old file contents (undo journal, ≤ 64 MiB) | keep them in a private folder (they are 0600) |

## MCP tools

Read-only: `vault_list`, `vault_check` (with `--vault`; there is no fill tool), `atlas_plan`, `atlas_affordances`, `atlas_stats`, `task_next`, `task_status`, `explain_task`, `code_outline`, `code_find`, `code_read`, `code_refs`, `code_callers` (NTI-6: each reference with its innermost enclosing symbol and the line text, capped at 160 characters with control characters removed; `code_outline` returns the compact shape `{name, kind, parent, lines, handle}`), `skill_list`, `skill_suggest`, `competence_assess`, `competence_report`, `trail_recall`, `trail_get`, `vox_check` (always offered), plus Part 2 read tools when configured (`saga_list`, `prospective_list`, `affordance_predict`, `rehearsal_list`, `rehearsal_get`, `pref_get`, `pref_list`, `receipts_list`, `receipts_verify`, `effector_recommend`, `doctwin_outline`, `doctwin_read`, `world_states`, `world_route`, `vocal_list`, `body_profile`, `body_adapt`, `wait_recommend`, `curiosity_stats`, `curiosity_next`, `done_check`, `turn_classify`). With `--allow-write`: `competence_record`, `trail_touch`, `trail_save`, `skill_compile`, `skill_begin`, `skill_observe`, `skill_abort`, `atlas_observe`, `atlas_record`, `atlas_label`, `task_add`, `task_start`, `task_finish`, `code_replace`, `code_undo`, `saga_record` (irreversible steps refused: `approved_by_person` from a model answers `approval_not_from_model`), `saga_rollback`, `journal_begin`, `journal_write`, `journal_mkdir`, `journal_move`, `journal_delete`, `journal_set`, `journal_external`, `journal_undo`, `journal_compensated` (with `--journal`; `journal_status` is read-only), `affordance_observe`, `pref_learn`, `effector_record`, `doctwin_replace`, `doctwin_undo`, `wait_observe`, `turn_record`. Each tool's JSON schema is returned by `tools/list`; unknown arguments are refused with `bad_arguments`; a faculty without its flag answers `not_configured`.

`skill_compile` takes `typing` (optional): `include` puts text that was typed beside the route into the skill, `skip`
leaves it out. Without it the compile stops with `typing_left_out` when the text left the screen as it was, or when one
step led back from the screen that it opened. Text with a longer way back, and text on the last screen, does not stop it.
The answer's `left_out` names what the skill does not do, typed text first; an entry with `to` is typed text that opened
another screen, which no skill can hold. It names at most 64; `left_out_more` counts the rest. `skill_begin` refuses
another machine's skill that sends, pays or deletes (`irreversible_step`).

## Environment variables

None.

## Exit codes and output

0 ok, 1 error (a fixed code such as `not_a_file`, `wrong_kind`, `bad_root`, `cycle` on stderr), 2 usage. Output is
JSON (pretty) on stdout; `mcp` writes one JSON-RPC reply per line.

## Examples

```sh
# Basic: what does this file contain?
nexus-embodb code-outline --root . crates/nexus-embodb/src/atlas.rs
# Common: a resumable plan
nexus-embodb task-add --tasks plan.db --title "Refactor parser"
nexus-embodb task-add --tasks plan.db --title "Update docs" --needs 1
nexus-embodb task-status --tasks plan.db
# Advanced: full embodied MCP server for an agent that may edit
nexus-embodb mcp --atlas atlas.db --tasks plan.db --code-root ./myproject --code-db code.db --allow-write
```

```sh
# Packs (EMB-14): share how your agent learned an app with a second machine.
nexus-embodb pack-key --key-dir ~/.nexus-embodb                       # give this key to the other machine
nexus-embodb pack-export --key-dir ~/.nexus-embodb --app notepad --atlas atlas.db --skills skills.db --out notepad.nxemb
nexus-embodb pack-verify --in notepad.nxemb --trust <publisher-key>    # on the other machine
nexus-embodb pack-import --in notepad.nxemb --trust <publisher-key> --atlas atlas.db --skills skills.db
```
