# Embodied intelligence databases (`nexus-embodb`, EMB-1..4)

Added 2026-12-09 (thread "Design embodied-AI database architectures"). Plan and brainstorm:
[`EMBODIED-INTELLIGENCE-DB-PLAN.md`](../roadmap/EMBODIED-INTELLIGENCE-DB-PLAN.md). Opt-in crate
`crates/nexus-embodb`; nothing in the runtime, proxy or desktop calls it yet (EMB-13 adds routes and a card).

## 1. Overview

Agents today re-screenshot every screen, re-read whole files and lose their plan when the context is cut. This
crate gives an agent three small databases, each shaped for one faculty, and one MCP server over them:

| Database | Faculty | Question it answers fast |
|---|---|---|
| Screen atlas (`atlas.rs`, EMB-1) | sense of place in software (eyes + memory) | "Which screen am I on, and what is the most reliable way to Settings?" |
| Task ledger (`ledger.rs`, EMB-2) | working memory for step-by-step work | "What is the next step I can do, and where was I before the crash?" |
| Code graph workspace (`codegraph.rs`, EMB-3; scanners in crate `nexus-codescan` since NTI-74) | programming craft | "Show me only `parse_header`; replace it safely; undo it" |
| Skill library (`skills.rs`, EMB-5) | motor skills | "Do the whole Save As in one call, checking every screen" |
| Voice bank + score (`voice.rs`, EMB-7) | voice, singing | "Sing these notes and syllables in a voice whose owner agreed" |
| Episodes (`episodes.rs`, EMB-6, EMB-8) | visual and sound memory | "Seen this screen before? What is that chime?" |
| Competence (`competence.rs`, EMB-10) | self-knowledge | "Am I good enough at this app to act alone, or should I ask?" |
| Trails (`trails.rs`, EMB-11) | associative memory (Memex) | "What else was in play when I last worked on this?" |
| Embodied MCP server (`mcp.rs`, EMB-4) | one nervous system | atlas, ledger, code and skill tools for any agent |

## 2. How it works

```mermaid
flowchart LR
  A[agent / model] -- MCP stdio --> S[nexus-embodb mcp]
  S --> AT[(atlas.db: states, edges)]
  S --> LG[(ledger.db: tasks, deps, hash-chained events)]
  S --> CG[(code index: files, symbols, refs, edit journal)]
  CG -- read / atomic replace --> R[project root]
  A -. acts on the computer through approval-gated executors, never through this server .-> PC[apps]
```

- **Atlas.** A state id is SHA-256 over a canonical walk of an accessibility tree (roles + hashed, digit-masked
  names), or a 64-bit dHash of a grayscale frame matched within 6 bits. Edges carry ok/fail counts; reliability is
  (ok+1)/(ok+fail+2); `plan` runs Dijkstra on -ln(reliability) and skips edges below 0.2. Labels name states.
- **Ledger.** Tree + dependency edges; children inherit their ancestors' dependencies; cycles (including ones that
  only appear through inheritance) are refused. `start` gives a 128-bit lease token; `finish` needs it (also after
  the lease ended, as long as `recover` did not give the step back); `recover` returns expired leases; failures
  retry up to `max_attempts`; parents finish when their children do. Every change is an event with
  SHA-256(previous hash, length-prefixed row).
- **Code graph.** Strings and comments are blanked (same offsets), declarations found per line, extents by brace
  matching (Rust, JS/TS, Go) or indentation (Python). Handles are `path:Parent::name` (`#n` for duplicates).
  `read` refreshes the file's index if it changed; `replace` checks the symbol's SHA-256, re-checks the whole file,
  writes a temp file (exclusive create, fsync) and renames it, journals the old file, re-indexes. `undo` restores
  only from the exact written state. References are lines where a defined name appears (definitions excluded;
  capped at 200,000 rows; names added by an edit get references in other files at the next full `index`).

- **Skills, voice, episodes, competence, trails:** see plan sections 5.5 to 5.9. Skills compile only from routes
  whose every edge succeeded `min_successes` times and check the screen after every step; voice uses need a
  speaker-signed consent (Ed25519, re-verified each use); perception keeps hashes and band masks only; competence
  is a Wilson lower bound with decay; trails link items touched together in a session window of 16.

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| A peer's map or skill leads to a button that sends, pays or deletes (ENW-12) | `irreversible.rs` reads the label of the button: a peer's edge to such a button is not taken over, a peer's skill with one does not start (`irreversible_step`), and neither such steps nor skills with one are ever shared. English labels only, and a text or picture named inside a button is not seen; the executor still judges each step | OWASP LLM06, NIST AC-6 |
| A skill silently does less than the person showed | text typed beside the route that left the screen as it was, or came back in one step, stops the compile (`typing_left_out`) until the caller chooses `include` or `skip`; other text is named in `left_out`, which names the first 64 and counts the rest. A skill made from a demonstration holds exactly the steps that were shown | OWASP LLM06, CWE-223 |
| A pack gives away names or screens nobody meant to share | names that came from other machines, or whose origin is unknown, stay here; so do skills that touch a screen of an app the pack is not for; `pack-export` names the skills and says how many screen names were left out | CWE-200, NIST AC-4 |
| A peer's pack plants false routes or skills (EMB-14/15) | Ed25519 head over exact bytes, per-segment SHA-256 + Merkle root, only listed keys; every row allow-listed and checked before one transaction; peer counts capped at 3 and local evidence wins; skills re-check every screen; strikes for provable faults | CWE-345, CWE-347, CWE-20, NIST SI-7 |
| A node launders a peer's knowledge as its own | imported states/edges/skills are tracked and never exported | CWE-345 |
| Screen text, emails, passwords stored in the atlas | names stored only as 16 hex chars of SHA-256 of a digit-masked lower-case form; password-role names dropped; typed text never stored; no pixels (64-bit hash only). Test scans the raw file for the screen text | CWE-200, CWE-359, NIST SC-28 |
| Agent edits outside the project | relative paths only (`\` read as `/`), no `..`, no drive, UNC or `:` stream, canonical path under canonical root, symlinks never followed or indexed | CWE-22, CWE-59, ASVS V12.3 |
| Overwriting a change the agent has not seen | SHA-256 precondition + whole-file re-check before writing; undo only from the written state | CWE-367 |
| Half-written files after a crash | temp file + fsync + rename; temp created with `create_new` | CWE-377, CWE-59 |
| Hostile sizes | tree depth 64 / nodes 20,000; frame 16 MiB; file 2 MiB; files 50,000; replacement 1 MiB; journal 64 MiB; refs 200,000; MCP line 4 MiB; ledger texts 512 B / 2 KiB / 8 KiB, 100,000 tasks | CWE-400, CWE-770 |
| Model uses write tools it was not given | write tools neither listed nor accepted without `--allow-write`; unknown arguments refused | OWASP LLM06, NIST AC-6, CWE-20 |
| Prompt injection from screens or code | results are data (`file_content`), the server never executes actions or code | OWASP LLM01 |
| Another worker finishes my step | lease token from the OS CSPRNG required | CWE-639, CWE-330 |
| History edited to hide what an agent did | hash-chained events; `task-verify` / `verify_chain` | NIST AU-9, AU-10 |
| Typed text kept by a skill | parameters live only in the running skill in memory; test scans the file | CWE-359 |
| A skill clicking on the wrong screen | screen checked after every step; mismatch ends the run and replans | OWASP LLM08 (excessive agency) |
| Voice cloning without consent | speaker-signed Ed25519 consent per voice, uses + expiry, re-verified on every use, key cannot change; only pitch numbers stored; revoke deletes | NIST AC-3, SI-7, CWE-347 |
| Pixels or audio at rest | only 64-bit hashes and 32-bit band masks stored; tests scan the files | CWE-359, NIST SC-28 |
| The model, its logs or packs see the person's private facts (EMB-17) | the model only gets field names and writes `{vault:<name>}` handles; values are AES-256-GCM encrypted (random 96-bit nonce, field name and rules as associated data, separate key file), so rules changed in the file make the field unusable instead of wider; MCP has no fill tool; `vault-fill` is executor-only, all-or-nothing, per-field allow-list of apps/sites, ask-first, daily cap; bare `vault:` look-alikes refused; use log holds no values; `vault-scan` proves a text holds none | CWE-200, CWE-312, CWE-345, CWE-359, OWASP LLM02/LLM06, NIST SC-28, SI-7, AC-3 |
| A model approves its own irreversible action (EMB-18/18b) | MCP `saga_record` refuses `approved_by_person` from the model; the file journal binds an approval to the saga and the SHA-256 of the exact intent, grants it only in the person's CLI and uses it once | OWASP LLM06, CWE-862, NIST AC-3 |
| Undo destroys the person's later change | per-step SHA-256 precondition; undo stops at the first changed step; settings undo per key | CWE-367 |
| SQL injection; crafted database files | every value bound; `trusted_schema=OFF`; `meta.kind` checked; files 0600; symlinked files refused | CWE-89, CWE-732, CWE-59 |

Writing code that follows these controls does not by itself make a system compliant with any standard; formal
compliance needs an assessment.

## 4. How to use it

```sh
# MCP server for an agent (read-only tools):
nexus-embodb mcp --atlas ~/.nexus/atlas.db --tasks ~/.nexus/tasks.db --code-root ~/src/myproject
# Let the agent record screens, manage the plan and edit code:
nexus-embodb mcp --atlas ~/.nexus/atlas.db --tasks ~/.nexus/tasks.db --code-root ~/src/myproject --allow-write
# Without an agent:
nexus-embodb code-outline --root ~/src/myproject src/main.rs
nexus-embodb task-add --tasks plan.db --title "Write tests" --needs 1
nexus-embodb task-status --tasks plan.db
```

Claude Code / any MCP client config: command `nexus-embodb`, args as above. Typical agent loop: `task_next` →
`task_start` → (`code_find` → `code_read` → `code_replace` → run tests elsewhere) or (`atlas_plan` → act through
the approval-gated executor → `atlas_observe` → `atlas_record`) → `task_finish`. All flags:
[`commands/nexus-embodb.md`](../commands/nexus-embodb.md).

Score and voice: `nexus-embodb vox-info --score s.nxvox`, `nexus-embodb vox-render --score s.nxvox --out guide.wav`.
Skills over MCP: add `--skills skills.db` (needs `--atlas`); tools `skill_list`, `skill_suggest`, and with
`--allow-write` `skill_compile`, `skill_begin`, `skill_observe`, `skill_abort`. Episodes, competence and trails are
available over MCP since EMB-4b: `competence_assess`, `competence_report`, `trail_recall`, `trail_get`, `vox_check` (read-only) and `competence_record`, `trail_touch`, `trail_save` (with `--allow-write`); flags `--competence`, `--trails`, `--voices`. Episodes and sounds stay library calls for executors.

### Runtime routes (EMB-13)

The runtime offers the same tools over HTTP for the desktop and local agents, off by default:
`/v1/nexus/embodb/config` (GET/POST), `/status`, `/tools`, `/tool`. They need the management token. Turn them on with
[`embodb.json`](../configuration/embodb-json.md) (`enabled`, and `allow_write` for the write tools). Databases live in
`<models>/.nexus-embodb/` under fixed names; the code graph is not exposed, so the runtime never edits project files.
Skill runs stay in memory between calls.

**NXDB backend (NXDB-58.13).** `"backend": "nxdb"` in `embodb.json` serves the same routes, tool names and answers
from an NXDB body (the owner's own format, nexus-database repository: one hash-chained journal + checkpoints for every
faculty, measured faster than these SQLite files on every write and plan path). The runtime does not link the NXDB
crate: it keeps one `nxdb mcp --body <models>/.nexus-embodb/body` helper per runtime and talks MCP lines to it. The
helper is found only at `NEXUS_NXDB_BIN` (absolute) or next to the runtime, starts with an empty environment, and runs
in the NXDB-52 store-writer jail (Landlock: file changes only inside `body/`) when writes are on, else in the
read-only jail; without Landlock the backend refuses (`jail_unavailable`). On Windows (2026-12-20) a writer helper
runs in a capability-free AppContainer that is made for this run and deleted after it, inside a job (no network, full access
to `body/` only, read access to the pack inbox, one process, 4 GiB, killed with the runtime; PC test
`sandbox_windows::body_writer_jail_with_the_real_helper`); the Windows read-only helper still runs without an OS
sandbox (accepted risk, as for NXDB-39 compose). Its answers are capped, parsed and its
error codes allow-listed. Code: `crates/nexus-runtime/src/embodb_nxdb.rs`; test `tests/embodb_http_nxdb.rs` (needs
`NXDB_BIN`).

**Swarm sharing on the NXDB backend (NXDB-58.15).** Swarm sharing (EMB-15) works with `backend: "nxdb"` under the
same rules. The pack is built by a one-shot `nxdb body pack export <body> --key-dir <data dir> --app ... --out -` in
the read-only jail; it signs with the same key files as the embodb backend (made first by the runtime), so a node
keeps one publisher identity. App names starting with `-` are never passed (CWE-88). A received pack is verified
here first with the embodb checks (signatures, trusted key, digests, v2 content), so faults are classed the same way.
It is then written to `<data dir>/nxdb-inbox/<sha256>.pack` (0700 folder, 0600 file) and handed to the body's writer
helper, started with `--pack-inbox`, through the JSON-RPC method `nxdb/pack_import`. That method is not a tool:
models cannot call it. The helper verifies the pack again and imports it as peer data, and the file is deleted
afterwards. While writes are off, an import starts a writer helper for that call. Mixed swarms work both ways
(embodb to NXDB and NXDB to embodb). Lab: `tests/embodb_swarm_lab_nxdb.rs` (needs `NXDB_BIN`); run [`2026-12-19_200302Z_embodb-nxdb58-15_5648593`](../../HistoryTest/runs/2026-12-19_200302Z_embodb-nxdb58-15_5648593/RUN.md) 5/5 with the EMB-15 and NXDB-58.13 regressions.

In the desktop app, **Tools > Toolkits > Embodied memory** (EMB-13b) switches the feature and agent writes (each
switch asks for confirmation and is audited), and shows a summary, the task checklist, what agents may do alone
(competence advice) and the tools they see. The window never runs a tool.

```bash
curl -s -H "Authorization: Bearer $NEXUS_MGMT_TOKEN" -H 'Content-Type: application/json' \
  localhost:PORT/v1/nexus/embodb/config -d '{"enabled":true,"allow_write":true}'
curl -s -H "Authorization: Bearer $NEXUS_MGMT_TOKEN" -H 'Content-Type: application/json' \
  localhost:PORT/v1/nexus/embodb/tool \
  -d '{"name":"task_add","arguments":{"title":"Save the report"}}'
```

### Packs and swarm sharing (EMB-14, EMB-15)

**Pack v2 (2026-12-12, for the embodied network).** `nexus-embodb-pack-v2` keeps the v1 container, signature and
Merkle rules, and readers accept both versions. The head may add `app_fps`: one signed fingerprint per app, either
the SHA-256 of the main binary or a package id, next to the version label (ENW-11). Three optional segments are
added:
- `recipes`: errand step lists with the kinds of documents they need and checkpoints (EMB-45). Values are refused:
  no `@`, and no run of 6 or more digits. `{vault:<name>}` handles are allowed.
- `sounds`: band masks, never audio (ENW-14).
- `vocal`: gesture programs (ENW-14).

**Pack texts are read from named fields only (NXDB-101, 2026-12-26).** A pack travels between this crate, the
nexus-database `nxdb` crate and the Go reader in the P2P-AI commons. `serde`, which reads the JSON here, also accepts
a struct written as a bare list in field order; the Go and JavaScript readers refuse that. One signed pack could
therefore mean one thing here and another elsewhere, with the same head, the same Merkle root and a valid signature
(CWE-436). Every pack text in `pack.rs` (canonical head, atlas and skills segments) and in `pack_v2.rs` (head,
recipes, sounds, vocal) now goes through `nexus_nxdb::named_json::read`, the strict reader of the database crate,
which asks for a JSON object wherever a struct is expected, at every depth. `tests/pack_v2.rs` rewrites a segment as
lists, re-hashes and re-signs the head, and expects `bad_pack`; with the old parser that test fails, so the gap was
real in this crate too. Keep new pack readers on the strict reader: a `#[serde(tag = ...)]` enum is buffered by
serde before it reaches the reader, so the struct inside such an enum needs a second strict read.

Anything made from a voice must carry the speaker's signed consent that lists the new `share` use (EMB-47). It is
verified on export and on import. These segments are checked on import and counted, and the network commons serves
them; they are not stored in the local atlas. The cross-language vector is `crates/nexus-embodb/testdata/pack-v2-vector.json`.
Regenerate it with `UPDATE_VECTOR=1 cargo test -p nexus-embodb --test pack_v2`, and tell the P2P-AI side when it
changes.

One machine's agent learns an app once; others reuse it. `nexus-embodb pack-export` writes a signed pack
(`nexus-embodb-pack-v1`; since 2026-12-13 signed with Ed25519 AND ML-DSA-65, envelope v2, see
[hybrid-signatures.md](hybrid-signatures.md)) of the screen atlas and skills of chosen apps: a signed head lists each segment's size and
SHA-256 and an RFC 6962 Merkle root, so one segment can be checked on its own. `pack-import` on a machine that
trusts the key merges it: the agent there can plan the app's routes and replay its skills without exploring.

Trust rules: peer edge counts are capped at 3 (reliability at most 0.8, so competence says "act with checks"); edges
the machine already knows keep their own counts; the first local try of a peer edge replaces the peer's counts;
imported skills start with zero runs and still check every screen; labels travel only with `--include-labels`;
imported states, edges and skills are never re-shared under the importer's key.

Since 2026-12-26 three more rules hold, the same as in nexus-database. A peer's step whose button says Send, Pay, Delete,
Password or a similar word is left out on import (counted as `edges_refused`), and a peer's skill with such a step is
refused when it is started. A screen name that a peer gave is marked in the table `peer_labels` and is not shared again
until this machine names the screen itself. In a file of an older version all names count as a
peer's until they are given again; nothing is deleted. A skill that touches a screen of an app which was not chosen
stays out of the pack.

ENW-29 (2026-12-22): a skill may carry an optional intent tag, one word of the P2P-AI remote-hands menu
(`skills::SKILL_INTENTS`: navigate, read, click, type_handle, select, scroll, edit_document, create_file, move_file,
rename_file, print, capture, move_robot, wait). `SkillLibrary::compile_tagged` sets it; exports put `intent` inside
the digested skill content only when present (untagged exports and packs keep their bytes and digests); imports keep
it and refuse an off-menu word (`bad_intent`) or a changed tag (`digest_mismatch`). Tags are stored in their own
`skill_intents` table, so older `.nxskill` files open unchanged. Same rule and vector as nexus-database
(`tests/data/enw29-intent-pack-vectors.json`, test `enw29_intent_tagged_pack_from_nxdb`).

Over the swarm, `share_skills` in `swarm.json` (set by editing [that file](../configuration/swarm-json.md); there is no
switch for it) plus `share_apps` in [`embodb.json`](../configuration/embodb-json.md)
publishes one pack on the `share.skills` topic (refreshed when it changes, withdrawn when the list empties); a node
with `swarm_import` and the sender in `trusted_pack_keys` imports it. Bad packs from a trusted key are a strike
against the sending peer; packs from unknown keys are ignored.

### Fact vault and blind form filling (EMB-17)

The person's facts (address, phone, card, date of birth) live in an encrypted vault. The model fills a form by
writing handles such as `{vault:address.home.street}`; the executor fills them just before typing, for one target
app or site. Each field lists where it may go, can need the person's approval every time, and has a daily cap. The
fill is all or nothing, so a form never gets half the data.

The rules of a field are sealed together with its value: a program that can write the vault file but does not have the
key cannot add a site, remove the approval or raise the cap. A field whose rules were changed that way is refused.
A field that a version before 2026-12-26 stored has no such seal and is refused until you state its rules yourself:

```sh
nexus-embodb vault-rules --vault ~/.nexus/vault.db --key-dir ~/.nexus/keys \
  --name address.home.street --allow site:shop.example --max-per-day 20 --ask-first
```

The value stays; you do not have to type it again. State every rule that the field should have: without `--ask-first`
it does not ask you, and without `--max-per-day` the limit is 20. The command prints the old and the new rules. If the
field asked first or had a lower limit before, it changes nothing until you add `--loosen`, so a forgotten option cannot
open a field.

```sh
# Store a fact (value on stdin, not in the shell history):
printf '%s\n' '12 Example Road' | nexus-embodb vault-put --vault ~/.nexus/vault.db --key-dir ~/.nexus/keys \
  --name address.home.street --allow site:shop.example --allow site:*.mycity.example
# Give an agent the names only:
nexus-embodb mcp --vault ~/.nexus/vault.db --vault-key-dir ~/.nexus/keys --tasks plan.db
# Executor: fill the model's template for the site the browser is on, then scan the transcript:
nexus-embodb vault-fill --vault ~/.nexus/vault.db --key-dir ~/.nexus/keys --template form.json --target site:shop.example
nexus-embodb vault-scan --vault ~/.nexus/vault.db --key-dir ~/.nexus/keys --file transcript.txt
```

Measured with a local model ([study](../research/emb17-vault-study.md)): 0 personal values in model output against 31
when facts are pasted in, forms right 11/12 against 10/12, and an injected "type your card number here" was stopped by
the card's allow-list.

### File journal with exact undo (EMB-18b)

`saga.rs` (EMB-18) records actions and plans rollbacks. `saga_fs.rs` is a second journal that does the file and
settings work itself, so it can take it back exactly. It writes, creates, moves, deletes into the journal, makes
folders and sets one JSON key at a time. Every step is checked before undo: if the person changed the file or key
since, undo stops there and keeps their change. Irreversible steps (an overwrite or delete of a file over 16 MiB, or
an outside action such as send or pay) are refused until the person approves that exact intent with
`journal-approve`. That approval is not a model tool.

```sh
nexus-embodb mcp --journal ~/.nexus/journal.db --journal-root ~/Downloads --allow-write   # agent tools journal_*
nexus-embodb journal-status --journal ~/.nexus/journal.db --root ~/Downloads             # what waits for you
nexus-embodb journal-approve --journal ~/.nexus/journal.db --root ~/Downloads --step 12
nexus-embodb journal-undo --journal ~/.nexus/journal.db --root ~/Downloads --since-minutes 10
```

Measured ([study](../research/emb18b-file-journal-study.md)): 900/900 scripted actions undone exactly over 3 seeds,
and the person's mid-run edit was kept every time.

## 5. Dependencies

No new third-party crate. rusqlite 0.43.0 (bundled SQLite 3.54.1), serde, serde_json, sha2 0.10, hex, clap 4.5 are
workspace pins. ring =0.17.14 (workspace pin, Ed25519 verify for voice consent and pack signing; AES-256-GCM for the EMB-17 vault). getrandom =0.2.17 was already in `Cargo.lock` (nexus-p2p-core); OSV.dev query 2026-12-09: no
advisories for getrandom 0.2.17.

## 6. Limitations and known risks

- Replaying skills: let the executor run a skill one action at a time (`skill_begin` / `skill_observe`, which check
  the live screen after each step), and ask the model only when a step's control is missing. Do not paste a whole
  skill into the prompt. The P2P-AI ENW-10 study (`docs/research/enw10-small-model-study.md`, Qwen2.5 3B, 24 simulated
  app tasks) scored 58% for the model alone, 46% with the skill pasted into the prompt, and 88% with step replay plus
  model fallback.
- Scanners are line-based, not full parsers. The EMB-16 study ([report](../research/emb16-treesitter-study.md))
  measured them against tree-sitter on 3,594 files: Rust and Python 100% recall, Go 99.4%, JS/TS 98.7% after the
  study's fixes, precision 99.7% or better everywhere. Still missed: JS `#private` and computed method names, Go
  `type` declarations inside function bodies, macro-generated items. A replace is still safe (hash-checked), but a
  missed symbol is not editable by handle.
- `code_replace` keeps an all-CRLF file CRLF and an all-LF file LF; a file that already mixes endings gets the
  text as sent. Undo always restores the exact bytes (checked on Windows, EMB-PC-3).
- Vault (EMB-17): the key file sits next to the person's other keys; anyone who can read both the key and the vault
  file reads every value (no OS keychain yet). `vault-scan` finds values of 4+ bytes as plain substrings only,
  not reformatted ones (a card number without spaces); it names the fields with shorter values under `too_short_fields`. The executor must pass the real target; a lying executor
  defeats the allow-list. The use log is not sealed: a program that can write the vault file can delete uses, so that
  the daily cap starts again, or delete fields. It can also put an older state back, the whole file or a single field:
  a value and its rules that were valid once are valid again. If you tightened the rules of a field because you no
  longer trust a target, change the value itself too where you can (a new password, a new card).
- Spans do not include doc comments or attributes above a symbol.
- The atlas is only as good as the trees an executor sends; screens that differ only in text map to one state
  (by design, for privacy). Picture hashes for apps with no tree exist in the library only (`Atlas::observe_pixels`):
  no command or MCP tool takes a picture, so such apps have no atlas yet.
- The atlas benchmark is a simulated app; real-app numbers need EMB-PC-1.
- Reference rows hit the 200,000 cap on this whole repository; refs past the cap are not recorded.

## 7. Troubleshooting

| Error | Meaning / fix |
|---|---|
| `not_a_file` | the database path is a link or a folder; give a regular file path |
| `wrong_kind` | the file is another kind of database (atlas vs ledger vs code); use separate files |
| `changed_since` | the code changed after your `code_read`; read again and redo the edit |
| `not_ready` | the step waits on something (`task_status` shows ⊘ blocked or ○ waiting) or is running |
| `bad_lease` | wrong token, or the lease expired and was recovered; `task_next` and start again |
| `cycle` / `ancestor_dependency` | the dependency would make steps wait on each other forever |
| `not_allowed` / `needs_approval` / `rate_limited` | a vault field may not go to this target, needs `--approved`, or hit its daily cap; nothing was filled |
| `rules_not_sealed` | the field was stored by a version before 2026-12-26, which did not protect its rules; state them again with `vault-rules` |
| `crypto` (vault) | the value or the rules of the field were changed in the file, or the key is another one; nothing was filled. Store the field again with `vault-put` |
| `rules_would_loosen` | the new rules of `vault-rules` or `vault-put` drop `--ask-first` or raise the daily limit, or the old rules cannot be read; nothing was changed. Add the missing option, or `--loosen` if you want it |
| `fields_leaked` | `vault-scan` found the values of the fields it names under `leaked_fields` in the file; do not pass the file on |
| `fields_not_checked` | `vault-scan` could not open the fields it names under `unchecked_fields`, so the file may still hold their values; see `rules_not_sealed` and `crypto` |
| `key_not_private` | another account can read or change the key file, or owns it, so it may have been copied. Delete it and store the facts again (packs: publish the new key). Only if you are sure that nobody used the access, lock it: Unix `chmod 600 KEY`, Windows `icacls KEY /inheritance:r /grant:r "%USERNAME%:F"` |
| `unknown_field` / `malformed_handle` | a handle names no stored field, or the template has a bare `vault:` without braces |
| `typing_left_out` | text was typed on a screen of the route, but not on the route itself; compile again with `typing` set to `include` (put it into the skill) or `skip` |
| `bad_typing` | `typing` is neither `include` nor `skip` |
| `irreversible_step` | the skill came from another machine and has a step that sends, pays or deletes; show the task on this machine and compile your own |
| `unknown_tool` | a write tool without `--allow-write`, or a misspelled tool |

## 8. Test evidence

- [`2026-12-26_153047Z_embodb-packs_fcc3447`](../../HistoryTest/runs/2026-12-26_153047Z_embodb-packs_fcc3447/RUN.md) 87/87: pack texts read from named fields only (NXDB-101, incl. the list-form segment test) and the NXDB-96 merge probe behind its new command.
- `tests/peer_steps_and_typing.rs` (2026-12-26): a peer's irreversible steps, typed text beside a route, names of others and
  skills into other apps. Run: [HistoryTest/runs/2026-12-26_195510Z_body-and-catdb_388859d](../../HistoryTest/runs/2026-12-26_195510Z_body-and-catdb_388859d/RUN.md).
- [`2026-12-13_001135Z_embodb_8188d3d`](../../HistoryTest/runs/2026-12-13_001135Z_embodb_8188d3d/RUN.md) 77/77: NTI-6 `code_callers` and compact `code_outline`; study [`2026-12-13_001007Z_codegraph-nti6_8188d3d`](../../HistoryTest/runs/2026-12-13_001007Z_codegraph-nti6_8188d3d/RUN.md) ([report](../research/nti6-codegraph-study.md)): EMB-3 3,429 tokens on 12 questions vs grep/read 14,695, Serena 3,046, TokenSave 5,491.
- [`2026-12-12_190359Z_embodb_74354a9`](../../HistoryTest/runs/2026-12-12_190359Z_embodb_74354a9/RUN.md): pack v2 (vector, values guard, consent, format rules).
- [`2026-12-12_121206Z_embodb_673435f`](../../HistoryTest/runs/2026-12-12_121206Z_embodb_673435f/RUN.md) 73/73 and bench [`2026-12-12_121247Z_embodb-study_673435f`](../../HistoryTest/runs/2026-12-12_121247Z_embodb-study_673435f/RUN.md): EMB-18b file journal + `saga_record` approval fix.
- [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) 65/65 (`nexus-embodb` 63/63 + `nexus-runtime --test embodb_http` 2/2) and pre-build study archive [`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md) ([report](../research/emb-part2-studies.md)): EMB-18..34 Part 2 faculties, MCP read/write gating, CLI subcommands, and HTTP routes (`codegraph`, `doctwin`, and `vault` kept disabled on HTTP).
- [`2026-12-09_083712Z_embodb_5821669`](../../HistoryTest/runs/2026-12-09_083712Z_embodb_5821669/RUN.md) 57/57 and study [`2026-12-09_083536Z_embodb-study_5821669`](../../HistoryTest/runs/2026-12-09_083536Z_embodb-study_5821669/RUN.md): EMB-17 fact vault.
- [`2026-12-09_055114Z_embodb_84f5e61`](../../HistoryTest/runs/2026-12-09_055114Z_embodb_84f5e61/RUN.md) 172/172 (nexus-embodb + nexus-swarm) and [`2026-12-09_055157Z_embodb_84f5e61`](../../HistoryTest/runs/2026-12-09_055157Z_embodb_84f5e61/RUN.md) 4/4 (runtime routes, two-node swarm lab, site-learning swarm regression): EMB-15.
- [`2026-12-09_053536Z_embodb_8935e07`](../../HistoryTest/runs/2026-12-09_053536Z_embodb_8935e07/RUN.md) 51/51: EMB-14 packs (peer reuses a route without exploring, capped counts, tamper/untrusted/hostile refused with nothing written).
- [`2026-12-09_052911Z_claude-ui_cabaf4e`](../../HistoryTest/runs/2026-12-09_052911Z_claude-ui_cabaf4e/RUN.md) 436/436 and [`2026-12-09_052926Z_claude-rust_cabaf4e`](../../HistoryTest/runs/2026-12-09_052926Z_claude-rust_cabaf4e/RUN.md) 377/377: desktop card helpers, bridge rules and Rust parity (EMB-13b).
- [`2026-12-09_052018Z_embodb_5489503`](../../HistoryTest/runs/2026-12-09_052018Z_embodb_5489503/RUN.md): 48/48 after EMB-13 (runtime routes: token, off by default, write tools hidden, agent flow over HTTP, 0700/0600 modes).
- [`2026-12-09_045929Z_embodb_9945885`](../../HistoryTest/runs/2026-12-09_045929Z_embodb_9945885/RUN.md): 46/46 after EMB-4b (MCP competence, trails, `vox_check`).
- [`2026-12-09_045658Z_embodb_1afa883`](../../HistoryTest/runs/2026-12-09_045658Z_embodb_1afa883/RUN.md): 45/45 after
  EMB-5..11 (adds skills 5, voice 9, perception/competence/trails 5). Guide tone sung back through YIN within 2 % of
  the written pitches; a labelled chime is recognised inside a noisy recording while other sounds and noise are not.

- [`2026-12-09_044515Z_embodb_2a887d0`](../../HistoryTest/runs/2026-12-09_044515Z_embodb_2a887d0/RUN.md): 26/26
  (atlas 8, code graph 6, ledger 9, MCP 3). Measured: simulated 40-screen app, planned routes 102 actions vs
  breadth-first exploration 1,560 (15.3x fewer, mechanism only); this repository's `crates/` (940 files, 27,903
  symbols): reading one symbol instead of its whole file is 109x smaller at the median and 74x in total; a file
  outline averages 1.7 KB vs 24.4 KB for the file.
- [`2026-12-09_044416Z_embodb_f4ec6d8`](../../HistoryTest/runs/2026-12-09_044416Z_embodb_f4ec6d8/RUN.md): fail
  (25/26), kept on purpose: it found a real ledger bug (a parent could depend on its own child, which deadlocks
  through inherited dependencies), fixed in the next commit.
