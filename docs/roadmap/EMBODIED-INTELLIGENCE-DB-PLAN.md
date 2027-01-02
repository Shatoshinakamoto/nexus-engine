# Embodied intelligence databases: eyes, hands, voice and a working brain (`EMB-*`)

Owner request (2026-12-09, thread "Design embodied-AI database architectures"): brainstorm the NEXUS database engine
with creative freedom, add alternative database format architectures where they unlock new capabilities, and think
about what people need from an AI that the original idea of artificial intelligence promised: something that sees,
speaks (even sings and makes sounds others cannot), uses its hands on a real computer, programs in better ways than
driving editor windows, and works through tasks step by step, intelligently. Also: restrictive limits of today's
LLMs and old AI ideas that were never finished but are now possible.

This page is the brainstorm and the plan. IDs are `EMB-n`. Status lives in the table in section 8. It builds on, and
does not repeat: the category database ([catdb](../features/catdb-context.md)), `.dbrt`
([DBRT plan](DBRT-ARCHITECTURE-PLAN.md)), site learning ([site-learning](../features/site-learning.md)), experience
memory ([LRN plan](DB-SELF-LEARNING-PLAN.md), owned by the thread "Build self-learning database architecture"),
SQLite-NX and federation ([sqlite-nx](../features/sqlite-nx.md), [federation](../features/federation.md)), MCP-NX
([mcp-nx](../features/mcp-nx.md)), the knowledge mesh ([knowledge-mesh](../features/knowledge-mesh.md)), the fourth
mode world-state and software-agent modules
([world state](../features/fourth-mode-world-state-and-software-agents.md)), the cognitive workspace
([cognitive-workspace](../features/cognitive-workspace.md)), realtime voice ([realtime-voice](../features/realtime-voice.md))
and sleep-cycle consolidation ([sleep-cycle-dreaming](../features/sleep-cycle-dreaming.md)).

Labels used below: **Built** (code + tests on main), **Plan** (designed, not built), **Study** (only worth building if
a measurement shows a gain; owner rule 2026-12-06), **Speculative** (an idea, no design yet).

## 1. The core idea: memory shaped like the body that uses it

Today an LLM agent is a brain in a jar with a very short memory. Every turn it re-reads whole files, re-screenshots
whole screens, re-derives the plan it lost when the context was cut, and forgets what worked last time. NEXUS
already has strong pieces of a body (vision, OCR, audio input, realtime voice, world-state frames, tool calling,
code auditors), but each one keeps its knowledge either nowhere or as flat text in catdb.

A person does not store "how to open the settings page", "what my voice sounds like", "where `parse_header` is" and
"what I was halfway through" in one kind of memory. They have a sense of place, motor skills, a voice, a craft and a
working memory, each organised for the way it is used. The proposal is the same for NEXUS: **one small database
format per faculty**, each organised for its own query, all joined by one shared spine (time, episode ids,
content-addressed blobs), all opt-in, all local, all able to be packed into `.nxm` / `.dbrt` segments later.

| Faculty | Body analogy | What the agent must answer fast | Database format (this plan) | Builds on |
|---|---|---|---|---|
| Sense of place in software | eyes + hippocampus | "Which screen am I on, and what gets me to Settings?" | **Screen atlas** (`EMB-1`, Built) | world-state frames, OCR, vision |
| Working through tasks | prefrontal cortex | "What is the next thing I can do, and where was I before the crash?" | **Task ledger** (`EMB-2`, Built) | coordinator workflows, checklists |
| Programming craft | a programmer's hands and head | "Show me `parse_header` only, replace it safely, undo it" | **Code graph workspace** (`EMB-3`, Built) | SWE auditors (CAP-481..520), cognitive workspace |
| Tool use as one body | nervous system | one MCP surface over all of the above | **Embodied MCP server** (`EMB-4`, Built) | MCP-NX, catdb MCP |
| Motor skills | cerebellum | "Do the whole 'export as PDF' skill in one call, with checks" | Skill library `.nxskill` (`EMB-5`, Plan) | atlas paths, MCP-NX macro recorder (CAP-320) |
| Visual episodes | visual memory | "Have I seen this screen/picture before? what happened then?" | Keyframe episode store (`EMB-6`, Plan) | CAP-468 surprise keyframes, dHash in atlas |
| Voice and singing | mouth, larynx | "Sing this lyric on these notes in my own consented voice" | Voice bank + score `.nxvox` (`EMB-7`, Plan) | realtime voice, native TTS |
| Hearing | ears | "That's the build-finished chime / the user's voice" | Sound event memory (`EMB-8`, Plan) | native audio input, barge-in CAP-449 |
| Shared thinking space | blackboard / global workspace | several specialists post partial results to one board | Blackboard tables (`EMB-9`, Plan) | latent thought bus, coordinator |
| Self-knowledge | proprioception | "Am I any good at this app/tool? should I ask instead?" | Competence ledger (`EMB-10`, Plan) | MCP-NX competence CAP-310, proprioception vector |
| Associative recall | Memex trails | "What else was open/used when I last solved this?" | Associative trails (`EMB-11`, Plan) | catdb, lessons |
| Know-how of programming | programmer's apprentice | reusable "clichés" (patterns + their tests) | Cliché library (`EMB-12`, Plan) | code graph, lessons |

```mermaid
flowchart TB
  subgraph Spine[shared spine]
    T[timeline: ns timestamps, episode ids]
    C[content-addressed blobs: SHA-256]
  end
  E[Eyes: screen atlas EMB-1 + visual episodes EMB-6] --> Spine
  H[Hands: skills EMB-5, actions recorded on atlas edges] --> Spine
  V[Voice: voice bank + score EMB-7, ears EMB-8] --> Spine
  P[Craft: code graph EMB-3, clichés EMB-12] --> Spine
  B[Working brain: task ledger EMB-2, blackboard EMB-9] --> Spine
  L[Long-term: catdb, lessons LRN, trails EMB-11, sleep-cycle] --> Spine
  Spine --> M[One MCP surface EMB-4: plan before acting, read symbols not files, resume after crash]
  M --> A[Any agent: NEXUS CLI, desktop Develop tab, P2P-AI-IDE, external MCP clients]
```

## 2. Restrictive limits of today's LLM agents, and the database answer

| Limit people hit today | Why it happens | Database answer | Id |
|---|---|---|---|
| Computer-use agents screenshot every step and still get lost | no memory of the app's layout; every screen is new | Screen atlas: screens become remembered states, actions become edges with measured success; plan the route first, look only to confirm | EMB-1 |
| Agents redo the same exploration each session | nothing persistent between sessions | atlas + skills persist per app; shared optionally as signed bundles (as site learning does) | EMB-1, EMB-5, EMB-15 |
| "Programming" by opening an editor or re-reading whole files | text is the only interface | Code graph: read and replace one symbol by name with a hash precondition; outline a file in a few lines; find references without opening files | EMB-3 |
| Long tasks fall apart when the context is cut or the process crashes | the plan lives only in the prompt | Task ledger: plan, dependencies, leases and a hash-chained event log on disk; `next` tells the agent exactly where it was | EMB-2 |
| Agents cannot tell what they are good at | no self-model | competence ledger from atlas edge reliability, lesson counts and task outcomes; low competence means "ask the person" | EMB-10 |
| Voice is one fixed preset; no singing, no expressive sounds | TTS models have no persistent voice identity or musical score input | voice bank with consent records + a score format that aligns lyrics, notes and timing | EMB-7 |
| Tools are a flat list the model must guess between | MCP has no memory of which tool worked for what | MCP surface backed by the databases: plans, outlines and lessons are tool results, not guesses | EMB-4 |
| Mistakes repeat | errors are not remembered | experience memory (LRN, other thread) + failed atlas edges lower route reliability | LRN, EMB-1 |

## 3. Old and unfinished AI ideas that are now possible

| Idea (era) | What it wanted | What was missing then | What is possible now | Where it lands |
|---|---|---|---|---|
| Memex, Vannevar Bush (1945) | associative "trails" through everything a person read | storage, search, a way to follow links automatically | trails as rows over catdb passages, symbols, screens and tasks; an LLM writes the trail labels | EMB-11 (Plan) |
| SHRDLU, Winograd (1970) | language grounded in a world the program can see and change | the world was a toy blocks table | the "world" is a real desktop; the atlas is the grounded model of it | EMB-1 (Built) |
| STRIPS / HTN planning (1971, 1990s) | plans as operators with preconditions and effects | brittle hand-written domains | atlas edges are learned operators; the task ledger is the HTN; the LLM proposes, the database checks | EMB-1, EMB-2 (Built) |
| Hearsay-II blackboard (1976) | many specialists cooperate on one shared board (it was a *speech* system) | compute; brittle specialists | specialists are models (vision, OCR, ASR, code) posting to one SQLite board | EMB-9 (Plan) |
| Minsky frames (1974), Schank scripts | stereotyped situations with slots and defaults | knowledge entry by hand | screen states, skills and clichés are frames learned from use | EMB-1, EMB-5, EMB-12 |
| Programmer's Apprentice, MIT (1980s) | a partner that knows programming "clichés" and edits at the level of plans, not characters | no robust parsing, no model to fill gaps | code graph gives structure-level edits; an LLM supplies the cliché; tests check it | EMB-3 (Built), EMB-12 (Plan) |
| Soar chunking / ACT-R (1980s) | turn a solved sub-problem into a new rule so it is never solved slowly again | rules had to be symbolic | a successful atlas path becomes a skill; a verified fix becomes a lesson | EMB-5 (Plan), LRN |
| Case-based reasoning (1980s-90s) | solve new problems by adapting stored cases | case retrieval was weak | catdb routing + lessons + task ledger history are the case base | LRN, EMB-2 |
| Cyc (1984-) | common sense as a huge hand-written KB | hand entry never finished | common sense comes from the model; the database keeps only *this person's* world (their apps, code, voice) | whole plan |
| Gibson's affordances (1979), Brooks' subsumption (1986) | perceive what an object lets you do; layered reflexes under deliberation | robots; slow perception | atlas stores affordances per state (which actions work there); reflex skills run below the LLM | EMB-1, EMB-5 |
| Engelbart's augmentation, Smalltalk's live image (1960s-80s) | the computer as a living, inspectable, changeable environment | everything else was files | the code graph + cognitive workspace make a project a live, queryable, branchable image | EMB-3, cognitive workspace |
| Vocaloid / concatenative singing (2000s) | sing from notes + lyrics | robotic sound, licensed voice banks | neural TTS conditioned on a score; voice banks with recorded consent | EMB-7 (Plan) |

## 4. How the databases change MCP toolkits and developer environments

1. **Plan before acting.** `atlas_plan` turns "go to the export dialog" into a route with a success probability.
   The agent acts, confirms with one cheap look (structure hash or 64-bit picture hash), and records the edge. A
   computer-use agent stops being a screenshot loop.
2. **Read symbols, not files.** `code_outline`, `code_find`, `code_read`, `code_refs` return a few hundred bytes
   instead of whole files (measured on this repository, section 7). `code_replace` edits one symbol with a SHA-256
   precondition, an atomic write and an undo journal. No editor window, no whole-file rewrite, no lost concurrent
   change.
3. **Resume, don't restart.** `task_next` after a crash, a context cut or a new session returns the exact next
   leaf, with the plan's history. Leases stop two agents doing the same step; expired leases come back.
4. **Learn from outcomes.** Every atlas edge, code edit and task finish is an outcome row; experience memory (LRN)
   and the competence ledger (EMB-10) read them.
5. **One body, many clients.** The same MCP server serves the NEXUS CLI agent, the desktop Develop tab, P2P-AI-IDE
   and any external MCP client. Read-only by default; write tools only with `--allow-write`.
6. **Package and share.** Each faculty database is one SQLite file, so it can be a `.nxm` v2 segment or a `.dbrt`
   partition (DBA-8) and shared as signed bundles over the swarm, as site learning already does (EMB-15).

## 5. The three formats built now

### 5.1 Screen atlas (`EMB-1`, `crates/nexus-embodb/src/atlas.rs`)

- **State** = one screen of one app. Its id is SHA-256 over a canonical walk of the accessibility tree: roles and
  *hashed, number-masked* names (so "Inbox (12)" and "Inbox (13)" are the same screen). Password fields' names are
  dropped. No raw screen text and no pixels are stored. For apps with no accessibility tree (games, canvases,
  remote desktops) the state can come from a 64-bit difference hash (dHash) of a grayscale frame; a new frame
  within a Hamming radius (default 6 bits) of a known state *is* that state.
- **Action** = an allow-listed kind (`click`, `double_click`, `right_click`, `type`, `key`, `scroll`, `open`,
  `wait`) on a target selector. Typed text is **never** stored, only that something was typed into the target.
- **Edge** = (state, action, next state) with success and failure counts. Reliability is the Laplace estimate
  (ok+1)/(ok+fail+2); routes are found with Dijkstra on cost -ln(reliability), so the most reliable route wins and
  edges under a floor are ignored.
- **Labels** let a person or agent name a state ("export dialog") and plan to the name.

### 5.2 Task ledger (`EMB-2`, `crates/nexus-embodb/src/ledger.rs`)

- Tasks form a tree (parent/children) plus dependency edges (`needs`), with a cycle check on insert.
- `next_ready` returns runnable leaves: pending, every dependency done, every ancestor's dependencies done.
- `start` takes a lease (random 128-bit token, expiry); `finish` needs the token. `recover` returns expired leases
  to pending, so a crash loses nothing. Failures retry up to `max_attempts`, then the task is `failed` and its
  dependents report `blocked`.
- A parent finishes by itself when all its children are done.
- Every change appends to an event log where each row carries SHA-256(previous hash, row), so `verify_chain`
  detects edits (NIST AU-9, AU-10).
- `render_checklist` prints the same ✓ / ✱ / ○ checklist the project threads use.

### 5.3 Code graph workspace (`EMB-3`, `crates/nexus-embodb/src/codegraph.rs`)

- Indexes a root folder (Rust, Python, JavaScript/TypeScript, Go) into files, symbols (name, kind, line and byte
  span, SHA-256 of the symbol text, parent) and references (lines where a defined name appears). Hand-written
  scanners, no regex backtracking, no new parser dependency; strings and comments are skipped when matching braces.
- `outline`, `find`, `read`, `refs` answer from the index; `read` re-checks the file hash so stale results are
  refused, not served.
- `replace_symbol(id, expected_sha256, new_text)` checks the symbol's current bytes match the expected hash
  (optimistic concurrency, CWE-367), writes a temp file and renames it (atomic), keeps the old file in a bounded
  journal and re-indexes the file. `undo(edit)` only works when the file is still exactly what the edit wrote.
- Root confinement: every path is relative, has no `..`, and its canonical form stays under the canonical root;
  symlinks are not followed; `.git`, `target`, `node_modules` and hidden folders are skipped; file and count caps.

### 5.4 Embodied MCP server (`EMB-4`, `crates/nexus-embodb/src/mcp.rs`)

`nexus-embodb mcp --atlas A.db --tasks T.db --code-root DIR` speaks MCP (JSON-RPC 2.0 over stdio). Read-only tools:
`atlas_plan`, `atlas_stats`, `task_next`, `task_status`, `code_outline`, `code_find`, `code_read`, `code_refs`.
With `--allow-write`: `atlas_observe`, `atlas_record`, `atlas_label`, `task_add`, `task_start`, `task_finish`,
`code_replace`, `code_undo`. The server never executes an action on the computer and never runs code; it plans,
remembers and edits text inside the root. Executing actions stays with the approval-gated executors
(MCP-NX `exec_gate`, the desktop's computer-use permissions).

### 5.5 Skill library (`EMB-5`, `skills.rs`)

A route through the atlas whose every step has succeeded at least `min_successes` times (default 3) becomes a
named skill (Soar "chunking"). `type` steps become parameters (`text_1`, ...); the typed values live only in the
running skill in memory, never in the file. A run hands out one action at a time and checks the screen after each
one; a different screen ends the run as `diverged` with a fresh atlas route from where the agent really is. Runs
are counted, so a skill that stops working loses reliability. `suggest` lists proven routes between labelled
screens; export/import carry a SHA-256 digest and only import on a machine whose atlas knows the screens.

### 5.6 Voice bank and singing score (`EMB-7`, `voice.rs`)

- **Score `.nxvox`** (JSON `nexus-vox-score-v1`): tempo; notes with pitch (MIDI or `C#4`, or `rest`), beats,
  syllable (`-` = melisma), technique (`sing`, `hum`, `whistle`, `breath`, `click`), vibrato, glide, velocity. It
  gives a timeline, syllable alignment, a 10 ms F0 contour (vibrato 5.5 Hz, 80 ms glides) for a singing/TTS model,
  and a deterministic guide-tone WAV (`nexus-embodb vox-render`).
- **Voice bank**: a voice exists only with a consent record signed by the speaker's own Ed25519 key (uses
  `speech` / `singing` / `measure`, granted-to, expiry); the signature is re-checked on every use, so an edited row
  cannot widen consent, and another key cannot take over a voice id. Recordings are analysed with YIN and only
  the pitch range is stored. `fit` transposes a score into the voice's measured range; notes beyond the human
  singing range ("sounds others can't") are reported for synthetic voices.

### 5.7 Perception memory (`EMB-6`, `EMB-8`, `episodes.rs`)

- **Visual keyframes**: frames become 64-bit dHashes; a frame is kept only when it differs from the last kept
  frame of its stream by >= 10 bits, with links to an atlas state, a task and a note. `recall` answers "seen this
  before, and what happened?".
- **Sound events**: per 64 ms, the 3 strongest of 32 log-spaced bands (Hann + FFT) as a 32-bit mask; a person
  labels a sound once; later clips match by the best alignment. No pixels or audio are stored.

### 5.8 Competence ledger (`EMB-10`, `competence.rs`)

Outcomes per domain (`app:`, `skill:`, `tool:`, `task:`) with a 30-day half-life; Wilson 95 % lower bound; advice
`act` (>= 0.8), `act_with_checks` (>= 0.5) or `ask_person`. A new domain always starts at `ask_person`. Seeds from
atlas edges and skill runs. Advice only: it never grants permissions.

### 5.9 Associative trails (`EMB-11`, `trails.rs`)

Typed items (`symbol:`, `state:`, `task:`, `passage:`, `url:`, `file:`, `skill:`, `sound:`) touched in one
session are linked to the last 16 items (closer = stronger), links fade with a 14-day half-life, and `recall`
returns the strongest associates. Named trails are ordered, annotated paths (Memex), searchable by item.

## 6. Threat model (short)

| Threat | Control |
|---|---|
| Screen contents (emails, passwords, chats) leak into a stored atlas | names stored only as SHA-256 of a number-masked lower-case form; password roles dropped; typed text never stored; no pixels stored (only a 64-bit hash) (CWE-200, CWE-359, NIST SC-28) |
| Prompt injection in screen text or code steers the agent | the databases return data, not instructions; MCP results label code as file content; the server never executes (OWASP LLM01, LLM06) |
| Agent edits outside the project | root confinement, canonical path check, no symlink following (CWE-22, CWE-59) |
| Agent overwrites a newer change | SHA-256 precondition on every replace; undo only from the exact written state (CWE-367) |
| Hostile or huge input (deep trees, giant files) | depth, node, file-size, file-count, journal and argument caps (CWE-400, CWE-770) |
| Task history edited to hide what an agent did | hash-chained events + `verify_chain` (NIST AU-9, AU-10) |
| SQL injection via names or labels | every value bound as a parameter (CWE-89) |
| Voice cloning of a real person (EMB-7) | consent record signed by the voice owner required before a voice bank can be used; no import from arbitrary audio (plan) |

## 7. Measured so far

- **Symbol reads vs whole-file reads (EMB-3).** `nexus-embodb code-bench --root crates` indexes this repository's
  own crates and compares, for every symbol, the bytes an agent reads with `code_read` against reading the whole
  file. Result over 940 files / 27,903 symbols: one symbol is 109x smaller than its file at the median and 74x in
  total; a file outline averages 1.7 KB vs 24.4 KB for the file
  ([run](../../HistoryTest/runs/2026-12-09_044515Z_embodb_2a887d0/RUN.md)).
- **Atlas routes vs blind exploration (EMB-1).** A deterministic simulated app (a test fixture, not a real app)
  compares steps to reach a target screen with a learned atlas against breadth-first exploration: 102 vs 1,560
  actions over 39 goals (15.3x fewer). This shows the mechanism; real-app numbers need the PC pass (EMB-PC-1).

## 8. Tasks

| Id | Task | Status | Done when |
|---|---|---|---|
| EMB-0 | This brainstorm and plan | done (2026-12-09) | page merged on main |
| EMB-1 | Screen atlas: structure/dHash states, privacy-safe names, action edges with reliability, Dijkstra routes, labels | done (2026-12-09) | tests in `crates/nexus-embodb/tests/atlas.rs` pass; evidence in [feature page](../features/embodied-databases.md) |
| EMB-2 | Task ledger: tree + deps, cycle check, leases, recover, retries, auto-finish parents, hash-chained events, checklist | done (2026-12-09) | tests in `tests/ledger.rs` pass |
| EMB-3 | Code graph workspace: index, outline/find/read/refs, hash-checked atomic replace, undo journal, root confinement; `code-bench` | done (2026-12-09) | tests in `tests/codegraph.rs` pass; bench archived |
| EMB-4 | Embodied MCP server over EMB-1..3 (read-only default, `--allow-write`); skill tools added with EMB-5 | done (2026-12-09) | tests in `tests/mcp.rs` pass |
| EMB-4b | MCP tools for competence, trails and scores (`competence_*`, `trail_*`, `vox_check`); episodes/sounds stay library calls for executors (raw frames/audio do not belong in JSON-RPC) | done (2026-12-09) | `tests/mcp.rs` (HistoryTest `2026-12-09_045929Z_embodb_9945885`) |
| EMB-5 | Skill library `.nxskill`: compile repeated successful atlas routes into named, parameterised skills with pre/post state checks (Soar chunking) | done (2026-12-09) | a skill replays on the simulated app and refuses when the start state differs |
| EMB-6 | Visual episode store: keyframes (surprise keyframes CAP-468) keyed by dHash, linked to atlas states and task events | done (2026-12-09) | "seen this before?" recall test on a frame set |
| EMB-7 | Voice bank + score format `.nxvox`: consent record, measured range, lyrics aligned to notes and timing, F0 contour, guide tone; feeds native TTS | done in the cloud (2026-12-09); synthesis with a real voice model is EMB-PC-4 | score round-trip test; synthesis check on the PC (EMB-PC-4) |
| EMB-8 | Sound event memory: audio fingerprints of known events, labelled by the person | done (2026-12-09) | fingerprint recall test on generated tones |
| EMB-9 | Blackboard tables: specialists post hypotheses with confidence; a controller picks | study done 2026-12-09: not built | [x] Closed 2026-12-12 (partial-row review): studied with a measured result (board3 24/24 vs best-of-3 23/24, noise); decision: not built. no remaining work. Earlier status: [study] 24 tasks, Qwen2.5-Coder 1.5B native: board3 24/24 vs compute-matched best-of-3 23/24 (noise), free 22/24; confidence uninformative (70/72 >= 0.9) ([report](../research/emb9-emb12-studies.md), run [2026-12-09_071955Z_embodb-study_cc7a909](../../HistoryTest/runs/2026-12-09_071955Z_embodb-study_cc7a909/RUN.md)). Progress 2027-01-01: pure-Rust opt-in library helpers exist in `blackboard_cliche.rs` and `error_cluster_and_blackboard.rs` (`BlackboardController` prefers `TestPassed` over self-reported confidence) |
| EMB-10 | Competence ledger: per app/tool reliability from atlas, skills and recorded outcomes; "ask instead" threshold (lessons from LRN: later) | done (2026-12-09) | competence matches measured success on the simulated app |
| EMB-11 | Associative trails across catdb passages, symbols, screens and tasks | done (2026-12-09) | trail recall test |
| EMB-12 | Cliché library: code patterns with their tests, applied through `code_replace` | study done 2026-12-09: not built | [x] Closed 2026-12-12 (partial-row review): studied with a measured result (forced patterns cost 0/8 vs 8/8 elsewhere); decision: not built. no remaining work. Earlier status: [study] 15/16 vs free 14/16 on fitting tasks, 0/8 vs 8/8 on others (the model forced a pattern) ([report](../research/emb9-emb12-studies.md), run [2026-12-09_071955Z_embodb-study_cc7a909](../../HistoryTest/runs/2026-12-09_071955Z_embodb-study_cc7a909/RUN.md)). Progress 2027-01-01: pure-Rust SHA-256-receipt library + `VerifiedClicheLibrary::plan_code_replace` (digest-checked, unique-span `code_replace` plan) in `error_cluster_and_blackboard.rs` |
| EMB-13 | Runtime routes (opt-in, off by default) over the faculty databases: `/v1/nexus/embodb/{config,status,tools,tool}`, config [`embodb.json`](../configuration/embodb-json.md) | done 2026-12-09 | `nexus-runtime` tests/embodb_http.rs (2), run 2026-12-09_052018Z_embodb_5489503 |
| EMB-13b | Desktop card (Tools > Toolkits > Embodied memory): on/off, agent-write switch (sensitive), summary, task checklist, competence advice, tool list; the window never runs a tool | done 2026-12-09 | claude-ui tests/embodb.test.ts + Rust bridge parity (runs 2026-12-09_052911Z_claude-ui_cabaf4e 436/436, 2026-12-09_052926Z_claude-rust_cabaf4e 377/377); click-through on the PC (EMB-PC-8) |
| EMB-14 | Pack faculty databases into one signed file: `nexus-embodb-pack-v1` (atlas + skills segments, Ed25519 head, per-segment SHA-256, RFC 6962 Merkle root; one segment verifies alone) + `.nxm` v2 segment-5 carrier (`crates/nexus-ollama/src/nxm_dbrt_segments.rs`, `DBA-8`) | done 2026-12-09 | one file carries atlas + skills and verifies inside `.nxm` v2 SEG 5 ([`2026-12-09_105449Z_dbrt-architecture_bc70582`](../../HistoryTest/runs/2026-12-09_105449Z_dbrt-architecture_bc70582/RUN.md)) |
| EMB-15 | Share atlas/skills as signed swarm packs: swarm capability `share.skills` (switch `share_skills`, off), runtime `embodb_share.rs` publishes one pack of `embodb.json` `share_apps`, imports only from `trusted_pack_keys` with `swarm_import`; peer counts capped at 3, imported data never re-shared | done 2026-12-09 | two-node lab: trusted import works, untrusted refused |
| EMB-16 | Tree-sitter scanners for the code graph | study done 2026-12-09: not needed | [x] Closed 2026-12-12 (partial-row review): studied (recall 0.987, precision 0.997 after the scanner fix); decision: tree-sitter not needed. no remaining work. Earlier status: [study] measured 3,594 files vs tree-sitter ([report](../research/emb16-treesitter-study.md)): JS/TS scanner fixed (recall 0.893 -> 0.987, precision 0.755 -> 0.997); Rust/Python 1.0, Go 0.994; tree-sitter not adopted. Run [2026-12-09_062338Z_embodb_6a6c03d](../../HistoryTest/runs/2026-12-09_062338Z_embodb_6a6c03d/RUN.md) 54/54 |
| EMB-17 | Fact vault + blind form filling: encrypted fields with disclosure policies; the model writes vault handles, the executor resolves them | done 2026-12-09 (vault.rs; 0 values in model output vs 31, forms 11/12 vs 10/12, [study](../research/emb17-vault-study.md)) | measure: values never in model context, logs or packs (leak scan) on a form-filling task set |
| EMB-18 | Saga journal for real actions: compensating action + reversibility class per effector call; irreversible steps gated by the journal | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`saga.rs`, reverse rollback & `needs_approval` tests). 2026-12-12: MCP `saga_record` no longer accepts `approved_by_person` from a model; part b `saga_fs.rs` performs file/settings actions with exact undo (900/900, [study](../research/emb18b-file-journal-study.md), run [`2026-12-12_121247Z_embodb-study_673435f`](../../HistoryTest/runs/2026-12-12_121247Z_embodb-study_673435f/RUN.md)) |
| EMB-19 | Prospective memory: signed, rate-limited event-condition triggers that create tasks | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`prospective.rs`, Ed25519 + cooldown tests) |
| EMB-20 | Affordance manual: per-control observed effects, reversibility and settle time from atlas outcomes | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`affordance.rs`) |
| EMB-21 | Rehearsal on an overlay/snapshot before risky batches; diff shown to the person | done 2026-12-09 | [Part 2 studies](../research/emb-part2-studies.md) ([`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md): 48/48 faults caught, 0 live partial corruptions vs 928; 865 after the EMB-30b RNG fix, [`2026-12-13_150119Z_emb-part2-studies_3cd8d16`](../../HistoryTest/runs/2026-12-13_150119Z_emb-part2-studies_3cd8d16/RUN.md)) + `rehearsal.rs` ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)) |
| EMB-22 | Preference ledger from corrections, with evidence and decay | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`preferences.rs`, half-life decay & `forget`) |
| EMB-23 | Signed action receipts + daily digest | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`receipts.rs`, chain & RFC 6962 daily digest tests) |
| EMB-24 | Effector ladder: CLI -> API -> MCP -> accessibility -> pixels, with recorded cost and success | done 2026-12-09 | [Part 2 studies](../research/emb-part2-studies.md) ([`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md): 4.3x fewer tokens, 4.8x faster) + `effector.rs` ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)) |
| EMB-25 | Document twin: cells, ranges, form fields, slide placeholders as hashed handles with replace + undo | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`doctwin.rs`, CSV/JSON/INI/MD handle tests) |
| EMB-26 | Demonstration capture -> skill (consent; typed values become vault handles) | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`demo_capture.rs`, consent + vault scrub + skill compile) |
| EMB-27 | World atlas over devices (Home Assistant entities, robot poses, phone screens) | done 2026-12-09 | [Part 2 studies](../research/emb-part2-studies.md) ([`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md): 5.0x fewer steps; 4.9x after the EMB-30b RNG fix, [`2026-12-13_150119Z_emb-part2-studies_3cd8d16`](../../HistoryTest/runs/2026-12-13_150119Z_emb-part2-studies_3cd8d16/RUN.md)) + `world_atlas.rs` ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)) |
| EMB-28 | Vocal gesture bank (laugh, hum, sigh, whistle, click) as parametric sound programs | done 2026-12-09 (parametric synth + archive; listener tests EMB-PC-10) | [Part 2 studies](../research/emb-part2-studies.md) (253.9x compact storage, acoustic separation verified; listener tests EMB-PC-10) + `vocal_gestures.rs` ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)) |
| EMB-29 | Body schema: this machine's screens, inputs, sensors, measured click accuracy and latency | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`body_schema.rs`, cross-profile adaptation test) |
| EMB-30 | Learned waits per atlas edge (settle-time histogram) instead of fixed sleeps | done 2026-12-09 | [Part 2 studies](../research/emb-part2-studies.md) ([`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md): 19/400 flaky vs 400/400 at 150ms, an RNG artifact (only slow edges drawn); after the EMB-30b fix 24/400 vs 181/400 with 113.9 s of waiting vs 200 s at 500 ms, [`2026-12-13_150119Z_emb-part2-studies_3cd8d16`](../../HistoryTest/runs/2026-12-13_150119Z_emb-part2-studies_3cd8d16/RUN.md)) + `waits.rs` ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)) |
| EMB-30b | Part-2 study generator fix: choices from the RNG's high bits (the low bit of the studies' LCG alternates, so `next % even` drew one parity class: EMB-30 only slow edges, EMB-31's random walk alternated its exits, EMB-27 start/goal always opposite parity); re-run and correct the published numbers | done 2026-12-13 | Found while mirroring EMB-30 on NXDB (nexus-database NXDB-58.30, bench M). `emb_part2_studies.rs` `Rng::usize` (3cd8d168b); [`2026-12-13_150119Z_emb-part2-studies_3cd8d16`](../../HistoryTest/runs/2026-12-13_150119Z_emb-part2-studies_3cd8d16/RUN.md): EMB-30 24/400 vs 181/400, EMB-31 100% vs 93.4% (was 27.7%), EMB-27 4.9x, EMB-21 865 items; EMB-24/28/33 unchanged. Every built module stays (each still beats its baseline; EMB-31's margin is small) |
| EMB-31 | Curiosity in a sandbox: budgeted exploration of unknown apps in a VM/overlay | done 2026-12-09 | [Part 2 studies](../research/emb-part2-studies.md) ([`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md): 100.0% vs 27.7% coverage, an RNG artifact (the random walk alternated its exits); after the EMB-30b fix **100.0% vs 93.4%**, [`2026-12-13_150119Z_emb-part2-studies_3cd8d16`](../../HistoryTest/runs/2026-12-13_150119Z_emb-part2-studies_3cd8d16/RUN.md)) + `curiosity.rs` ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)) |
| EMB-32 | Done-criteria library required by `task_finish` | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`done_criteria.rs`, unmet-proof blocking test). Note 2026-12-13 (NXDB-58.32 bench N): the MCP `task_finish` tool takes no proof, so over MCP a model can still close any task as done (1,000 of 1,000 lazy claims accepted); the check is enforced only through `DoneCriteria::finish_checked`. NXDB-58.32 enforces it per task type on every path, so this gap is not fixed here |
| EMB-33 | Turn-taking memory for realtime voice | done 2026-12-09 | [Part 2 studies](../research/emb-part2-studies.md) ([`2026-12-09_204329Z_emb-part2-studies_dd4a5f1`](../../HistoryTest/runs/2026-12-09_204329Z_emb-part2-studies_dd4a5f1/RUN.md): 1.7% vs 50.0% interruptions) + `turn_taking.rs` ([`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md)) |
| EMB-34 | Explain-yourself trace from task to evidence | done 2026-12-09 | Verified [`2026-12-09_205840Z_emb-part2_dd4a5f1`](../../HistoryTest/runs/2026-12-09_205840Z_emb-part2_dd4a5f1/RUN.md) (`explain.rs` + `explain_task` MCP & CLI) |
| EMB-34b | Explain fix: competence advice asked for `app:<app>` (it asked the bare app name, never a valid competence domain, so `competence_advice` was always empty) | done 2026-12-13 | Found by the NXDB-58.34 bench (nexus-database, bench O: advice 0 of 300). `explain.rs` (1d4dbedbf), regression test `emb34_explain_asks_competence_for_the_app_domain` (fails without the fix); [`2026-12-13_154951Z_embodb_1d4dbed`](../../HistoryTest/runs/2026-12-13_154951Z_embodb_1d4dbed/RUN.md): 80/80 nexus-embodb tests. Bench O re-run: advice given and equal 300 of 300 on both stores |
| EMB-40 | Skill/atlas commons through P2P-AI gateways and federation | done 2026-12-12 in P2P-AI (local commons; federation relay is ENW-1) | needs P2P-AI side (NR) |
| EMB-41 | Reputation by replay counts | done 2026-12-12 in P2P-AI | needs EMB-40 |
| EMB-42 | App-update early warning from federated competence | done 2026-12-12 in P2P-AI | needs EMB-40 |
| EMB-43 | Remote hands: scoped sandboxed tasks with signed receipts | partial in P2P-AI (scope grammar built; see P2P-AI plan) | needs EMB-18, EMB-23, P2P-AI identity |
| EMB-44 | Rehearsal service on spare nodes | design in P2P-AI | needs EMB-21 |
| EMB-45 | Errand recipe commons (k-anonymity) | design in P2P-AI (needs a pack-v2 `recipes` segment, not built) | needs EMB-40 |
| EMB-46 | Receipt transparency log on P2P-AI-Private | done 2026-12-12 in P2P-AI / P2P-AI-Private (receipt log, hashes only) | needs EMB-23 |
| EMB-47 | Consent and identity across the network | partial in P2P-AI | needs P2P-AI universal identity |

### PC-only checks (single PC pass, A: drive; no GPU work)

| Id | Check |
|---|---|
| EMB-PC-1 | Real app atlas: record Notepad and Windows Settings through UI Automation for 10 minutes, then plan and replay 5 routes; count looks saved vs a screenshot-every-step agent. CPU only. **PASSED 2026-12-20** (b753f2457, PC archive embodb-atlas: 561 actions, 0 failed; atlas 2 apps, 16 states, 19 edges; 5/5 routes reached the goal; looks equal in count to a screenshot agent, but each is a cheap UIA hash, not a screenshot) |
| EMB-PC-2 | Atlas privacy check on the PC: scan the atlas file for any visible window text typed during EMB-PC-1 (must find none). **PASSED 2026-12-20** (embodb-atlas: 0 leaks; only selector names, stored by design) |
| EMB-PC-3 | `nexus-embodb mcp` used by the NEXUS CLI agent and by Claude Code on the PC over a real repository (A:\nexus-tests\embodb), with `code_replace` + `cargo test` round trip and `code_undo`. |
| EMB-PC-4 | Sing a short `.nxvox` score with the native TTS conditioned on the F0 contour, CPU only, archived audio; compare its YIN pitch track with the score. **PARTIAL 2026-12-20** (embodb-voice: vox-info / vox-render work, guide tone within 1 cent on 7/7 notes; the sung voice is blocked: no native TTS conditioned on an F0 contour exists yet) |
| EMB-PC-5 | Compile a skill from EMB-PC-1 routes (e.g. Notepad Save As) and replay it 10 times; force one divergence (move a window) and check the replan. **PASSED 2026-12-20** (embodb-skills: 10/10 replays, divergence replanned and recovered, reliability 0.846; Windows 11 Notepad Save As shows no Cancel button to UIA) |
| EMB-PC-6 | Sound memory with real sounds: label the Windows notification chime and a build-finished beep from the speakers via the microphone; check recognition and that unrelated speech is not matched. |
| EMB-PC-7 | Voice consent + measurement with the owner's own voice (only if the owner wants to): sign a consent with a key on the PC, record a 30 s scale, check the measured range. |
| EMB-PC-8 | Runtime routes + desktop card on Windows | in Tools > Toolkits > Embodied memory, switch it on (confirmation appears), then allow writes; run the agent flow from the route test against the real runtime; check files land under the models folder with owner-only ACLs **FAILED 2026-12-20 on one point** (b753f2457, PC archive embodb-desktop: confirmations, audit, agent flow and owner-only .db files pass; `.nexus-embodb` and `embodb.json` inherited the drive ACL). Fixed 96d41232c; **recheck PASSED 2026-12-20** (embodb-desktop: folder owner-only with inheritance off, embodb.json / atlas.db / tasks.db owner-only, no temp left) |
| EMB-PC-9 | Pack and swarm share between the PC and a cloud/LAN node | export a pack of a real app learned in EMB-PC-1 (`pack-export --app notepad`), import it on a second machine with `--trust`, replay the skill there; then share it with `share_skills` + `share_apps` and check the second node imports it and never re-shares it |
| EMB-PC-10 | `EMB-28` vocal gesture listener evaluation (`laugh`, `hum`, `sigh`, `whistle`, `click` rendered PCM naturalness and preference over real PC speakers) |
| EMB-PC-11 | Vault (EMB-17) and file journal (EMB-18b) on Windows | `cargo test -p nexus-embodb --test vault --test saga_fs` on A: (vault key owner-only ACL, NTFS rename over an existing file, folder moves, `journal-bench --scratch A:\nexus-tests\embodb-journal --actions 300` must report 300 restored and tree identical); archive the run **DONE 2026-12-12: run 2026-12-12_123702Z_embodb_04fb5da on the PC, debug + release pass, 300/300 tree identical, db/key files owner-only (first run 121808Z found the stack overflow, test file lock and inherited db ACL, fixed in 051bd481)** |

Network side built here (2026-12-22): the desktop "I'm here" switch for remote hands, row ENW-33 of the embodied
network plan in nexus-p2p-network, is the card and runtime route described in
[remote-hands-presence](../features/remote-hands-presence.md). Its window check on Windows is PC check ENW-PC-6.

## 9. Part 2 brainstorm (2026-12-09): what people actually ask an AI to do, and what the databases make possible

Owner follow-up (2026-12-09 08:21Z): keep brainstorming on the original request, on top of what is built, and focus on
the ordinary tasks people want done; what has never been done but is now possible; and a decentralised, open
embodied network in P2P-AI and P2P-AI-Private. Rows EMB-17..EMB-34 (one machine) and EMB-40..EMB-47 (the network; status tracked in P2P-AI `docs/roadmap/EMBODIED-NETWORK-PLAN.md`)
are in the table in section 8. None is built yet; each lists the measurement that decides it.

### 9.1 What an average person asks for, and what is missing today

| Everyday ask | What today's agents do | What is missing | New piece |
|---|---|---|---|
| "Fill in this form / renew this / sign me up" | read the page, guess, type the person's data into the model's context | the model sees every private value; no record of what was sent where | blind form filling from a fact vault (EMB-17) + action receipts (EMB-23) |
| "Do this every month" (bills, reports, backups) | nothing between sessions | a memory of *when* and *on what event* to act | prospective memory: event-condition triggers (EMB-19) |
| "Undo what you just did" | can't, except in one editor | a cross-app undo for real actions | saga journal with compensating actions (EMB-18) |
| "Is this safe to click?" | guesses | per-control knowledge of side effects and reversibility | affordance manual (EMB-20) |
| "Organise my files / photos / downloads" | moves files one by one, can't explain or reverse | a plan, a dry run, and a reversible batch | dry-run rehearsal on an overlay (EMB-21) + saga journal (EMB-18) |
| "Do it the way I like" | asks again every time | preferences learned from the person's corrections, with evidence | preference ledger (EMB-22) |
| "Book / buy / compare" | one long screenshot session | a cheaper effector (API, CLI, MCP) when one exists | effector ladder (EMB-24) |
| "Fix this spreadsheet / PDF / slide" | pixels or a whole-file rewrite | field-level structure, like the code graph for documents | document twin (EMB-25) |
| "Watch how I do it, then do it" | not done | programming by demonstration that turns into a checked skill | demonstration capture (EMB-26) |
| "What did you do today?" | chat history | a signed diary of real-world actions | action receipts + daily digest (EMB-23) |
| "Turn off the lights when the build finishes" | separate apps | one state/action model over apps, devices and sounds | world atlas over devices (EMB-27) |
| "Talk to me like a person" (laugh, hum, sigh, whistle) | one TTS voice | a bank of non-speech vocal gestures as small sound programs | vocal gesture bank (EMB-28) |

### 9.2 Things never done before that the databases now make possible

1. **The model never sees the secret it uses (EMB-17).** Facts (address, card expiry, sizes, account numbers) live
   in an encrypted vault. Each field has a disclosure policy: which sites/apps, how often, whether to ask first.
   The model writes `fill {vault:address.home.street}`; the *executor* resolves the handle at the last moment and
   types it. The model's context, logs and any swarm pack carry only handles. Form filling becomes safe to delegate.
2. **Undo for the real world (EMB-18).** Every effector call records a compensating action when one exists (file
   move -> move back, setting change -> previous value, draft created -> delete draft) and a *reversibility class*
   (`undoable`, `compensable`, `irreversible`). "Undo the last ten minutes" walks the saga backwards. Irreversible
   steps (send, pay, delete without trash) always need the person's yes, enforced by the journal, not the prompt.
3. **Prospective memory (EMB-19).** "When X happens, do Y" as stored triggers over events NEXUS already sees:
   atlas states, sound events (EMB-8), file changes, task finishes, time. Psychology calls this prospective memory;
   no agent has it. Triggers are signed, rate-limited and listed for the person; firing creates a task (EMB-2), it
   never acts silently.
4. **An operator's manual learned from use (EMB-20).** For each control in the atlas: what it did the times it was
   used (state change, files touched, network seen), whether it could be undone, and how long the app took to
   settle. The agent asks "is this reversible?" before acting and gets evidence, not a guess.
5. **Rehearse before doing (EMB-21).** Risky batches (rename 2,000 photos, change 40 settings) run first on a copy:
   a file-system overlay or a snapshot. The person sees the diff, then the real run replays the same plan.
6. **Learn the person, with receipts (EMB-22).** Each correction ("no, put invoices in Finance") becomes a
   preference row with the evidence that created it and a decay. The agent explains why it chose something and the
   person can delete the reason.
7. **The cheapest hand that works (EMB-24).** For each intent, a ladder of effectors: CLI -> local API -> MCP tool
   -> accessibility tree -> pixels. Every success and cost is recorded; the agent climbs down only when the cheaper
   hand fails. Screenshots become the last resort, not the default.
8. **Documents as structures (EMB-25).** Spreadsheets, PDFs with forms, slide decks indexed like the code graph:
   cells, named ranges, form fields, slide placeholders as handles with hashes; `doc_replace` with the same
   precondition + undo. Office work without driving Office.
9. **Watch once, do safely (EMB-26).** With consent, capture a demonstration as atlas edges + typed-field handles
   (values replaced by vault handles), generalise into a skill (EMB-5) with checks, and replay it in rehearsal
   first. Programming by demonstration (Cypher, Eager, early 1990s) failed on brittle screen matching; the atlas and
   skills fix that.
10. **One body for apps and rooms (EMB-27).** The atlas model (states, actions, reliability) over Home Assistant
    entities, a robot arm's poses or a phone's screens. Same planner, same competence ledger, same undo classes.
11. **Body schema (EMB-29).** What this machine can physically do: screens and DPI, input devices, microphone,
    camera, speakers, GPU (with the display-safety rule), measured click accuracy and app latency. Plans fit the
    body they run on; a skill learned on a 4K screen adapts to a laptop.
12. **Waits that learn (EMB-30).** Per atlas edge, the measured time until the next state is stable, as a small
    histogram. Replaces fixed sleeps (the top cause of flaky automation) with "wait for p95 or the expected state".
13. **Curiosity in a sandbox (EMB-31).** While idle (with sleep-cycle consolidation), explore an unknown app inside a
    throwaway VM or overlay to map its atlas: novelty-seeking with a budget, never on the real desktop.
14. **Done means checked (EMB-32).** A library of done-criteria per task type (file exists with hash, email in Sent,
    setting reads back, test passes) that the ledger requires before `task_finish`. Ends "I did it" without proof.
15. **Turn-taking memory for voice (EMB-33).** How this person talks: pause length before they're done, barge-in
    habits, words that mean "stop". Realtime voice stops cutting people off.
16. **Explain-yourself trace (EMB-34).** For each action, the chain: task -> plan step -> route/skill -> evidence
    (competence, preference, manual entry). One query answers "why did you do that?".

### 9.3 A decentralised embodied network (P2P-AI, P2P-AI-Private)

The same faculties, shared across the open P2P-AI network so every node gets more capable without sharing private
data. Coordinated with the P2P-AI restructure work (NR ids) and P2P-AI-Private as the master/federation.

- **Skill and atlas commons**: signed packs (EMB-14) per app *version*, published through P2P-AI gateways and federation, not only the NEXUS swarm (row EMB-40). *Safety:* no text or screen content in packs; per-publisher keys; peer counts capped; never re-shared.
- **Reputation by replay**: a pack's score is how often other nodes replayed it successfully (counts only), so good skills rise and broken ones fall after an app update (row EMB-41). *Safety:* counts are signed per node; Sybil limits from P2P-AI identity.
- **App-update early warning**: federated competence (EMB-10) shows a route breaking on many nodes right after an update; nodes switch to fallbacks before failing (row EMB-42). *Safety:* aggregate counts, k-anonymity threshold before publishing.
- **Remote hands**: nodes advertise embodied capabilities (Windows + Excel, a phone, a robot arm, a GPU) and run scoped tasks for others in a sandbox, returning signed action receipts (row EMB-43). *Safety:* explicit per-task scope, sandbox only, irreversible steps refused, owner opt-in per capability.
- **Rehearsal service**: a node with spare capacity runs EMB-21 dry runs in throwaway VMs for weaker nodes (row EMB-44). *Safety:* no personal data in rehearsal inputs (vault handles only).
- **Errand recipe commons**: step lists for common errands (renew a licence, file a claim) with required documents and checkpoints, learned from many runs (row EMB-45). *Safety:* recipes carry no values; published only above a k-anonymity count.
- **Receipt transparency log**: P2P-AI-Private keeps an append-only Merkle log of hashed action receipts so a person can prove what their agent did (and did not) do (row EMB-46). *Safety:* hashes only; the receipt body stays with the person.
- **Consent and identity across the network**: voice consents (EMB-7), vault policies and remote-hands scopes signed with the P2P-AI universal identity, revocable everywhere (row EMB-47). *Safety:* revocation list on the Private master; signature checked on every use.

### 9.4 What to build first (recommended order)

1. EMB-17 fact vault with blind form filling: largest safety gain for the most common delegated task.
2. EMB-18 saga journal with reversibility classes: makes every other effector safer; pairs with EMB-20.
3. EMB-24 effector ladder: measurable cost saving (tokens, seconds) on the same tasks.
4. EMB-30 learned waits: measurable flakiness drop in the swarm/atlas labs.
5. EMB-19 prospective memory, then EMB-25 document twin.
Network rows start with EMB-40/41 (reuse EMB-14/15 packs through P2P-AI federation) once the P2P-AI side agrees.
