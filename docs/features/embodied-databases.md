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
| Code graph workspace (`codegraph.rs`, EMB-3) | programming craft | "Show me only `parse_header`; replace it safely; undo it" |
| Embodied MCP server (`mcp.rs`, EMB-4) | one nervous system | the above as MCP tools for any agent |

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
  only appear through inheritance) are refused. `start` gives a 128-bit lease token; `finish` needs it; `recover`
  returns expired leases; failures retry up to `max_attempts`; parents finish when their children do. Every change
  is an event with SHA-256(previous hash, length-prefixed row).
- **Code graph.** Strings and comments are blanked (same offsets), declarations found per line, extents by brace
  matching (Rust, JS/TS, Go) or indentation (Python). Handles are `path:Parent::name` (`#n` for duplicates).
  `read` refreshes the file's index if it changed; `replace` checks the symbol's SHA-256, re-checks the whole file,
  writes a temp file (exclusive create, fsync) and renames it, journals the old file, re-indexes. `undo` restores
  only from the exact written state. References are lines where a defined name appears (definitions excluded;
  capped at 200,000 rows; names added by an edit get references in other files at the next full `index`).

## 3. How it is secure

| Threat | Control | Standard |
|---|---|---|
| Screen text, emails, passwords stored in the atlas | names stored only as 16 hex chars of SHA-256 of a digit-masked lower-case form; password-role names dropped; typed text never stored; no pixels (64-bit hash only). Test scans the raw file for the screen text | CWE-200, CWE-359, NIST SC-28 |
| Agent edits outside the project | relative paths only, no `..`, canonical path under canonical root, symlinks never followed or indexed | CWE-22, CWE-59, ASVS V12.3 |
| Overwriting a change the agent has not seen | SHA-256 precondition + whole-file re-check before writing; undo only from the written state | CWE-367 |
| Half-written files after a crash | temp file + fsync + rename; temp created with `create_new` | CWE-377, CWE-59 |
| Hostile sizes | tree depth 64 / nodes 20,000; frame 16 MiB; file 2 MiB; files 50,000; replacement 1 MiB; journal 64 MiB; refs 200,000; MCP line 4 MiB; ledger texts 512 B / 2 KiB / 8 KiB, 100,000 tasks | CWE-400, CWE-770 |
| Model uses write tools it was not given | write tools neither listed nor accepted without `--allow-write`; unknown arguments refused | OWASP LLM06, NIST AC-6, CWE-20 |
| Prompt injection from screens or code | results are data (`file_content`), the server never executes actions or code | OWASP LLM01 |
| Another worker finishes my step | lease token from the OS CSPRNG required | CWE-639, CWE-330 |
| History edited to hide what an agent did | hash-chained events; `task-verify` / `verify_chain` | NIST AU-9, AU-10 |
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

## 5. Dependencies

No new third-party crate. rusqlite 0.43.0 (bundled SQLite 3.54.1), serde, serde_json, sha2 0.10, hex, clap 4.5 are
workspace pins. getrandom =0.2.17 was already in `Cargo.lock` (nexus-p2p-core); OSV.dev query 2026-12-09: no
advisories for getrandom 0.2.17.

## 6. Limitations and known risks

- Scanners are line-based, not full parsers: macros that generate items, Python decorators, JS regex literals with
  quotes, and multi-line Rust `impl` headers can be missed or mis-spanned. A replace is still safe (hash-checked),
  but a missed symbol is not editable by handle. EMB-16 (tree-sitter) only if a measured corpus shows misses.
- Spans do not include doc comments or attributes above a symbol.
- The atlas is only as good as the trees an executor sends; screens that differ only in text map to one state
  (by design, for privacy). Apps with no tree use picture hashes, which can confuse visually similar screens.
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
| `unknown_tool` | a write tool without `--allow-write`, or a misspelled tool |

## 8. Test evidence

- [`2026-12-09_044515Z_embodb_2a887d0`](../../HistoryTest/runs/2026-12-09_044515Z_embodb_2a887d0/RUN.md): 26/26
  (atlas 8, code graph 6, ledger 9, MCP 3). Measured: simulated 40-screen app, planned routes 102 actions vs
  breadth-first exploration 1,560 (15.3x fewer, mechanism only); this repository's `crates/` (940 files, 27,903
  symbols): reading one symbol instead of its whole file is 109x smaller at the median and 74x in total; a file
  outline averages 1.7 KB vs 24.4 KB for the file.
- [`2026-12-09_044416Z_embodb_f4ec6d8`](../../HistoryTest/runs/2026-12-09_044416Z_embodb_f4ec6d8/RUN.md): fail
  (25/26), kept on purpose: it found a real ledger bug (a parent could depend on its own child, which deadlocks
  through inherited dependencies), fixed in the next commit.
