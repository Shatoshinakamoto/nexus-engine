# Other agents' transcripts in catdb (search, hand-off and lessons)

Plan rows `NTI-84` and `NTI-46` in [NATIVE-TOOLS-INTEGRATION-PLAN.md](../roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md).
Code: `crates/nexus-catdb/src/transcripts.rs`, shared redactor `crates/nexus-redact`, CLI
`nexus-catdb transcripts ...` ([command page](../commands/nexus-catdb.md)).

## 1. Overview

People use several coding agents. Each keeps its own local history: Claude Code under `~/.claude/projects/`, the
Codex CLI under `~/.codex/sessions/`. NEXUS could not read any of it, so a decision made in one tool, or the fix for
an error that already happened there, was lost to NEXUS (the gap found in the NTI-13 comparison with
[deja-vu](https://github.com/vshulcz/deja-vu), MIT).

The importer reads those transcripts **only after the person turns a source on**, never changes them, redacts them
with the same rules as `nexus pack`, and puts them into a catdb file:

- **Search and hand-off (`NTI-84`)**: each session becomes a Markdown transcript taught under
  `transcripts/<source>/<project>` (the project is the last folder name of the session's working directory). Routed
  context, `catdb_context` and the memory `search` tool ([agent memory](agent-memory.md)) then find earlier work.
- **Lessons (`NTI-46`)**: each failed tool call becomes an [experience-memory](experience-memory.md) lesson
  (tool `<source>:<tool>`, e.g. `claude-code:Bash`, `codex:exec_command`). When a later call of the same tool in that
  session succeeded, its input becomes a low-confidence `agent` fix candidate. A later run that hits the same kind of
  error gets the lesson and the fix from `lesson_lookup`.

## 2. How it works

```mermaid
flowchart LR
  P[Person: transcripts enable SOURCE] --> M[(meta: transcripts.SOURCE = on)]
  F[Transcript files JSONL, read-only] -->|walk: files only, no links, caps| R[parse per line]
  R --> S[sessions: turns + tool calls with outcome]
  S --> X[redact: nexus pack rules, then catdb scrubber]
  X --> T[teach transcripts/source/project, cite 'source session sha12']
  S -->|failed calls| L[lesson_record_failure + agent fix candidate]
  L --> Q[(lesson_source: signature, session sha256)]
```

| Source | Files | What is read |
|---|---|---|
| `claude-code` | `~/.claude/projects/**/*.jsonl` | `type` user/assistant lines: `message.content` text; `tool_use` (name, input) paired with `tool_result` by `tool_use_id`; `is_error` marks a failure; `cwd`, `sessionId` |
| `codex` | `$CODEX_HOME/sessions` or `~/.codex/sessions`, `**/rollout-*.jsonl` | `session_meta` (`session_id`/`id`, `cwd`); `response_item` messages; `function_call` / `custom_tool_call` paired with `*_output` by `call_id`; a failure is a non-zero `Process exited with code N` / `Exit code: N` / JSON `metadata.exit_code` |

Formats were taken from deja-vu's fixtures and parsers at commit `1e23e03` (read as data, nothing vendored).

Each session is rendered as `# <source> session <sha12> (project <p>)`, the user and assistant turns (8,000
characters each at most), and a tool list (name, input excerpt of 600 characters, error excerpt for failures).
Successful tool OUTPUTS are never included (they are where file contents and secrets live). The text is redacted,
then chunked (4,000 characters, heading aware) and taught. `transcript_import` remembers each session's content hash,
passage ids and how many tool calls were already turned into lessons:

- unchanged session: skipped;
- grown session (the agent kept working): old passages forgotten (secure delete), transcript taught again, and only
  the NEW failed calls become lessons (so re-import does not inflate occurrence counts).

## 3. How it is secure

| Threat | Control | Reference |
|---|---|---|
| Private history read without consent | Every source is off by default; only the person's CLI `transcripts enable` turns one on (no MCP tool); import of an off source fails with `source_off` and writes nothing | privacy by default, NIST AC-3 |
| Secrets in transcripts reach the database | Two redaction stages before anything is stored: the `nexus pack` redactor (shared crate `nexus-redact`: private keys, secret-named values, env lines, token prefixes, `key=value`, e-mail, home-folder user names, private IPs) and the catdb scrubber (credentials in links, `password: x` with a space, high-entropy strings). Measured: the pack redactor alone missed 3 of 20 planted secrets (a bare JWT, an npm `_authToken`, a `refresh_token: value`); both stages miss 0 | CWE-532, CWE-200, CWE-798 |
| User names and paths leak through citations | Citations say `<source> session <sha12>`; the session id is stored only as SHA-256; categories use the project folder's last name | CWE-200 |
| Transcript text steers a model | Taught text is reference data; routed context labels it so; nothing in a transcript is executed | OWASP LLM01 |
| Link or special-file tricks | Walk lists regular files only, links are neither followed nor read | CWE-59 |
| Huge or hostile files | 64 MiB per file, 4 MiB per line (longer lines skipped), 5,000 files per import, depth 6, 1 MiB transcript per session, bad JSON lines skipped | CWE-400, CWE-770, CWE-20 |
| Terminal/control characters | Removed before redaction | CWE-150 |
| Fixes from logs treated as proven | Recorded as `agent` fixes (confidence 0.3), never verified by the importer, never run | OWASP LLM06 |
| Remove what was imported | `transcripts forget SOURCE` forgets every passage (secure delete) and the provenance rows | NIST AC-3, privacy |

Nothing here opens a network connection; imported text stays in the owner-only (0600) catdb file. Redaction is best
effort: a secret in an unknown format can still pass. Following these controls does not by itself make a system
compliant with any standard; that needs assessment.

## 4. How to use it

```bash
DB=~/.nexus/agents.catdb
nexus-catdb --db $DB transcripts status            # all sources off
nexus-catdb --db $DB transcripts enable claude-code
nexus-catdb --db $DB transcripts import            # every source that is on
nexus-catdb --db $DB context "what did we decide about the vote counter?"
nexus-catdb --db $DB lessons list --tool claude-code:Bash
# One source from another folder (e.g. a copy from another computer), without lessons:
nexus-catdb --db $DB transcripts import --source codex --root /mnt/backup/codex/sessions --no-lessons
# Take it back out:
nexus-catdb --db $DB transcripts forget claude-code
nexus-catdb --db $DB transcripts disable claude-code
```

Agents reach the result through `nexus-catdb --db $DB mcp` (`catdb_context`, `search`, `lesson_lookup`).

## 5. Dependencies

No new third-party crate. `nexus-redact` is a new workspace crate holding the rules moved unchanged from claude-rust
(`redact.rs`, `pack.rs`); it depends only on `regex` (1.13.2 in both `Cargo.lock` files). nexus-catdb uses its
existing rusqlite, serde_json, sha2 and hex pins. CVE check: no new dependency version (2026-12-12).

## 6. Limitations and known risks

- Only Claude Code and Codex are read; other agents (Cursor, Gemini CLI, ...) are not.
- Redaction is best effort and slightly over-eager: the scrubber also removes long high-entropy strings, which can
  include commit hashes in transcripts.
- A failure's lesson shape keeps the last path segment, so the same error in a differently named folder is a different
  lesson until `lessons merge` joins them.
- The fix candidate is the next successful call of the same tool, which may be unrelated to the failure; it starts at
  low confidence and is never verified automatically.
- Formats change upstream; a line the parser does not know is skipped, so a format change shows as fewer turns, not
  an error.

## 7. Troubleshooting

| Message | Meaning |
|---|---|
| `refused: source_off` | Turn the source on with `transcripts enable` first |
| `refused: no_root` | No home folder known; pass `--source S --root DIR` |
| `refused: unknown_source` | Use `claude-code` or `codex` |
| `files_skipped` > 0 | A file was a link, over 64 MiB, unreadable, or past the 5,000-file cap |
| `sessions_skipped` > 0 | A session had no text and no tool calls |

## 8. Test evidence

- `crates/nexus-catdb/tests/nti84_transcripts.rs` (both formats, off by default, link refused, grown sessions,
  provenance hash only, planted token absent from the raw file) and `crates/nexus-redact` unit tests.
- Gate `scripts/research/nti84_transcripts_gate.py` with probe `examples/nti84_redaction_probe.rs`: 20 planted
  secrets in user text, assistant text, tool input and tool errors of synthetic Claude Code and Codex trees, run
  through the real CLI: **15/15** checks; 0 of 20 planted secrets in the raw database (pack redactor alone: 3 of 20
  would leak); 5 of 5 keep facts survive; lessons recalled by a new process for new errors of the same shape. Run:
  `HistoryTest/runs/2026-12-12_224455Z_agent-transcripts_fa5f6c7`.
- Regression (nexus-catdb, nexus-redact, claude-rust-core with the moved redactor, NTI-5 pack secret comparison):
  `HistoryTest/runs/2026-12-12_224511Z_agent-transcripts_fa5f6c7`.
