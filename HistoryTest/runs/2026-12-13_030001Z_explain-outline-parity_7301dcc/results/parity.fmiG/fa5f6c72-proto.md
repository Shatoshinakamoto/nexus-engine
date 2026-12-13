# Explain outline

Changed code symbols: 67 (1173 changed lines); tests changed: 9.

| Mark | Symbols | Changed lines | Meaning |
|---|---:|---:|---|
| checked | 13 | 355 | a test names it (read the test) |
| reached | 35 | 516 | no test names it, but a checked symbol uses it (tests run it indirectly) |
| assumed | 9 | 87 | explained (doc comment, commit message or docs) but no test names it |
| unexplained | 10 | 215 | neither: review these first |

Files are ordered so that a file comes after the changed code it uses.

## `crates/nexus-redact/src/lib.rs`

| Mark | Kind | Symbol | Lines | Uses | Named by test |
|---|---|---|---:|---|---|
| checked | const | `crates/nexus-redact/src/lib.rs:JS_WS_CLASS` (L29-29) | 1 |  | claude-rust/core/src/redact.rs:tests::shared_crate_uses_the_same_white_space_class |
| assumed | fn | `crates/nexus-redact/src/lib.rs:ci` (L33-43) | 11 |  |  |
| reached | static | `crates/nexus-redact/src/lib.rs:RULES` (L45-101) | 57 | JS_WS_CLASS |  |
| checked | fn | `crates/nexus-redact/src/lib.rs:redact` (L104-110) | 7 | RULES | crates/nexus-redact/src/lib.rs:tests::masks_known_secrets |
| reached | static | `crates/nexus-redact/src/lib.rs:PRIVATE_KEY` (L112-115) | 4 |  |  |
| reached | static | `crates/nexus-redact/src/lib.rs:CODE_SECRET` (L122-128) | 7 |  |  |
| reached | static | `crates/nexus-redact/src/lib.rs:ENV_SECRET` (L133-136) | 4 |  |  |
| reached | fn | `crates/nexus-redact/src/lib.rs:redact_secret_lines` (L141-168) | 18 | WORDS, ENV_SECRET, CODE_SECRET |  |
| reached | const | `crates/nexus-redact/src/lib.rs:redact_secret_lines::WORDS` (L142-151) | 10 |  |  |
| checked | fn | `crates/nexus-redact/src/lib.rs:redact_counted` (L175-190) | 16 | redact_secret_lines, redact, PRIVATE_KEY | crates/nexus-redact/src/lib.rs:tests::pack_rules_count_what_they_replace |

## `scripts/research/nti84_transcripts_gate.py`

| Mark | Kind | Symbol | Lines | Uses | Named by test |
|---|---|---|---:|---|---|
| checked | def | `scripts/research/nti84_transcripts_gate.py:secret_text` (L88-90) | 3 |  | crates/nexus-catdb/tests/insights.rs |
| unexplained | def | `scripts/research/nti84_transcripts_gate.py:write_jsonl` (L93-97) | 5 |  |  |
| unexplained | def | `scripts/research/nti84_transcripts_gate.py:claude_session` (L100-128) | 23 | secret_text, user, assistant |  |
| assumed | def | `scripts/research/nti84_transcripts_gate.py:claude_session::user` (L105-107) | 3 |  |  |
| assumed | def | `scripts/research/nti84_transcripts_gate.py:claude_session::assistant` (L109-111) | 3 |  |  |
| unexplained | def | `scripts/research/nti84_transcripts_gate.py:codex_session` (L131-153) | 23 | secret_text |  |
| assumed | class | `scripts/research/nti84_transcripts_gate.py:Gate` (L156-182) | 4 | raw_bytes, __init__, check |  |
| unexplained | method | `scripts/research/nti84_transcripts_gate.py:Gate::__init__` (L157-161) | 5 |  |  |
| assumed | method | `scripts/research/nti84_transcripts_gate.py:Gate::check` (L163-164) | 2 |  |  |
| assumed | method | `scripts/research/nti84_transcripts_gate.py:Gate::run` (L166-173) | 8 |  |  |
| unexplained | method | `scripts/research/nti84_transcripts_gate.py:Gate::raw_bytes` (L175-182) | 8 |  |  |
| unexplained | def | `scripts/research/nti84_transcripts_gate.py:main` (L185-289) | 105 | codex_session, claude_session, raw_bytes, write_jsonl, check |  |

## `crates/nexus-catdb/src/transcripts.rs`

| Mark | Kind | Symbol | Lines | Uses | Named by test |
|---|---|---|---:|---|---|
| reached | const | `crates/nexus-catdb/src/transcripts.rs:MAX_FILE_BYTES` (L48-48) | 1 |  |  |
| reached | const | `crates/nexus-catdb/src/transcripts.rs:MAX_LINE_BYTES` (L50-50) | 1 |  |  |
| reached | const | `crates/nexus-catdb/src/transcripts.rs:MAX_FILES` (L52-52) | 1 |  |  |
| reached | const | `crates/nexus-catdb/src/transcripts.rs:MAX_DEPTH` (L54-54) | 1 |  |  |
| reached | const | `crates/nexus-catdb/src/transcripts.rs:MAX_TRANSCRIPT_BYTES` (L56-56) | 1 |  |  |
| reached | const | `crates/nexus-catdb/src/transcripts.rs:MAX_MESSAGE_CHARS` (L58-58) | 1 |  |  |
| reached | const | `crates/nexus-catdb/src/transcripts.rs:MAX_EXCERPT_CHARS` (L60-60) | 1 |  |  |
| checked | enum | `crates/nexus-catdb/src/transcripts.rs:Source` (L65-70) | 6 |  | crates/nexus-catdb/tests/nti84_transcripts.rs:off_by_default_links_refused_grown_sessions_and_provenance |
| reached | const | `crates/nexus-catdb/src/transcripts.rs:SOURCES` (L73-73) | 1 | Source |  |
| checked | method | `crates/nexus-catdb/src/transcripts.rs:Source::name` (L77-82) | 6 | Source | crates/nexus-catdb/tests/nti84_transcripts.rs |
| assumed | method | `crates/nexus-catdb/src/transcripts.rs:Source::parse` (L85-90) | 6 | SOURCES |  |
| reached | method | `crates/nexus-catdb/src/transcripts.rs:Source::default_root` (L93-104) | 12 | Source |  |
| reached | method | `crates/nexus-catdb/src/transcripts.rs:Source::wants` (L106-111) | 6 | Source |  |
| reached | method | `crates/nexus-catdb/src/transcripts.rs:Source::meta_key` (L113-115) | 3 |  |  |
| reached | struct | `crates/nexus-catdb/src/transcripts.rs:ToolEvent` (L120-129) | 10 |  |  |
| reached | struct | `crates/nexus-catdb/src/transcripts.rs:Session` (L133-142) | 10 | ToolEvent |  |
| reached | struct | `crates/nexus-catdb/src/transcripts.rs:SourceStatus` (L146-154) | 9 | Source |  |
| reached | struct | `crates/nexus-catdb/src/transcripts.rs:ImportReport` (L158-169) | 12 |  |  |
| unexplained | fn | `crates/nexus-catdb/src/transcripts.rs:sq` (L171-173) | 3 |  |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:sha_hex` (L175-177) | 3 |  |  |
| assumed | fn | `crates/nexus-catdb/src/transcripts.rs:cut` (L180-188) | 9 |  |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:strip_controls` (L191-198) | 8 |  |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:redact_text` (L202-210) | 9 | strip_controls, redact_counted |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:content_text` (L213-229) | 17 |  |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:input_excerpt` (L232-247) | 16 | MAX_EXCERPT_CHARS |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:project_slug` (L250-275) | 26 |  |  |
| checked | fn | `crates/nexus-catdb/src/transcripts.rs:parse_claude` (L279-367) | 89 | ToolEvent, MAX_MESSAGE_CHARS, content_text, MAX_EXCERPT_CHARS, project_slug | crates/nexus-catdb/tests/nti84_transcripts.rs:both_formats_parse_with_outcomes |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:codex_exit` (L371-386) | 16 |  |  |
| checked | fn | `crates/nexus-catdb/src/transcripts.rs:parse_codex` (L389-481) | 93 | ToolEvent, MAX_MESSAGE_CHARS, content_text, codex_exit, MAX_EXCERPT_CHARS | crates/nexus-catdb/tests/nti84_transcripts.rs:both_formats_parse_with_outcomes |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:read_jsonl` (L484-512) | 29 | MAX_FILE_BYTES, MAX_LINE_BYTES |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:list_files` (L515-535) | 21 | MAX_DEPTH, Source, wants |  |
| reached | fn | `crates/nexus-catdb/src/transcripts.rs:render` (L538-577) | 40 | ToolEvent, MAX_TRANSCRIPT_BYTES, Source, Session |  |
| reached | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::transcripts_schema` (L580-598) | 19 |  |  |
| checked | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::transcripts_enable` (L602-620) | 19 | transcripts_schema, meta_key, Source | crates/nexus-catdb/tests/nti84_transcripts.rs:off_by_default_links_refused_grown_sessions_and_provenance |
| reached | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::transcripts_enabled` (L623-634) | 12 | meta_key, Source |  |
| checked | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::transcripts_status` (L637-657) | 21 | default_root, transcripts_enabled, SOURCES, transcripts_schema, SourceStatus | crates/nexus-catdb/tests/nti84_transcripts.rs:off_by_default_links_refused_grown_sessions_and_provenance |
| checked | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::transcripts_import` (L665-709) | 45 | default_root, transcripts_enabled, MAX_FILES, import_session, transcripts_schema | crates/nexus-catdb/tests/nti84_transcripts.rs:off_by_default_links_refused_grown_sessions_and_provenance |
| reached | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::import_session` (L711-775) | 65 | redact_text, session_lessons, sha_hex, Source, Session |  |
| reached | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::session_lessons` (L779-843) | 65 | redact_text, Source, Session, ImportReport |  |
| checked | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::lesson_sources` (L846-858) | 13 | transcripts_schema | crates/nexus-catdb/tests/nti84_transcripts.rs:off_by_default_links_refused_grown_sessions_and_provenance |
| checked | method | `crates/nexus-catdb/src/transcripts.rs:CatDb::transcripts_forget` (L862-897) | 36 | transcripts_schema, Source | crates/nexus-catdb/tests/nti84_transcripts.rs:off_by_default_links_refused_grown_sessions_and_provenance |

## `crates/nexus-catdb/examples/nti84_redaction_probe.rs`

| Mark | Kind | Symbol | Lines | Uses | Named by test |
|---|---|---|---:|---|---|
| unexplained | fn | `crates/nexus-catdb/examples/nti84_redaction_probe.rs:main` (L12-30) | 19 | redact_text, redact_counted |  |

## `crates/nexus-catdb/src/bin/nexus_catdb.rs`

| Mark | Kind | Symbol | Lines | Uses | Named by test |
|---|---|---|---:|---|---|
| unexplained | enum | `crates/nexus-catdb/src/bin/nexus_catdb.rs:Cmd` (L37-189) | 3 | TranscriptsCmd |  |
| unexplained | enum | `crates/nexus-catdb/src/bin/nexus_catdb.rs:TranscriptsCmd` (L192-212) | 21 |  |  |
| assumed | fn | `crates/nexus-catdb/src/bin/nexus_catdb.rs:run` (L670-979) | 41 | TranscriptsCmd, transcripts_enable, transcripts_enabled, SOURCES, transcripts_status |  |

## Other changed files

| File | Kind | Lines |
|---|---|---:|
| `Cargo.lock` | other | 8 |
| `Cargo.toml` | other | 2 |
| `claude-rust/Cargo.lock` | other | 8 |
| `claude-rust/Cargo.toml` | other | 2 |
| `claude-rust/core/Cargo.toml` | other | 1 |
| `claude-rust/core/src/pack.rs` | file-level lines | 6 |
| `claude-rust/core/src/redact.rs` | file-level lines | 7 |
| `crates/nexus-catdb/Cargo.toml` | other | 2 |
| `crates/nexus-catdb/examples/nti84_redaction_probe.rs` | file-level lines | 11 |
| `crates/nexus-catdb/src/bin/nexus_catdb.rs` | file-level lines | 2 |
| `crates/nexus-catdb/src/lib.rs` | file-level lines | 3 |
| `crates/nexus-catdb/src/transcripts.rs` | file-level lines | 136 |
| `crates/nexus-catdb/tests/nti84_transcripts.rs` | file-level lines | 24 |
| `crates/nexus-redact/Cargo.toml` | other | 18 |
| `crates/nexus-redact/src/lib.rs` | file-level lines | 64 |
| `docs/CHANGELOG.md` | docs | 17 |
| `docs/README.md` | docs | 1 |
| `docs/SECURITY-LOG.md` | docs | 17 |
| `docs/commands/nexus-catdb.md` | docs | 5 |
| `docs/features/agent-transcripts.md` | docs | 129 |
| `docs/features/experience-memory.md` | docs | 5 |
| `docs/features/nexus-pack.md` | docs | 3 |
| `docs/roadmap/MASTER-UNIFIED-ROADMAP.md` | docs | 1 |
| `docs/roadmap/NATIVE-TOOLS-INTEGRATION-PLAN.md` | docs | 2 |
| `scripts/research/nti84_transcripts_gate.py` | file-level lines | 101 |
