# `nexus-catdb`

Command line for the category database ([`features/catdb-context.md`](../features/catdb-context.md)): create a
database, add categories, teach and forget passages, route prompts, build routed context and use the research cache.
It uses the same library as the runtime's `/v1/nexus/catdb/*` routes, so a file made here works in the runtime when
it is placed at `<models_dir>/.nexus-catdb/<name>.catdb`.

**Privileges:** an ordinary user; never root, no GPU, no network (links are never fetched). The database file is
created mode 0600 on Unix. Teaching an office file, PDF or e-book (`NTI-71`) runs the separate `nexus-docconv`
helper ([nexus-docconv.md](nexus-docconv.md)), which parses it in an isolated child process; `nexus-catdb` never
parses documents itself.

**Synopsis**

```
nexus-catdb --db <FILE> <COMMAND> [ARGS]
```

## Global flag

| Flag | Type | Default | Meaning |
|---|---|---|---|
| `--db` | path | required | Database file; created (empty, 0600) when missing. A SQLite file of another kind is refused (`not_catdb`). A link (symlink) is refused (`not_a_file`). |

## Commands

| Command | Arguments and flags | What it does |
|---|---|---|
| `stats` | none | Counts: categories, passages, vocabulary, research entries, bound model, file size |
| `categories` | none | Every category with passage and token counts |
| `add-category <PATH>` | `PATH`: `a/b/c`, segments `[a-z0-9_-]{1,48}` (upper case folded), ≤ 6 levels | Creates the path and missing parents |
| `teach` | `--category PATH` (required), `--file FILE` (required; `-` = stdin), `--source TEXT` (default `cli`, ≤ 2,048 chars, no control characters; for a document the default becomes the file name), `--format LABEL` (optional: `pdf`, `docx`, `docm`, `pptx`, `xlsx`, `odt`, `ods`, `odp`, `doc`, `ppt`, `xls`, `rtf`, `epub`, `csv`; needed for stdin documents), `--chunk-chars N` (documents only; 500..=64,000, default 4,000) | Text: teaches the file's text (≤ 256 KiB UTF-8) to the category; the same text twice changes nothing. Documents (`NTI-71`; by extension, except `.csv` which is read as text, or by `--format`): the file (≤ 32 MiB) is converted to Markdown by `nexus-docconv` and taught as heading-aware passages (≤ 1,024), each citing the source name (`name`, then `name#part-2`, ...). Markdown files (`NTI-107`; `.md`, `.markdown` or `--format md`) are taught the same heading-aware way without a converter |
| `notebook ask QUESTION` | `--doc NAME` (repeatable: a document by the name it was taught under; its `#part-N` passages included), `--category PATH` (repeatable: a sub-tree), at least one of them, at most 32 picks; `--model NAME` (required), `--endpoint URL` (default `http://127.0.0.1:11436`; plain HTTP to 127.0.0.1/localhost/[::1] only), `--timeout S` (5..600, default 300) | `NTI-107`: answers from the picked sources only (BM25 over their passages, top 6 shown to the local model). Citations are attached by the system, never taken from the model: a sentence is cited (`S1`..`S6`, with the passage id) only when a shown passage holds all its exact spans (numbers with units, `code`, quoted text) and at least 60% of its other words; other sentences are kept and marked `(not found in your sources)`. "Not in the sources." when nothing supports an answer. Prints JSON (`question`, `refused`, `sentences[{text, cite, passage_id}]`, `shown[{label, id, source, category, text}]`, `model`, `markdown`) ([notebook](../features/notebook.md)) |
| `notebook overview` | the same picks and model flags; `--speak FILE` (optional: a NEW file, created 0600), `--voice NAME` (default `default`) | A 3-5 sentence overview of the picked sources (first passage of up to 4 documents), cited like an answer. `--speak` reads the cited sentences (at most 600 characters) aloud through the runtime's native `/v1/audio/speech` and writes WAV; `voice_unavailable` when no voice model is installed |
| `notebook passage ID` | none | Prints one passage (`id`, `category`, `source`, `text`): what a citation opens |
| `forget <ID>` | `ID`: passage id (integer) | Forgets the passage exactly (counts and text removed) |
| `passages` | `--category PATH` (optional subtree), `--limit N` (default 50, 1..=500) | Lists passages, newest first, with a 200-character preview |
| `classify <PROMPT>` | `--beam N` (default 3, 1..=8) | Routes the prompt; prints paths with log-probabilities |
| `context <PROMPT>` | `--k N` (default 4, 1..=50), `--max-chars N` (default 4,000, 200..=32,000), `--beam N` (default 2) | Routing + chosen passages + the ready context block. Ranks the whole store with the routed category as a hint ([measurements](../research/infinity-and-icm-video-study.md)). Other rules: `routing_mode` of the [HTTP operation](../features/catdb-context.md) |
| `research-lookup <URL>` | `URL`: `http`/`https` only | `fresh` (with text), `stale` or `missing` |
| `research-remember <URL>` | `--category PATH` (required), `--file FILE` (required; `-` = stdin), `--title TEXT` (default empty, cut to 300), `--ttl-days N` (default 0 = never stale, ≤ 3,650) | Stores what was read from the link and learns it; a changed page replaces its old passage |
| `bind [MODEL]` | `MODEL`: model name (≤ 256 chars); `--clear` removes the binding | Sets which model's chats get this database with `auto_bound` |
| `export-dbrt` | `--out FILE` (required; must not exist), `--category PATH` (optional sub-tree, becomes the root), `--f32` (32-bit weights) | Compiles the tree into an arena `.dbrt` model (kind `dbrt-from-catdb-v1`, SL-9; see docs/features/site-learning.md 2.2). Created 0600 via a temp file + rename; never overwrites or follows a link. Errors `exists`, `unknown_category`, `nothing_learned`, `export_too_large`, `hash_collision` |
| `lessons fail` | `--tool LABEL` (`[A-Za-z0-9_.:/-]{1,64}`), `--file FILE` (error text; `-` = stdin), `--context TEXT` (default empty) | Records a failure; prints signature, status, count, known fix ([experience memory](../features/experience-memory.md)) |
| `lessons fix <SIG>` | `--file FILE` (fix text), `--source person\|agent\|test` (default `person`) | Records the fix; lesson becomes `learned`. A fix over 4,096 bytes is refused (`too_long`), not cut |
| `lessons verify <SIG>` | none | Marks it verified, writes the summary, teaches it to `lessons/<tool>`, **deletes the raw errors** |
| `lessons lookup` | `--tool LABEL`, `--file FILE` | The lesson for this error shape, without recording |
| `lessons list` | `--tool`, `--status open\|learned\|verified\|regressed\|unresolved`, `--limit N` (default 50, ≤ 500) | Lessons, newest first |
| `lessons compact` | `--days N` (default 30) | Settles old open/unverified lessons and clears their raw errors. Runs only when you start it; until then the raw errors of such lessons stay |
| `lessons delete <SIG>` / `lessons stats` | none | Delete one lesson (and its passage, fix candidates) / counts and stored bytes |
| `lessons summarize` | `--endpoint URL` (plain `http://` to 127.0.0.1, localhost or [::1], optional port, no path; required), `--model NAME` (`[A-Za-z0-9_.:/-]{1,128}`; required), `--limit N` (default 20, ≤ 200), `--timeout SECS` (default 120, 5..600) | Asks a local OpenAI-compatible model to rewrite verified lessons' summaries; stores only answers whose technical tokens all appear in the lesson; prints `summarized`, `rejected` (signature + reason), `failed`, `remaining` (LRN-7). Lesson text never leaves the machine |
| `lessons fixes <SIG>` | none | Candidate fixes with success/failure counts and score `(s+1)/(s+f+2)`, best first (LRN-5) |
| `lessons similar` | `--tool LABEL`, `--file FILE`, `--k N` (default 5, 1..20) | Lessons of the same tool whose shape differs in exactly one ordinary word (not a test name or file), as weaker hints (LRN-10). Measured poorly on real errors (LRN-PC-2); treat as experimental |
| `lessons import-history` | `--runs DIR` (the `HistoryTest/runs` folder) | Failed runs become `test:<area>` lessons; later passes verify them; idempotent (LRN-4) |
| `lessons merge` / `lessons digest` | digest: `--days N` (default 30), `--top N` (default 10) | Merge lessons of one tool that share a fix (old signatures stay as aliases) / summary of the last N days (LRN-6) |
| `explain <PROMPT>` | none | Per level: chosen and runner-up category, gap, deciding tokens (LRN-11) |
| `at <WHEN>` | `YYYY-MM-DDTHH:MM:SSZ` or Unix seconds | Categories and sizes at that time, replayed from the operation log (LRN-11) |
| `views` | none | Creates read-only views `v_categories`, `v_lessons_by_tool`, `v_regressions`, `v_top_failures`, `v_recent_ops` (LRN-11) |
| `feedback` | `--file FILE` (the question; `-` = stdin), exactly one of `--good` / `--bad`, `--category PATH` (optional: where it belongs) | A person's vote on a routed answer: teaches the question to the right category and forgets earlier wrong copies; prints the vote id (LRN-8). **Person only**, not an MCP tool |
| `feedback-undo <ID>` | none | Undoes one vote (forgets the passage it taught unless a later vote shares it) |
| `lessons-key` | none | Prints this node's lesson-bundle public key; creates `lessons-signing.key` (0600) next to the database on first use (LRN-9) |
| `lessons-export` | `--tool LABEL` (optional), `--limit N` (default 500, ≤ 2,000) | Signed bundle (JSON, stdout) of **verified** lessons: tool, shape, shown fix, counts. Never raw errors, contexts or summaries. Since 2026-12-13 signed with Ed25519 AND ML-DSA-65 (`lessons-signing-mldsa65.pk8`, created 0600 on first use; [hybrid-signatures](../features/hybrid-signatures.md)) |
| `lessons-import` | `--file FILE` (`-` = stdin, ≤ 16 MiB), `--trust HEX` (repeatable; publisher keys you trust) | Verifies the signature, refuses untrusted keys (`untrusted_publisher`), adds peer fixes as candidates at confidence 0.2; never marks anything verified |
| `roles import` | `--from DIR` (required; a roster folder such as `third_party/agency-agents`), `--upstream LABEL` (provenance, e.g. `msitarzewski/agency-agents@dca2ec4`; default empty), `--out FILE` (optional; roster JSON `nexus-roster-v1`, must not exist, created 0600) | `NTI-12`: reads every agent file (Markdown with front matter) in the division folders listed by `divisions.json`, teaches each profile to `roles/<division>/[<group>/]<slug>`, prints imported/error counts, the profiles that ask for tools (informational only) and the profiles flagged by the injection scan. Links are skipped (never followed); files over 256 KiB, non-UTF-8 files, bad slugs and duplicate slugs become per-file errors; over 5,000 files or 64 MiB in total stops the import ([agent roster](../features/agent-roster.md)) |
| `roles pick <TASK>` | `--mode search\|tree` (default `search`), `--k N` (default 5, 1..=50; roles that vote in `search`) | Suggests specialists for the task, best first, with the voted division. **A suggestion list for a person to choose from**: measured 64% top-1 division on the labelled set (below the 80% gate) and 88% with a right-division role among the 5 suggestions, so nothing auto-assigns a role |
| `roles eval` | `--tasks FILE` (JSONL lines `{"task": ..., "division": ...}`), `--mode`, `--k` as for `pick` | Scores the picker: `accuracy` (top-1 division), `in_suggestions_rate` (right division anywhere in the suggestions), per-division counts, misses with line numbers |
| `skills import` | `--from DIR` (required; a skill collection: folders with `SKILL.md`), `--collection SLUG` (default `local`; `[a-z0-9-]`, at most 48), `--upstream LABEL` (provenance, e.g. `anthropics/skills@c82f95b`), `--out FILE` (optional; skill set JSON `nexus-skills-v1`, must not exist, created 0600) | `NTI-26`: finds every `SKILL.md` (Agent Skills shape: front matter `name`, `description`, optional `license`, `allowed-tools`) up to 6 folders deep (hidden folders skipped except `.claude`, `.agents`, `.skills`), teaches each to `skills/<collection>/<name>`, lists the skill folder's other files as resources (size, SHA-256, `script` mark), prints counts, flagged skills and how many ship scripts. Per-file errors: `no_front_matter`, `missing_name`, `bad_name`, `missing_description`, `too_large`, `not_utf8`, `duplicate_name` ([skill import](../features/skill-import.md)) |
| `skills export` | `--category PATH` (required; e.g. a learned site `sites/<x>`), `--name NAME` (required; `[a-z0-9-]`, ≤ 64), `--description TEXT` (optional, one line; default generated), `--out DIR` (required; existing folder, `DIR/NAME` must not exist) | `NTI-48`: writes the category as an Agent Skills folder (`SKILL.md` + `references/` one file per page, 0700/0600, never overwrites), then runs the `skills import` checks on it and prints `export` and `import_check` ([skill import §9](../features/skill-import.md#9-export-a-learned-site-as-a-skill-nti-48)) |
| `skills pick <TASK>` | `--k N` (default 5, 1..=50) | Suggests skills for the task (BM25 under `skills/` only), best first |
| `transcripts status` | none | Each source (`claude-code`, `codex`): on/off, its usual folder, sessions imported (`NTI-84`, [transcript import](../features/agent-transcripts.md)) |
| `transcripts enable <SOURCE>` / `transcripts disable <SOURCE>` | `SOURCE`: `claude-code` or `codex` | Turns a source on or off. **Every source is off until you enable it**; disable stops future imports and keeps what was imported |
| `transcripts import` | `--source SOURCE` (optional; default: every source that is on), `--root DIR` (optional, needs `--source`: read this folder instead of `~/.claude/projects` / `$CODEX_HOME` or `~/.codex` + `/sessions`), `--no-lessons` (do not turn failed tool calls into lessons) | Read-only import: each session becomes a redacted Markdown transcript under `transcripts/<source>/<project>`; failed tool calls become lessons (`NTI-46`). Refused with `source_off` for a source that is off. Prints per-source counts |
| `transcripts forget <SOURCE>` | none | Forgets every passage imported from the source (secure delete) and its provenance rows; lessons stay |
| `memory list` | `--query TEXT` (optional; ranks by match), `--tag TAG` (repeatable; all must be present), `--limit N` (default 20, 1..=50) | Current agent memories (`NTI-58`), newest first or best match first ([agent memory](../features/agent-memory.md)) |
| `memory history <KEY>` | `KEY`: `[a-z0-9][a-z0-9_./-]{0,127}`; `--limit N` (default 50, 1..=50) | Every version of one memory key, newest first (remembered and rolled-back versions) |
| `memory forget <KEY>` | none | Deletes every version of the key (secure delete). **Person only**, not an MCP tool |
| `mcp` | `--allow-write` (off by default: **lets agents write lessons and memories**), `--similar-hints` (off by default: adds `similar` hints to `lesson_lookup`; measured precision 0.06 on real errors) | MCP stdio server (protocol 2025-06-18, 1 MiB per line): `lesson_lookup` (+ ranked `fixes` or `similar` hints), `lessons_list`, `lessons_digest`, `catdb_context`, `catdb_explain`, `recall`, `search`, and with the flag `lesson_record_failure`, `lesson_record_fix`, `lesson_verify`, `remember`, `rollback` (`NTI-58` memory contract, see [agent memory](../features/agent-memory.md)) |

Text is read from a file or stdin, never from a flag, so private text does not appear in process lists (CWE-214).
Input files are read up to 256 KiB + 1 byte; larger text is refused (`text_too_large`).

**Security implications:** no flag weakens a control. `transcripts enable` is the only switch that lets text from other programs in; it is person-only (no MCP tool) and per source. `--format` only picks the converter's format label from an
allow-list; a wrong label makes the helper refuse the file (`document_not_converted`), it never runs anything else. `--file -` reads stdin, which may be a pipe from another tool;
treat that text as untrusted like any other passage. `roles import` reads third-party text: a profile's `tools` list is
recorded but never grants anything, and its persona is only ever shown wrapped as reference text (see the feature
page). `lessons-import --trust` is the only flag that widens trust: list
only keys you received over a channel you trust; a trusted key's fixes still start at low confidence and are never run. `research-remember` stores the text you give it as what the link
says; it does not check the page.

## Output and exit codes

JSON on stdout. Errors: one line `{"error":"<code>"}` on stderr (codes listed in `crates/nexus-catdb/src/lib.rs`).
Exit code 0 = ok, 1 = error, 2 = usage error.

Document teach output: `{"category", "source", "passage_ids", "new", "truncated", "format", "markdown_bytes"}`.
Document errors: `unsupported_format` (label not on the list), `converter_not_found` (no helper; a hint line is
printed first), `document_not_converted` (the helper refused; its fixed code, such as `docconv-needs-ocr:...`, is
printed on the line before), `too_large` (over 32 MiB), `empty_text` (nothing to teach).

Environment variables: `NEXUS_DOCCONV_BIN` (documents only): the **absolute** path of the `nexus-docconv` helper.
When unset, the helper must sit in the same folder as `nexus-catdb`. A relative value is ignored and `PATH` is never
searched (CWE-426). The helper runs with an empty environment; on Windows it gets `SystemRoot` and, as `TEMP` and
`TMP`, a new folder for each document that is removed afterwards.

## Examples

```bash
# Basic: a database with two categories, then route a prompt.
nexus-catdb --db notes.catdb teach --category science/space --file launch.txt --source launch.txt
nexus-catdb --db notes.catdb teach --category rec/motorcycles --file helmets.txt
nexus-catdb --db notes.catdb classify "which helmet for highway riding"

# Common: the context block a chat would get.
nexus-catdb --db notes.catdb context "when is the next launch" --k 3 --max-chars 2000

# Advanced: research cache in an agent loop (fetch only when not fresh).
nexus-catdb --db notes.catdb research-lookup "https://example.org/launch?utm_source=x"
curl -s https://example.org/launch | nexus-catdb --db notes.catdb research-remember \
  https://example.org/launch --category science/space --file - --title "Launch" --ttl-days 30
nexus-catdb --db notes.catdb bind qwen && cp notes.catdb "$MODELS/.nexus-catdb/notes.catdb"

# Documents (NTI-71): a PDF and a Word file, each passage citing the file.
nexus-catdb --db notes.catdb teach --category reports --file annual-report.pdf
nexus-catdb --db notes.catdb teach --category specs --file spec.docx --source "spec v3.docx" --chunk-chars 2000
NEXUS_DOCCONV_BIN=/opt/nexus/bin/nexus-docconv \
  nexus-catdb --db notes.catdb teach --category reports --format pdf --file - < download.bin

# Agent roster (NTI-12): import the pinned roster, suggest specialists, score the picker.
nexus-catdb --db roles.catdb roles import --from third_party/agency-agents \
  --upstream msitarzewski/agency-agents@dca2ec4 --out roster.json
nexus-catdb --db roles.catdb roles pick "plan our TikTok content calendar for the launch"
nexus-catdb --db roles.catdb roles eval --tasks crates/nexus-catdb/tests/fixtures/nti12_role_tasks.jsonl --mode search --k 5
```
