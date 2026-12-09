# `nexus-catdb`

Command line for the category database ([`features/catdb-context.md`](../features/catdb-context.md)): create a
database, add categories, teach and forget passages, route prompts, build routed context and use the research cache.
It uses the same library as the runtime's `/v1/nexus/catdb/*` routes, so a file made here works in the runtime when
it is placed at `<models_dir>/.nexus-catdb/<name>.catdb`.

**Privileges:** an ordinary user; never root, no GPU, no network (links are never fetched). The database file is
created mode 0600 on Unix.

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
| `teach` | `--category PATH` (required), `--file FILE` (required; `-` = stdin), `--source TEXT` (default `cli`, ≤ 2,048 chars, no control characters) | Teaches the file's text (≤ 256 KiB UTF-8) to the category; the same text twice changes nothing |
| `forget <ID>` | `ID`: passage id (integer) | Forgets the passage exactly (counts and text removed) |
| `passages` | `--category PATH` (optional subtree), `--limit N` (default 50, 1..=500) | Lists passages, newest first, with a 200-character preview |
| `classify <PROMPT>` | `--beam N` (default 3, 1..=8) | Routes the prompt; prints paths with log-probabilities |
| `context <PROMPT>` | `--k N` (default 4, 1..=50), `--max-chars N` (default 4,000, 200..=32,000), `--beam N` (default 2) | Routing + chosen passages + the ready context block |
| `research-lookup <URL>` | `URL`: `http`/`https` only | `fresh` (with text), `stale` or `missing` |
| `research-remember <URL>` | `--category PATH` (required), `--file FILE` (required; `-` = stdin), `--title TEXT` (default empty, cut to 300), `--ttl-days N` (default 0 = never stale, ≤ 3,650) | Stores what was read from the link and learns it; a changed page replaces its old passage |
| `bind [MODEL]` | `MODEL`: model name (≤ 256 chars); `--clear` removes the binding | Sets which model's chats get this database with `auto_bound` |
| `export-dbrt` | `--out FILE` (required; must not exist), `--category PATH` (optional sub-tree, becomes the root), `--f32` (32-bit weights) | Compiles the tree into an arena `.dbrt` model (kind `dbrt-from-catdb-v1`, SL-9; see docs/features/site-learning.md 2.2). Created 0600 via a temp file + rename; never overwrites or follows a link. Errors `exists`, `unknown_category`, `nothing_learned`, `export_too_large`, `hash_collision` |
| `lessons fail` | `--tool LABEL` (`[A-Za-z0-9_.:/-]{1,64}`), `--file FILE` (error text; `-` = stdin), `--context TEXT` (default empty) | Records a failure; prints signature, status, count, known fix ([experience memory](../features/experience-memory.md)) |
| `lessons fix <SIG>` | `--file FILE` (fix text), `--source person\|agent\|test` (default `person`) | Records the fix; lesson becomes `learned` |
| `lessons verify <SIG>` | none | Marks it verified, writes the summary, teaches it to `lessons/<tool>`, **deletes the raw errors** |
| `lessons lookup` | `--tool LABEL`, `--file FILE` | The lesson for this error shape, without recording |
| `lessons list` | `--tool`, `--status open\|learned\|verified\|regressed\|unresolved`, `--limit N` (default 50, ≤ 500) | Lessons, newest first |
| `lessons compact` | `--days N` (default 30) | Settles old open/unverified lessons and clears their raw errors |
| `lessons delete <SIG>` / `lessons stats` | none | Delete one lesson (and its passage) / counts and stored bytes |
| `mcp` | `--allow-write` (off by default: **lets agents write lessons**) | MCP stdio server (protocol 2025-06-18, 1 MiB per line): `lesson_lookup`, `lessons_list`, `catdb_context`, and with the flag `lesson_record_failure`, `lesson_record_fix`, `lesson_verify` |

Text is read from a file or stdin, never from a flag, so private text does not appear in process lists (CWE-214).
Input files are read up to 256 KiB + 1 byte; larger text is refused (`text_too_large`).

**Security implications:** no flag weakens a control. `--file -` reads stdin, which may be a pipe from another tool;
treat that text as untrusted like any other passage. `research-remember` stores the text you give it as what the link
says; it does not check the page.

## Output and exit codes

JSON on stdout. Errors: one line `{"error":"<code>"}` on stderr (codes listed in `crates/nexus-catdb/src/lib.rs`).
Exit code 0 = ok, 1 = error, 2 = usage error. Environment variables: none.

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
```
