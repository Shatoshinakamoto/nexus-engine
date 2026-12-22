# `nexus-codeingest`: learn code into a searchable, licence-aware database

Code: `crates/nexus-codeingest` (`src/bin/nexus-codeingest.rs` is the command). Related but separate:
[code learning in NEXUS](../features/code-learning.md), which learns repositories into a category database.
Security: CWE-22 (path traversal), CWE-88 (argument injection), CWE-89 (SQL injection), CWE-400 (resource use), CWE-918
(server-side request forgery), NIST SI-10.

It reads a folder or a public Git repository, works out the languages and the licence, cuts the code into functions,
classes and types, and stores them in one SQLite file with full-text search. A search can be limited to pieces whose
licence may be reused in your project. `nexus-runtime` can search one such database, the file
`catdb/codeingest.db` in its models folder (`POST /v1/nexus/catdb/sites/op` with `"op": "code_search"`). No NEXUS program
fills that file by itself, so make it with this command if you want to use the route; without the file the route finds
nothing.

## Synopsis

```text
nexus-codeingest learn <FOLDER|https://HOST/OWNER/REPO> --db FILE [--scratch DIR] [--host HOST]...
nexus-codeingest search <WORDS> --db FILE [--lang NAME] [--target-license SPDX-ID] [--limit N]
```

Privileges: the normal user, never root. It writes only the database (with its `-wal` and `-shm` files) and, for a URL, a
temporary folder that it deletes. The installers do not contain it; build it with
`cargo build --release -p nexus-codeingest`.

Output: JSON on stdout. Errors: one line `error: ...` on stderr. Exit codes: `0` ok, `1` error, `2` wrong usage.
Environment: the command reads no variable of its own. The `git` it starts, and the search for the temporary folder, follow
the usual system variables (for example `HTTPS_PROXY` and `TMPDIR`).

## `learn`

| Argument or option | Type | Default | What it does |
|---|---|---|---|
| `<SOURCE>` | folder or `https://` URL | required | What to learn. A URL must name a repository (`owner/repo`, up to five parts for GitLab groups) |
| `--db FILE` | path | required | The database file; created when missing |
| `--scratch DIR` | path | system temporary folder | Where the temporary clone goes. The clone is deleted when the command ends, also after an error |
| `--host HOST` | host name, repeatable | none | Allows one more Git host besides `github.com`, `gitlab.com`, `codeberg.org` and `bitbucket.org`. Security: the repository is then fetched from that host, so name only hosts you trust |

What it keeps and what it skips:

- It learns files whose language it knows and counts them by bytes, like the language bar on GitHub. It skips vendored and
  build folders (`node_modules`, `vendor`, `target`, `dist`, ...), generated files (`*.min.js`, lock files, ...), binary files
  and symbolic links.
- Snippets are functions, methods, classes, structs, enums, traits and interfaces of 3 to 400 lines and at most 32 KiB. The same
  text under the same licence is stored once and counted as a duplicate after that.
- The licence comes from a licence file in the top folder, or from an `SPDX-License-Identifier` line in the file itself, which
  wins for that file. A licence it does not recognise is stored as empty.
- Limits: 100,000 files, 1 MiB per file, 1 GiB in total, 32 folders deep, 300 seconds for the clone. They are fixed. When the
  number of files or bytes is reached, the report says `"truncated": true`.

## `search`

| Argument or option | Type | Default | What it does |
|---|---|---|---|
| `<WORDS>` | text | required | Up to 16 words; every word must occur. Signs are ignored, so a query can never be search syntax |
| `--db FILE` | path | required | The database |
| `--lang NAME` | language name | all | Only this language, spelled as in the `learn` report (`Rust`, `Python`, `TypeScript`, ...) |
| `--target-license ID` | SPDX id | none | Only code that may be copied into a project with this licence, by the rule below |
| `--limit N` | 1..100 | 5 | Most results |

The licence rule is on the safe side and is not legal advice: code without a known licence is never returned; permissive
licences (MIT, Apache-2.0, BSD, ISC, 0BSD, Unlicense, CC0-1.0, Zlib) go into anything, except Apache-2.0 into GPL-2.0-only;
copyleft code goes only into the same or a compatible copyleft licence. You still have to give credit where the licence asks
for it, and the result carries the repository, the revision, the path and the SHA-256 for that.

## Examples

Learn a folder of your own:

```bash
nexus-codeingest learn ./crates/nexus-codescan --db code.db
```

Learn a public repository, then look for a function you may reuse in an MIT project (both run on 2026-12-22 on Linux):

```bash
nexus-codeingest learn https://github.com/BurntSushi/memchr --db code.db
# "license": "MIT", "files_seen": 184, "files_learned": 165, "snippets_new": 627, "snippets_duplicate": 212
nexus-codeingest search "find byte" --db code.db --target-license MIT --limit 1
# "path": "src/arch/all/shiftor.rs", "kind": "method", "name": "find", "license": "MIT"
```

Learn from a Git server of your own, with the temporary clone on another drive:

```bash
nexus-codeingest learn https://git.example.org/team/tool --host git.example.org --db code.db --scratch /mnt/big/tmp
```

Make the database that the runtime searches (use your own models folder):

```bash
nexus-codeingest learn ./my-project --db "$MODELS_DIR/catdb/codeingest.db"
```

## How it is secure

| Threat | Control | Reference |
|---|---|---|
| A URL that reaches another service | `https` only, a list of allowed hosts, no user name, port or query in the URL | CWE-918 |
| A URL or name that turns into an option or a path | allow-listed characters, no leading `-`, no `..`; `git` gets a list of arguments after `--`, never a shell | CWE-88, CWE-22, CWE-78 |
| A repository that runs code when it is cloned | Git hooks, submodules, symbolic links, stored passwords and every protocol except `https` are switched off; the content is only read | CWE-94, CWE-59 |
| A huge repository | newest commit only (`--depth 1`), a time limit, and limits on files, bytes and depth. The clone itself has no size limit | CWE-400 |
| Leftover copies | the temporary folder is owner-only on Linux and macOS and is deleted at the end | CWE-377, CWE-459 |
| Search text as code | parameterised SQL; the query is rebuilt from quoted words | CWE-89 |

## Dependencies

No package outside the workspace lock file: `rusqlite`, `serde`, `serde_json`, `sha2`, `clap` and the workspace crate
`nexus-codescan`. `git` must be installed to learn from a URL.

## Limitations and known risks

- Licence detection looks for known phrases. It is a first filter, not a legal review. When a repository has several
  licence files, the first one it recognises counts for all files (in the example above, memchr is `Unlicense OR MIT`, and
  the report says `MIT`).
- If the process is killed (not merely stopped by an error), a folder named `.codeingest-...` can stay in the scratch folder.
- Learning a changed folder again adds the new snippets and keeps the old ones. There is no command that removes a
  repository; start a new database file instead.
- Tried on Linux only.

## Troubleshooting

| Message | Meaning and fix |
|---|---|
| `error: source is neither an https URL nor a folder` | The folder does not exist, or the URL starts with `http://` or `git@` |
| `error: host '...' is not on the allow-list` | Add `--host NAME` if you trust that server |
| `error: git exited with ...` | The repository does not exist, is private, or the network refused it |
| `error: git timed out` | The clone took longer than 300 seconds; clone it yourself and give the folder |
| Empty result `[]` | No piece has all the words, or none may be reused under `--target-license` |
