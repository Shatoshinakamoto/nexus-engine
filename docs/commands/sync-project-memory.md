# `scripts/sync_project_memory.py`

Copies a Claude project-memory snapshot into `docs/project-memory/` as Markdown, redacting it for public
repositories, and checks a copy. Feature page: [project memory snapshot](../features/project-memory-snapshot.md).

**Synopsis**

```
python3 -I scripts/sync_project_memory.py sync --source DIR --privacy public|private --repo-name NAME
                                              [--dest DIR] [--snapshot TIME] [--extra-terms FILE]
python3 -I scripts/sync_project_memory.py check [--dest DIR] [--extra-terms FILE]
```

**Privileges:** an ordinary user; it only reads the snapshot and writes inside `--dest`. Never run it as root.
Run Python with `-I` (isolated mode) so the current folder cannot shadow standard modules.

## `sync`

| Option | Type | Default | Allowed | What it does | Security note |
|---|---|---|---|---|---|
| `--source DIR` | path | required | folder with `memory/MEMORY.md`, `memory/*.md`, `PROJECT-INSTRUCTIONS.md`, `STANDING-RULES.md` | snapshot to copy | treated as untrusted: names allow-listed, 64 KiB per file, 200 files, no symlinks |
| `--dest DIR` | path | `docs/project-memory` | any folder that is not a symlink | output folder | writes stay inside it; refresh deletes only files from the previous manifest |
| `--privacy` | choice | required | `public`, `private` | `public` applies redaction rules R01..R08; `private` copies verbatim | **use `private` only in private repositories** |
| `--repo-name NAME` | string | required | 1-64 of `[A-Za-z0-9._-]` | name shown in README and manifest; picks the repo's "start here" list | allow-listed |
| `--snapshot TIME` | string | now (UTC) | `YYYY-MM-DDTHH:MM:SSZ` | time written to README and manifest | allow-listed format |
| `--extra-terms FILE` | path | none | text file, one word of `[A-Za-z0-9-]` per line, `#` comments | extra words to redact in public copies | keep the file outside the repository; it names what is hidden |

## `check`

| Option | Type | Default | What it does |
|---|---|---|---|
| `--dest DIR` | path | `docs/project-memory` | folder to verify |
| `--extra-terms FILE` | path | none | same extra words as used for `sync` |

`check` recomputes SHA-256 of every file listed in `manifest.json`, reports missing files, files not in the
manifest and, for public copies, any file that still matches a redaction rule.

## Redaction rules (public copies)

| Id | Removes | Placeholder |
|---|---|---|
| R01 | words on the hashed deny list (owner's machine and display names, security-key model, hosting team slug) or in `--extra-terms` | `<redacted-name>` |
| R02 | Windows paths with a drive letter | `<pc-path>` |
| R03 | `%TEMP%\...` paths | `<pc-temp-path>` |
| R04 | bare drive letters `A:`, `C:`, `D:` | `<drive>` |
| R05 | internal thread, project and session ids (`cmsg_`, `chan_`, `cse_`, `session_`, `user_`) | `<internal-id>` |
| R06 | e-mail addresses | `<email>` |
| R07 | UUID-shaped references (vendor submission refs) | `<reference-id>` |
| R08 | hosting deployment ids (`dpl_...`) | `<hosting-id>` |

## Environment, exit codes, output

- Environment variables: none read.
- Exit codes: `0` success; `1` `check` found a problem; `2` bad input or usage (message on stderr, no stack trace).
- Output: one summary line (`wrote N files to DIR (public); redactions: R`, or `check: ok (N files, public)`),
  plus one line per problem for `check`.

## Examples

```sh
# Basic: refresh the public copy of this repository
python3 -I scripts/sync_project_memory.py sync --source /mnt/project-files/project-memory --privacy public --repo-name nexus-engine

# Common: verify the copy before committing
python3 -I scripts/sync_project_memory.py check && gitleaks detect --no-git --source docs/project-memory --redact

# Advanced: fixed snapshot time and extra words kept outside the repo
python3 -I scripts/sync_project_memory.py sync --source ~/snap --privacy public --repo-name P2P-AI \
  --snapshot 2026-12-07T04:45:00Z --extra-terms ~/private/extra-terms.txt
python3 -I scripts/sync_project_memory.py check --extra-terms ~/private/extra-terms.txt

# Tests (malicious inputs, leak gate, tamper detection)
python3 -I scripts/test_sync_project_memory.py
```
