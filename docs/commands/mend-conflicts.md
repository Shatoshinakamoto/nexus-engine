# `scripts/mend_conflicts.py` - mend merge conflicts in the project logs

**Purpose.** Many threads add entries to the top of `docs/CHANGELOG.md` and `docs/SECURITY-LOG.md` at the same time, and each test run adds a line to the generated `HistoryTest` index. So almost every merge of `main` stops with conflicts in those four files, although nothing really conflicts: both sides only added entries. Mending them by hand is slow and has twice ended with conflict markers committed and pushed. This command resolves exactly that case and nothing else, and has a `--check` mode that finds conflict markers before a commit.

It is plan row **LTX-X1** in [`docs/roadmap/LTX-CONCEPTS-PLAN.md`](../roadmap/LTX-CONCEPTS-PLAN.md). The idea (understand the change each side made, go back to the common version, apply both changes again) follows [Kintsugi](https://github.com/Lightricks/Kintsugi) by Lightricks (MIT), which does it for Xcode project files. Only the idea is used; no Kintsugi code.

This is repository tooling. No crate, package, desktop app or container image reads it.

**Synopsis.**

```
python3 scripts/mend_conflicts.py [--repo DIR] [--dry-run] [--no-add]
python3 scripts/mend_conflicts.py [--repo DIR] --check
```

**Privileges.** An ordinary user. No root, no network. It calls `git` in the repository and, for the HistoryTest index only, this repository's own `scripts/history_test.py index`.

## What it does

| File | How it is mended |
|---|---|
| `docs/CHANGELOG.md`, `docs/SECURITY-LOG.md`, `CHANGELOG.md` | Reads the three versions Git keeps for a conflicted file (the common base, ours, theirs). Splits each into whole entries (an entry starts at a `## ` line outside a code fence). Works out which entries each side added, edited or removed, and writes the base with both sides' changes applied again. New entries from ours come first, then theirs. An entry that is identical on both sides is kept once. |
| `HistoryTest/INDEX.csv`, `HistoryTest/README.md` | The hand-written part of the README is merged three ways with `git merge-file`. The table and `INDEX.csv` are generated files, so they are rebuilt from the run folders with `scripts/history_test.py index`. |
| Any other conflicted file | Left exactly as Git wrote it and named on the output (`LEFT`). |

It never edits the text between conflict markers. It works from Git's three clean versions, so it gives the same result whatever conflict style Git was set to.

**When it refuses.** The file stays exactly as Git left it, the line starts with `REFUSED`, and the exit code is 2:

- both sides changed the same old entry in different ways;
- one side removed an entry that the other side edited;
- both sides created the file (there is no common base version);
- one of the three versions already contains conflict markers (an earlier bad merge was committed);
- the file is not valid UTF-8, is larger than 32 MiB, or is a link;
- the result would lose an entry or still contain markers (a last self-check before anything is written);
- both sides changed the hand-written text of `HistoryTest/README.md` in the same place.

**Measured (2026-12-22, cloud container).** A real two-sided merge of this repository in a throw-away worktree (one new entry in each log and one new test run per side; logs of 1.2 MiB with 961 entries and 1.3 MiB with 845 entries; 2,665 run folders): Git stopped with four conflicted files, and all four were mended and staged in 1.14 s. `--check` over the 26,851 tracked files took 1.18 s. Evidence: [`2026-12-22_113601Z_tools-mender_b080736`](../../HistoryTest/runs/2026-12-22_113601Z_tools-mender_b080736/RUN.md).

## Options

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--repo` | folder | `.` | A folder inside the repository to work on. | The repository top is taken from `git rev-parse --show-toplevel`; file names come from Git and are checked against the allow-list. |
| `--dry-run` | none | off | Reports what would be mended; changes no file and stages nothing. | Safe to run at any time. |
| `--no-add` | none | off | Writes the mended files but does not run `git add` on them. | Use it when you want to read the result with `git diff` first. |
| `--check` | none | off | Mends nothing. Lists tracked text files that still hold a full conflict block and exits 1 when there is one. | Read-only. Run it before every commit that follows a merge, rebase or stash pop. |
| `-h`, `--help` | none | | Prints the usage text. | |

There is no option that forces a refused file through, by design.

`--check` counts a block only when an opening line (`<` seven times), a line of seven `=` and a closing line (`>` seven times) follow each other in that order, so a Markdown heading underline does not trip it. It skips binary files, files over 8 MiB, the search/replace edit format that coding agents print (opening label `SEARCH`, closing label `REPLACE`), and everything under `HistoryTest/runs/`: archived runs hold captured output word for word and are append-only, so a finding there could never be fixed.

## Environment, exit codes, output

No environment variable is read. Git is run with `GIT_TERMINAL_PROMPT=0` and `LC_ALL=C` so it can never wait for input.

| Exit code | Meaning |
|---|---|
| 0 | Nothing was conflicted, or everything conflicted was mended. With `--check`: no markers found. |
| 1 | `--check` found conflict markers. |
| 2 | At least one conflicted file was left or refused. Mended files are still written and staged. |
| 3 | Not inside a Git work tree, or a Git call failed. |

One line per file on standard output: `MENDED`, `REBUILT`, `LEFT`, `REFUSED` (or `WOULD MEND`, `WOULD REBUILD` with `--dry-run`), then a summary line. `--check` prints `CONFLICT MARKERS <file>` per file.

## Examples

```bash
# Basic: a merge of main stopped with conflicts in the logs.
git merge origin/main
python3 scripts/mend_conflicts.py
git commit --no-edit

# Look first, change nothing.
python3 scripts/mend_conflicts.py --dry-run

# Mend, read the result yourself, then stage it.
python3 scripts/mend_conflicts.py --no-add
git diff docs/CHANGELOG.md
git add docs/CHANGELOG.md docs/SECURITY-LOG.md

# After `git stash pop` or a rebase step stopped on the logs: the same command works.
git stash pop
python3 scripts/mend_conflicts.py

# Before every commit that follows a merge: make sure no marker is left anywhere.
python3 scripts/mend_conflicts.py --check && git commit

# Advanced: code conflicted too. The logs are mended, the code file is left for you (exit code 2).
python3 scripts/mend_conflicts.py
#   MENDED   docs/CHANGELOG.md: kept 1 new entries from ours and 2 from theirs (...)
#   LEFT     crates/nexus-runtime/src/jobs.rs: not a file this tool mends
```

## Security

Threat model: the content of the conflicted files is untrusted. It can come from another branch, a contributor's pull request or an agent. The tool runs with the developer's rights inside the repository.

| Threat | Control | Reference |
|---|---|---|
| A crafted file name or content reaches a shell | Every Git call is an argument list with `--` before paths; no shell is ever started. | CWE-78, CWE-88 |
| A name from Git points outside the repository | Fixed allow-list of repository-relative paths; absolute names, `..`, backslashes and drive letters are refused before the name is used. | CWE-22 |
| A log replaced by a link makes the tool write somewhere else | Links are refused, not followed; the write goes to a new temporary file in the same folder and is moved into place. | CWE-59, CWE-367 |
| A huge or binary file exhausts memory or time | Size caps (32 MiB per version, 8 MiB per file in `--check`, 200,000 files), a 120 s limit on every Git call, UTF-8 required. | CWE-400 |
| A wrong merge silently drops or doubles an entry | Fail closed: any doubt refuses the file and leaves it untouched; before writing, the result is checked to still hold every entry either side has. | NIST SP 800-53 SI-10, CM-3 |
| Conflict markers reach `main` | `--check` before commit; it exits 1 when a tracked text file holds a full block. | NIST SP 800-53 CM-3 |
| A hostile file name rewrites the terminal line | Control characters in printed names are replaced. | CWE-150 |
| Content is treated as code | Content is only split into lines, compared and written back; it is never executed or imported. The one program started besides `git` is this repository's own `scripts/history_test.py`, with Python's isolated mode (`-I`). | CWE-94 |

Dependencies: Python 3.9 or newer (standard library only: `difflib`, `subprocess`, `tempfile`) and `git`. No third-party package, so there is nothing to check against the advisory databases.

Limits and known risks:

- The order of new entries is "ours, then theirs". Both logs are newest first by day, and entries of the same day have no fixed order, so this is right for them. A log that needs strict time order inside a day would need a sort key.
- It mends only the files in its allow-list. Adding a file means editing `LOG_FILES` in the script and this page.
- A merge of two branches that each recorded a test run leaves both runs linked to the same earlier run in the HistoryTest chain. That is how the archive works today and is not changed here; `history_test.py verify` accepts it.
- It does not make a merge driver or a Git hook. Running it is a deliberate step, so a refusal is always seen.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| The report says `1 edited` for an entry nobody rewrote | One side added or removed a blank line at the end of an old entry (often beside a new entry). The entry is kept with that side's spacing. Before the fix of 2026-12-22 the report called this "1 removed" although nothing was lost. Nothing to do. |
| `REFUSED ...: both sides changed the entry "..."` | Two threads edited the same old entry. Open the file, keep the right text between the markers, remove the markers, `git add` it. |
| `REFUSED ...: no stage 1 (base) version` | Both sides created the file. Merge it by hand once. |
| `REFUSED ...: already contains conflict markers` | An earlier merge was committed with markers. Fix that file on `main` first (`--check` shows where). |
| `LEFT ...: not a file this tool mends` | A real conflict in code or another document. Resolve it as usual. |
| `mend: not inside a Git work tree` | Run it inside the repository, or pass `--repo`. |
| `--check` reports a file that shows markers on purpose | Build the marker text at run time in tests, or keep the example out of tracked text files. Archived runs are already skipped. |

## Tests

`tests/test_mend_conflicts.py` (28 tests, real Git merges in throw-away repositories): both sides add entries; entries that share lines are not woven together; an identical entry is kept once; edit on one side plus add on the other; both sides edit one entry (refused, file untouched); remove against edit (refused); other files left; file created by both sides (refused); `--dry-run`; `--no-add`; Windows line endings kept; no final newline; markers already inside a version (refused); unsafe names; link refusal; `--check`; the HistoryTest index rebuilt and its hand-written part merged. Since 2026-12-22 also: a blank line added to an old entry beside a new entry counts as an edit, not as a removal; a run of entries replaced by a different number is still counted as removed; a whitespace edit against a real edit of the same entry is refused as an edit.

On Windows (`core.autocrlf=true`, 2026-12-22) all 28 tests pass, and the replay of a real merge of `main` leaves the same four blob ids as on Linux: `HistoryTest/runs/2026-12-22_153041Z_tools-mender_e31bc61`.

```bash
python3 -m unittest discover -s tests -p "test_mend_conflicts.py"
```
