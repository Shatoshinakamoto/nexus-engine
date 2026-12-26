# Checker results (`nxs-checkers-v1`)

What `nexus check --json` prints ([feature](../features/file-checkers.md)). Written by `claude-rust/core/src/checkers.rs`;
read by scripts and other NEXUS programs. Added 2026-12-26 for row OMS-E6.

```json
{"format": "nxs-checkers-v1", "clean": false, "files": [
  {"file": "runs.nxs", "checker": "sheet", "problems": [
    {"line": 5, "column": 1, "message": "in column `X`: unknown unit `zz`", "help": null}]}]}
```

| Key | Type | Meaning |
|---|---|---|
| `format` | text | Always `nxs-checkers-v1`; refuse any other value |
| `clean` | true/false | No file has a problem |
| `files[].file` | text | The path as it was given |
| `files[].checker` | text | Which checker ran (`nexus check --list`) |
| `files[].problems[].line`, `column` | number | From 1; `0` when the problem has no place, such as a missing key |
| `files[].problems[].message` | text | What is wrong, at most 300 characters |
| `files[].problems[].help` | text or `null` | What to write instead |

A file without a checker is not in the list; the command names it on the error stream.

Every message can hold text from the checked file: show it as text, never as markup or a command (CWE-79, CWE-117).
The file is only a report. Do not use it as proof that a file is safe to run.
