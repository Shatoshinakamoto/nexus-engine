# `scripts/unx-plan-check.py` - consistency check for the unified `.nxm` plan

**Purpose.** This script checks that the tables of the docs-only plan in [`docs/roadmap/universal-nxm/`](../roadmap/universal-nxm/README.md) still fit together after an edit. People and agents edit the plan by hand, and an id that drifts out of step is easy to miss in review. The script finds it. It was written in the plan's review thread on 2026-11-24 and is now part of the repository's tooling. It reads Markdown only; no product code calls it.

**Synopsis.**

```
python3 -I scripts/unx-plan-check.py [PLAN_FOLDER] [--verbose]
```

**Privileges.** An ordinary user. It reads files and does nothing else: no network, no writes, no subprocess. It needs Python 3.9 or newer and uses only the standard library.

## What it checks

| Check | Fails when |
|---|---|
| Parity rows to requirements (page 07) | A parity row (`PAR-A1` ... `PAR-L9`) has no backend (`BR-*`) or desktop (`DR-*`) requirement and is not in the section's exception list, or is both cited and excepted. Also fails when a BR or DR cites an unknown row. |
| Row shape (page 07) | A `PAR-*` row does not have 8 cells, or a `BR-*` or `DR-*` row does not have 5. |
| Numbering | BR or DR numbers are not contiguous, or task numbers within a workstream (`UNX-DOC-NN`, `UNX-RUN-NN`, ...) are not contiguous and in order. |
| Tasks (page 09) | A task id appears twice, a task row does not have 5 cells, or a task has an empty "Done when" cell. |
| Requirements to tasks | A BR names no task, or names a task that does not exist. A BR whose tasks cell points to "roadmap phase N3" is allowed to name no task. |
| Dependencies | A task depends on an unknown id, or on a task whose first phase is later than its own last phase. Decision ids `UNX-D1` to `UNX-D18` are allowed as dependencies. |
| Desktop hand-over | A DR is not handed over by any `UNX-DSK-*` task, is handed over twice, or a hand-over names an unknown DR. |
| Mentions | Page 07 or 09 mentions a task id that does not exist. |
| Tables, every page | A table row on any plan page (including `review/`) has a different number of cells from its header. An escaped `\|` inside a cell is not counted. |
| Hidden characters, every page | A page contains a zero-width or bidirectional control character (U+200B to U+200D, U+2060, U+FEFF, U+202A to U+202E, U+2066 to U+2069). |

## Arguments and options

| Argument or option | Type, default | What it does |
|---|---|---|
| `PLAN_FOLDER` | path, default `docs/roadmap/universal-nxm` of this repository | The plan folder to check. It must contain pages 07 and 09. |
| `--verbose` | flag, off | Also prints each parity row that is excepted from the backend or desktop requirements, with its "needs" cell, so a reviewer can see that the exception is really empty, "Keep" or out of scope. |

No environment variables are read.

## Output and exit codes

The script prints the number of parity rows, BR and DR rows, tasks per workstream, and pages checked, and then `OK`, or `FAIL` followed by one line per problem.

| Exit code | Meaning |
|---|---|
| 0 | Every check holds. |
| 1 | At least one problem was found; each one is listed. |
| 2 | Usage error: an unknown option, more than one folder, or a folder without pages 07 and 09. |

## How it is secure

- **Read-only.** It opens files only for reading and starts no processes (NIST SP 800-53 CM-7, least functionality).
- **Isolated start.** Run it with `python3 -I`, so Python ignores `PYTHONPATH`, user site packages and the current folder when it imports modules (CWE-427).
- **Hidden-character check.** It refuses invisible and bidirectional control characters, which can make a page read differently from what a reviewer sees (CWE-451, "Trojan Source").
- **Fails closed.** A malformed table is reported as a failure, never skipped. Every regular expression is linear in the input, so a long line cannot slow it down (no ReDoS, CWE-1333).

## Examples

```
# The usual check after editing the plan
python3 -I scripts/unx-plan-check.py

# Also show the parity-row exceptions
python3 -I scripts/unx-plan-check.py --verbose

# Check a copy of the plan somewhere else
python3 -I scripts/unx-plan-check.py /path/to/universal-nxm
```

## Related

- [`docs-tests.md`](docs-tests.md): the repository's five documentation tests, run directly.
- [`../roadmap/universal-nxm/10-handoff-and-next-steps.md`](../roadmap/universal-nxm/10-handoff-and-next-steps.md): the checks to run before every commit to the plan.
