# `scripts/master-roadmap-inventory.py`

Counts every task row of the roadmap and of the documents that it links to, and writes the two generated files:
`docs/roadmap/MASTER-ROADMAP-CHECKLIST.txt` (the rows) and `docs/roadmap/MASTER-ROADMAP-TOTALS.txt` (the numbers). It needs
Python 3.9 or later, no packages and no special rights.

```
python3 -I scripts/master-roadmap-inventory.py [--check | --full FILE]
```

| Option | Default | What it does |
|---|---|---|
| none | | writes both files again |
| `--check` | off | writes nothing; fails when a file does not match the documents. CI runs this |
| `--full FILE` | off | writes the list with every row to FILE, about 63 MB, and changes nothing else. FILE must not exist. Not together with `--check` |
| `-h`, `--help` | | shows the options |

Exit codes: `0` done; `1` a file is out of date, or a plan is missing or has no rows; `2` wrong option, or FILE cannot be
written. No environment variables are read.

## Folded rows

A row is a claim of its document: "[x]" means that the document says so, not that somebody checked it.

Sixteen documents have more than 1,000 rows each, and nearly all of those rows are checked. Until 2026-12-26 the list held each
one, and the file was 63 MB. GitHub warns at 50 MB and refuses a push at 100 MB. Now the checked rows of such a document are
one line:

```
[folded] docs/roadmap/universal-100k/D01.md | 8500 source-checked rows not listed here | sha256=<64 digits>
```

- Rows that are open, partly done or without a mark are always listed, also from these documents.
- The numbers in the section heads and in the totals file count every row, as before.
- The digest covers the text and the line number of every folded row, so `--check` still fails for each change.

The partial rows of the fourth-mode catalogue (`[~]`, about 14,000) are folded into a line of their own: they all wait for a
shipped program that uses them. Partial rows of other documents are always listed.

`FOLD_OVER` in the script is the limit. `--full` gives the old form, for example to search it:

```
python3 -I scripts/master-roadmap-inventory.py --full /tmp/roadmap-full.txt
```

## How a plan's state is read

`FEATURE_PLANS` in the script names the counted plans and the form of their row ids. The state comes from the column named
exactly `Status`. A table without that column may have the state in bold in front of the task, such as `**Done 2026-12-21**`;
otherwise the row has no mark and is listed as open.

| The cell starts with | Counted as |
|---|---|
| `[x]`, `Done`, `Passed` | done; partial when the cell also says open, pending, awaited or not yet |
| `[~]`, `Partial`, `Built` | partial. "Built" does not say that it was tested or that a person can use it |
| `[ ]`, `Planned`, `Todo`, `Open`, `Waiting`, `Next`, `Research`, `Blocked`, `Not started` | not started |
| anything else, or nothing | no mark, counted with the open rows |

Not counted, on purpose: decision rows; `KALI-PENTEST-BUNDLE-PLAN.md`, whose rows are counted in the native tools plan; and the
idea lists `BASALT-OPTIMIZATIONS-PLAN.md` and `LATENCY-IDEAS.md`, where an idea becomes a task only after its measurement.

## Security

The script reads files of this checkout only. Links that lead out of it are refused (CWE-22), text is never executed and
nothing is fetched. `--full` never replaces a file (CWE-73). The digest is SHA-256 (NIST SP 800-53 SI-7).

## Read by

The site build (`site/tools/lib/roadmap.mjs`: feature-plan rows and section totals), `scripts/script-sweep.py`, CI, and the
owner's list of open work, which reads the rows without a tick. All of them work unchanged with folded rows.

Tests: `python3 -I tests/test_master_roadmap_inventory.py`.
