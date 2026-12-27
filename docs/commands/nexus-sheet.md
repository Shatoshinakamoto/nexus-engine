# `nexus-sheet`

Checks, calculates and queries [`.nxs` sheets](../files/nxs-sheet-format.md), and fills Markdown reports from them.
Rows OMS-E1, OMS-E3.

```text
nexus-sheet lint   FILE [--json]
nexus-sheet print  FILE [--exact | --concise | --json]
nexus-sheet eval   [FILE] EXPR [--exact | --concise]
nexus-sheet render TEMPLATE [--now YYYY-MM-DD] [--out FILE | --check FILE]
```

Privileges: none. Reads one regular file you name (refused if it is not a regular file or is over 4 MiB); `render`
also reads the sheets that its template names, only from the template's own folder and below. Only `render --out`
writes a file. No network, no shell. Environment variables: none.

| Command / flag | What it does |
|---|---|
| `lint FILE` | Reads and calculates the file and prints every problem to stderr; prints no tables |
| `lint FILE --json` | The problems as JSON `{line, col, message, help}` on stdout |
| `print FILE` | Prints every sheet as a Markdown table of calculated values (`#ERROR` for a failed cell), then problems to stderr |
| `eval EXPR` | Calculates one formula on its own: `nexus-sheet eval '1/3 + 1/6'` |
| `eval FILE EXPR` | Calculates one formula against a file's constants and sheets: `nexus-sheet eval runs.nxs 'Runs.Rate.estimate()'` |
| `render TEMPLATE` | Fills every `{{ expression }}` of a Markdown template and prints the report ([template rules](../files/nxs-sheet-format.md#report-templates)) |
| `--exact` | Prints exact fractions (`1/2`) instead of rounded decimals |
| `--concise` | Prints uncertainty in brackets: `21.3(18) tok/s` instead of `21.3 ± 1.8 tok/s` |
| `print --json` | The whole book as `nxs-book-v1`: constants, columns with formulas and what they read, cells, problems |
| `--now YYYY-MM-DD` | The day that `Now` stands for. There is no default: a template that uses it needs the flag, so the same input always gives the same bytes |
| `--out FILE` | Writes the report to a file instead of stdout |
| `--check FILE` | Writes nothing; fails when FILE is not exactly what the template gives now (a stale report) |

`render` has no `--seed`: nothing in a sheet or a template is random.

Exit codes: `0` clean, `1` the sheet, formula or report has errors or `--check` found a difference, `2` usage or file
error. Output: stdout tables, one value, JSON or a report; stderr `file:line:col: error: message` lines with optional
`  help: ...` lines and a final `N error(s)`.

Since 2026-12-26: unit exponents outside -8 to 8 are refused instead of wrapping around, `0 ± u` can be multiplied, a name
defined twice is reported, and the work grows with the number of rows, not with its square.

## Examples

```sh
# Basic: check a file before committing it.
nexus-sheet lint crates/nexus-sheet/examples/bench.nxs

# Common: print the calculated tables.
nexus-sheet print crates/nexus-sheet/examples/bench.nxs --concise

# A unit-checked spot check against the file.
nexus-sheet eval crates/nexus-sheet/examples/bench.nxs '(Weights * Target / 1tok).to("GB/s")'
nexus-sheet eval '5GB + 3s'      # error: cannot add GB and s: they measure Data and Time

# Advanced: write a report, and later prove that it is still current.
nexus-sheet render docs/sheets/fit-predictor.md.in --out docs/reports/fit-predictor-measured.md
nexus-sheet render docs/sheets/fit-predictor.md.in --check docs/reports/fit-predictor-measured.md
```

## The agent loop

Agents that write `.nxs` files: write, `lint`, fix every error (read the `help:` lines), `print`, spot-check one
number with `eval`. The [`nexus` agent](../features/file-checkers.md) does the check by itself and cannot finish while
a sheet it wrote has a problem. Do not hand-edit `.expected` files or rendered reports; regenerate them
([`cli_golden.py`](cli-golden.md), `render --out`) and review the diff.
