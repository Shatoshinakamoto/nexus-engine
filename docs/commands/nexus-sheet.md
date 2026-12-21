# `nexus-sheet`

Checks, calculates and queries [`.nxs` sheets](../files/nxs-sheet-format.md). Row OMS-E1.

```text
nexus-sheet lint  FILE
nexus-sheet print FILE [--exact]
nexus-sheet eval  [FILE] EXPR [--exact]
```

Privileges: none. Reads one regular file you name (refused if it is not a regular file or is over 4 MiB); no
network, no writes, no shell. Environment variables: none.

| Command / flag | What it does |
|---|---|
| `lint FILE` | Reads and calculates the file and prints every problem to stderr; prints no tables |
| `print FILE` | Prints every sheet as a Markdown table of calculated values (`#ERROR` for a failed cell), then problems to stderr |
| `eval EXPR` | Calculates one formula on its own: `nexus-sheet eval '1/3 + 1/6'` |
| `eval FILE EXPR` | Calculates one formula against a file's constants and sheets: `nexus-sheet eval runs.nxs 'Runs.Rate.estimate()'` |
| `--exact` | Prints exact fractions (`1/2`) instead of rounded decimals |

Exit codes: `0` clean, `1` the sheet or formula has errors, `2` usage or file error.
Output: stdout Markdown tables or one value; stderr `file:line:col: error: message` lines with optional
`  help: ...` lines and a final `N error(s)`.

## Examples

```sh
# Basic: check a file before committing it.
nexus-sheet lint crates/nexus-sheet/examples/bench.nxs

# Common: print the calculated tables (golden file for the example).
nexus-sheet print crates/nexus-sheet/examples/bench.nxs > crates/nexus-sheet/examples/bench.expected

# Advanced: a unit-checked spot check against the file.
nexus-sheet eval crates/nexus-sheet/examples/bench.nxs '(Weights * Target / 1tok).to("GB/s")'
nexus-sheet eval '5GB + 3s'      # error: cannot add GB and s: they measure Data and Time
```

## The agent loop

Agents that write `.nxs` files: write, `lint`, fix every error (read the `help:` lines), `print`, spot-check one
number with `eval`. Do not call a file working until `print` runs clean. Do not hand-edit `.expected` files;
regenerate them with `print` and review the diff.
