# `.nxs` sheet format

Plain-text sheets for measured numbers: named sheets, typed columns with units, one formula per column, exact
arithmetic and uncertainty. Read by `crates/nexus-sheet` (`nexus-sheet lint | print | eval`). Row OMS-E1 / OMS-X1 of
[the omasheet concepts plan](../roadmap/OMASHEET-CONCEPTS-PLAN.md). This is the one spec other repos link to.

Ideas studied from [omasheet](https://github.com/librasteve/omasheet) (MIT); the syntax and code here are our own.

## A whole file

```text
// Decode speed, five runs.
const Target = 20tok/s

sheet Runs

Seconds : Number s
Tokens  : Number tok
Rate    : Number tok/s

| Machine | Tokens | Seconds | Rate | Beats | Total |
| ------- | ------ | ------- | ---- | ----- | ----- |
| laptop  | 256    | 13.9    | *    | *     | *     |
| desktop | 256    | 9.8     | *    | *     | *     |

Rate  := Tokens / Seconds
Beats := Rate >= Target
Total := prev(Total, 0s) + Seconds

sheet Summary

| Label     | Value                  |
| --------- | ---------------------- |
| Mean rate | = Runs.Rate.estimate() |
```

## Lines

| Line | Meaning |
|---|---|
| `// text` or `# text` | Comment |
| `const Name = formula` | A constant; may use other constants |
| `sheet Name` | Starts a sheet (letters, digits, `_`; at most 64 sheets) |
| `Col : Number [unit]`, `Col : Text`, `Col : Bool` | Declares a column's type and, for numbers, its unit. A bare number in a cell takes the unit; a calculated value is checked against it and shown in it |
| `\| A \| B \|` then `\| - \| - \|` then rows | The table. Header cells are column names. At most 256 columns, 100,000 rows |
| `Col := formula` | Column formula, applied on every row. Its cells must be `*` (or empty) |
| a cell `= formula` | A formula for that one cell |

Cells: empty, `true` / `false`, a number with an optional unit (`57`, `57 ms`, `1.5GB`, `10.5(3)`), or text.
`\|` writes a pipe inside a cell.

## Numbers

- Every number is an **exact fraction**: `0.1 + 0.2 == 0.3` is true and `1/3 + 1/6` is exactly `1/2`
  (`--exact` prints fractions). Numerators and denominators over 4,096 bits are refused rather than grown.
- **Units** are written straight after the number: `250ms`, `4.1GB`, `20tok/s`, `5%`. Known atoms:
  `ns us µs ms s min h d`, `bit B kB KB MB GB TB KiB MiB GiB TiB`, `tok ktok Mtok`, `%`; combine with `/`, `*`
  and `^n` (`GB/s`, `B*s^-1`). Adding, subtracting or comparing different dimensions is an error that names both.
  Values are stored in base units; the unit is only how they are shown ("value is not format").
- **Uncertainty**: `a ± b` (or `a +/- b`) or concise `10.5(3)` (= 10.5 ± 0.3). It propagates to first order for
  independent operands (quadrature for `+ -`, relative quadrature for `* /`, `|n|·u/|x|` for powers) and prints as
  `21.3 ± 1.8 tok/s`, rounded to the uncertainty's second significant digit. `±` binds tighter than every other
  operator.

## Formulas

Operators, lowest first: `or`, `and`, `not`, comparisons (`== != < <= > >=`), `+ -`, `* /`, unary `-`, `^`
(whole exponents -16..16), `±`. Names: a column of the current sheet means its value on the current row; otherwise
a constant. `Sheet.Col` is a whole column of any sheet.

| Form | Result |
|---|---|
| `Col.sum()`, `.mean()`, `.min()`, `.max()`, `.count()`, `.trues()` | Aggregates over a column (empty cells skipped) |
| `Col.estimate()` | Mean with its standard error as the uncertainty |
| `Col.stdev()`, `Col.stderr()` | Spread (needs two or more values) |
| `Col[i]`, `Col[-1]` | One row (negative counts from the end) |
| `prev(Col, default)` | `Col` on the row above; `default` on the first row. The only way a column may read itself |
| `if(cond, a, b)`, `abs(x)`, `round(x, places)`, `min(a, b, ...)`, `max(a, b, ...)` | As named; `round` works in the display unit |
| `x.to('unit')` or `to(x, 'unit')` | Show `x` in another unit of the same dimension |

A loop between columns or constants is reported with its path, `circular reference: S.A -> S.B -> S.A`.

## Report templates

`nexus-sheet render` fills a Markdown file (by habit `NAME.md.in`). Rules:

| Text in the template | Result |
|---|---|
| `<!-- nxs: runs.nxs -->` | Names a sheet file this template uses (plain relative path); the line itself is not printed |
| `<!-- page: ../features/page.md -->` | Where the finished page lives; a test in `crates/nexus-sheet/tests/reports.rs` compares the two |
| `{{ formula }}` | The calculated value: a constant (`{{ Bandwidth }}`) or any formula (`{{ Runs.Rate.estimate() }}`) |
| `{{ table Runs }}` | The whole sheet `Runs` as a calculated table |
| `{{ Now }}` | The day given with `--now`; without the flag it is an error |

A value that cannot be calculated stops the report (exit code 1): a page is never written with a hole in it. At most
2,000 places and 16 sheets per template; sheets are read only from the template's folder and below (CWE-22).

## Tables written by programs

`nexus-bench sheet` and `history_test.py run` write sheets with text from outside (model names, command lines). Such a
cell never becomes a formula: a leading `=` or `*` gets an apostrophe in front, `|` and `\\` are escaped and control
characters become spaces (`nexus_sheet::edit::cell_text`, CWE-94, CWE-116).

## Diagnostics

Every problem in a file is reported in one pass as `file:line:col: error: message`, often with a `help:` line that
says what to write instead. A failed cell prints `#ERROR`; its reason is in the diagnostics. Errors copied from a
cell that a formula reads are reported once, at the source.

## Limits (security)

| Limit | Value | Why |
|---|---|---|
| File size | 4 MiB | CWE-400 |
| Sheets / columns / rows | 64 / 256 / 100,000 | CWE-400 |
| Formula length / nesting | 4,096 bytes / 64 | CWE-400, CWE-674 |
| Reference chain | 256 | CWE-674 |
| Big numbers | 4,096 bits; exponents -16..16; literal exponents -300..300; 400 digits | CWE-400 |
| Unit text / unit exponent | 64 bytes / ±4 | CWE-400, CWE-1284 |

Formulas are parsed into data by our own parser and never executed as code (CWE-94/95). Text written into printed
Markdown tables has `|`, `\` and newlines escaped (CWE-116).
