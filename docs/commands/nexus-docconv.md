# `nexus-docconv` - convert office files, PDFs and e-books to Markdown (isolated)

Feature page: [`features/document-conversion.md`](../features/document-conversion.md). Plan row `NTI-45`.

## Purpose

Converts one document to Markdown in a sandboxed child process. Used by the runtime's document index and by people
directly. Runs as a normal user; it needs no privileges and should never be run as root (the sandbox only takes
rights away).

## Synopsis

```text
nexus-docconv FILE|- [-o OUT.md] [--format LABEL] [--timeout SECS]
nexus-docconv --formats | --version | --help
nexus-docconv --docconv-helper-v1 LABEL          (helper mode, started by NEXUS)
```

## Options

| Option | Argument | Default | Allowed values | What it does |
|---|---|---|---|---|
| `FILE` | path | required | a regular file up to 32 MiB | the document to convert; its extension picks the parser unless `--format` is given |
| `-` | - | - | - | read the document from stdin (needs `--format`) |
| `-o`, `--out` | path | stdout | a path that does not exist yet | write the Markdown to a new file; an existing file or link is never overwritten or followed |
| `--format` | label | from the extension | `doc docx docm odt pdf ppt pps pot pptx pptm ppsx ppsm rtf epub xlsx xlsm xlsb xls ods odp csv` (any case) | pick the parser explicitly |
| `--timeout` | seconds | 120 | 1..=600 | kill the conversion after this long |
| `--formats` | - | - | - | print the accepted labels |
| `--version` | - | - | - | print the version and converter id |
| `--help`, `-h` | - | - | - | print usage |
| `--docconv-helper-v1 LABEL` | label | - | one label | helper protocol mode (feature page section 2); exactly two arguments, anything else exits 64 |

Security notes on the options: none disables a control. `--format` only chooses among allow-listed parsers;
`--timeout` cannot go past the sandbox's 600 s CPU limit; `-o` uses create-new semantics (CWE-59, CWE-73).

## Environment

| Variable | Read by | Meaning |
|---|---|---|
| `NEXUS_DOCCONV_BIN` | the runtime (not this program) | absolute path of the helper; relative values are ignored |

The helper itself runs with an empty environment.

## Output and exit codes

Markdown on stdout (or the `-o` file); one summary line on stderr (`converted docx (... bytes in, ... bytes
Markdown, anydoc-0.2.5, sha256 ...)`), or `refused: <code>` (codes in the feature page, section 7).

| Code | Meaning |
|---|---|
| 0 | converted |
| 2 | refused (unsupported format, damaged, encrypted, scanned pages, a safety limit, platform without the sandbox) |
| 3 | could not read the input or write the output (including "output file already exists") |
| 64 | wrong arguments |

## Examples

```sh
# Basic
nexus-docconv minutes.docx > minutes.md

# Common: a spreadsheet to a new Markdown file
nexus-docconv budget.xlsx -o budget.md

# Advanced: from a pipe, explicit format, short timeout, then teach the result to a category database
curl -s https://example.org/handbook.pdf | nexus-docconv - --format pdf --timeout 30 > handbook.md
```

## Build

```sh
cargo build --release -p nexus-runtime --features docconv --bin nexus-docconv
```
