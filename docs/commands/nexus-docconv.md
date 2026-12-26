# `nexus-docconv` - convert office files, PDFs, e-books, web pages and JSON to Markdown

Feature page: [`features/document-conversion.md`](../features/document-conversion.md). Plan rows `NTI-45`, `NTI-1`,
`NTI-104` (OCR), `NTI-105` (front matter).

## Purpose

Converts one document to Markdown. Office files, PDFs and e-books are parsed in a sandboxed child process; HTML,
XHTML and JSON (`NTI-1`) are converted by NEXUS's own bounded converter in this process, on every platform (feature
page section 9). The sandbox exists on Linux x86_64 (seccomp) and on Windows (AppContainer and Job Object); on other
systems office files, PDFs and e-books are refused with `docconv-unavailable:platform`, while HTML, XHTML and JSON
still work. Used by the runtime's document index and by people directly. Runs as a normal user; it needs no
privileges and should never be run as root (the sandbox only takes rights away).

## Synopsis

```text
nexus-docconv FILE|- [-o OUT.md] [--format LABEL] [--timeout SECS] [--front-matter MODEL [--fm-endpoint URL]]
nexus-docconv --formats | --version | --help
nexus-docconv --docconv-helper-v1 LABEL          (helper mode, started by NEXUS)
```

## Options

| Option | Argument | Default | Allowed values | What it does |
|---|---|---|---|---|
| `FILE` | path | required | a regular file up to 32 MiB | the document to convert; its extension picks the parser unless `--format` is given |
| `-` | - | - | - | read the document from stdin (needs `--format`) |
| `-o`, `--out` | path | stdout | a path that does not exist yet | write the Markdown to a new file; an existing file or link is never overwritten or followed |
| `--format` | label | from the extension | `doc docx docm odt pdf ppt pps pot pptx pptm ppsx ppsm rtf epub xlsx xlsm xlsb xls ods odp csv` (helper) and `html htm xhtml json` (native), any case | pick the parser explicitly |
| `--timeout` | seconds | 120 | 1..=600 | kill the conversion after this long (helper formats; the native converter is bounded by its input and output caps instead) |
| `--front-matter` | model id | off | `[A-Za-z0-9._:-]{1,128}`, as the runtime lists it | `NTI-105`: ask this LOCAL model for title, authors, date, type, organisation and language, keep only values the document itself supports, and put them first as YAML front matter (feature page section 11) |
| `--fm-endpoint` | URL | `http://127.0.0.1:11436` | `http`/`https` URL whose host is loopback (`127.0.0.0/8`, `::1`, `localhost`), no user info | the NEXUS runtime that serves `--front-matter`; anything else exits 64 |
| `--formats` | - | - | - | print the accepted labels: helper formats first, then the native ones |
| `--version` | - | - | - | print the version and converter id |
| `--help`, `-h` | - | - | - | print usage |
| `--docconv-helper-v1 LABEL` | label | - | one label | helper protocol mode (feature page section 2); exactly two arguments, anything else exits 64 |

Security notes on the options: none disables a control. `--front-matter` sends the converted text to a model on
THIS machine only (`--fm-endpoint` must be loopback, proxy variables are ignored and redirects are not followed, NIST SC-7); the model's values are data, checked and grounded
before they are written (OWASP LLM05/LLM09). `--format` only chooses among allow-listed parsers;
`--timeout` cannot go past the sandbox's 600 s CPU limit; `-o` uses create-new semantics (CWE-59, CWE-73).

## Environment

| Variable | Read by | Meaning |
|---|---|---|
| `NEXUS_DOCCONV_BIN` | the runtime (not this program) | absolute path of the helper; relative values are ignored |
| `NEXUS_DOCCONV_OCR` | this program and the runtime | `off`, `0` or `false` turns the scanned-PDF OCR fallback off (default: on when Tesseract is found; `NTI-104`) |
| `NEXUS_TESSERACT_BIN` | this program and the runtime | absolute path of `tesseract` (a regular file); default `/usr/bin/tesseract` then `/usr/local/bin/tesseract`; `PATH` is never searched |
| `NEXUS_DOCCONV_OCR_LANG` | this program and the runtime | Tesseract language(s), `[a-z_]{3,16}` joined by `+`, at most 4 (default `eng`); an invalid value turns OCR off |

On Windows this program prepares the sandbox in a folder of the temporary folder (`TEMP`, `TMP`). A program that starts
it with a cleared environment must set these two names, or Windows names its own folder, where a normal user cannot
write (`docconv-unavailable:spawn`). `nexus-catdb` and `nexus-sitelearn` give it a new folder for every document and
remove that folder afterwards.

The helper itself runs with an empty environment (on Windows it gets `SystemRoot` and fixed names that point at the
folder of its run); Tesseract runs with only `OMP_THREAD_LIMIT=1`, jailed (see the
feature page, section 10). Pages read by OCR are marked `<!-- page N: OCR (tesseract) -->` and the summary line names
the converter `anydoc-0.2.5-nexus-1-ocr-tesseract`.

## Output and exit codes

Markdown on stdout (or the `-o` file); one summary line on stderr (`converted docx (... bytes in, ... bytes
Markdown, anydoc-0.2.5, sha256 ...)`; the converter is `nexus-html-1` or `nexus-json-1` for native formats), or
`refused: <code>` (codes in the feature page, sections 7 and 9.7).

| Code | Meaning |
|---|---|
| 0 | converted |
| 2 | refused (unsupported format, damaged, encrypted, scanned pages, a safety limit, platform without the sandbox), or `--front-matter` failed (`front-matter-model-unreachable`, `front-matter-model-status:N`, `front-matter-answer-too-large`, ...): nothing is written, so a document never silently loses its front matter |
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

# NTI-104: a scanned PDF in English and German (needs tesseract-ocr and tesseract-ocr-deu)
NEXUS_DOCCONV_OCR_LANG=eng+deu nexus-docconv scanned-contract.pdf -o contract.md

# NTI-105: grounded front matter from a local model on the runtime (opt-in)
nexus-docconv minutes.docx --front-matter qwen2.5-7b-instruct-q4_k_m -o minutes.md
nexus-docconv report.pdf --front-matter qwen2.5-7b-instruct-q4_k_m --fm-endpoint http://127.0.0.1:11561

# NTI-1: a saved web page and a JSON export (no helper process; hidden page text is left out)
nexus-docconv saved-page.html -o page.md
cat export.json | nexus-docconv - --format json
```

## Build

```sh
cargo build --release -p nexus-runtime --features docconv --bin nexus-docconv
```
