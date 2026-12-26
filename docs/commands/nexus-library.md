# `nexus-library`

Search, preview, download and learn public books, papers and datasets, with each item's licence and the source's
terms; run automatic rules; query published public database servers read-only. Feature page:
[open library](../features/open-library.md). Crate `crates/nexus-library` (task `KNOW-22`).

```text
nexus-library [GLOBAL OPTIONS] <COMMAND> [ARGS]
```

**Privileges:** none. Run it as a normal user; it writes only inside the library folder (created 0700, files 0600 on
Unix). It never needs root.

Build: `cargo build -p nexus-library --release` (the binary needs the default `public-sql` feature).

## Global options

| Option | Argument | Default | What it does | Security note |
|---|---|---|---|---|
| `--root` | path | `$NEXUS_LIBRARY_DIR`, else `~/.nexus/library` | Library folder (files, records, ledger, Gutenberg catalogue cache) | Keep it private: it holds what you downloaded |
| `--system-proxy` | none | off | Use the system HTTPS proxy (`HTTPS_PROXY`) | The proxy sees which sources you search |
| `--ca-file` | path to PEM | none | Extra root CA for a TLS-inspecting proxy | Trust only a CA you control; never a downloaded one |
| `--gutenberg-mirror` | template | none | Project Gutenberg mirror link with `{id}` and `{file}`, HTTPS only | The mirror's host is added to Gutenberg's host list |
| `--non-commercial` | none | off | Says your use is non-commercial, so NC items may be taught | A statement about your use: make it only when true |
| `--accept-share-alike` | none | off | Says you accept share-alike duties, so SA/GPL/ODbL items may be taught and passed on | What you build from them must carry the same licence |
| `--json` | none | off | Print JSON instead of text | - |
| `-h, --help` / `-V, --version` | none | - | Help / version | - |

## Commands

| Command | Arguments and options | What it does |
|---|---|---|
| `sources` | none | Lists each source: access kind, pacing, whether automatic use is allowed, terms page and date checked; then the public SQL services |
| `search <SOURCE> <WORDS>...` | `--page N` (1), `--per-page N` (10, capped per source: Zenodo 25), `--lang CODE` (Gutenberg) | One paced search; each result shows its licence and what it allows |
| `preview <SOURCE> <ID>` | `--item FILE` (a saved result JSON, `-` for stdin, 4 MiB cap) | Fetches the source's own record of the item and its file list; with `--item` shows a saved result offline |
| `get <SOURCE> <ID>` | `--file NAME` (repeatable; default all listed files) | Fetches the source's record, checks the licence, downloads the files (robots.txt, 32 MiB cap, checksum). Without `--file`, a file the source refuses (robots.txt, HTTP 403/404, size, type) is skipped and listed as `NAME skipped: REASON`; a rate limit, timeout or checksum mismatch stops the download. Named files are strict |
| `learn <SOURCE> <ID>` | `--catdb FILE`, `--category PATH` (both required) | Teaches a downloaded item's text into a catdb file; the licence is checked again with the current switches |
| `auto <RULE.json>` | `--dry-run`; `--catdb FILE --category PATH` (together) | Runs one rule (64 KiB cap): search the rule's sources, plan, download; with `--catdb`, teach what was downloaded |
| `list` | none | Items in the library with licence, file count and categories taught |
| `forget <SOURCE> <ID>` | none | Removes the item's record and sweeps files no record uses |
| `sql` | `--service ID`, `--database NAME` (empty for none), `--query SQL`, `--server HOST:PORT` (default: the first listed), `--max-rows N` (100; capped by the service) | One read-only query to a published public server; prints CSV |

Source ids: `internet-archive`, `arxiv`, `huggingface-datasets`, `zenodo`, `github-repos`, `europe-pmc`,
`project-gutenberg`, `openalex` (needs a key: refused). SQL services: `ensembl-mysql`, `ucsc-genome-mysql`.

Item ids: Internet Archive identifier, arXiv id (`2406.12176` or with version), Hugging Face `owner/name`, Zenodo
record number, GitHub `owner/name`, Europe PMC `PMC…`, Gutenberg book number.

## Environment

| Variable | Use |
|---|---|
| `NEXUS_LIBRARY_DIR` | Default library folder |
| `HTTPS_PROXY` | Read only with `--system-proxy` |
| `NEXUS_DOCCONV_BIN` (and the other variables of the document converter) | PDF/EPUB conversion for `learn` ([nexus-docconv](nexus-docconv.md)) |

## Exit codes and output

`0` on success. `1` with `nexus-library: <code>` on stderr for any refusal or error; codes are listed in the
[feature page](../features/open-library.md#7-troubleshooting). `learn` exits 1 with `nothing_to_teach` after listing
why each file was skipped. Text output by default; `--json` prints the library's JSON shapes.

## Examples

Basic:

```sh
nexus-library sources
nexus-library search arxiv computer organization assembly --per-page 3
```

Common:

```sh
nexus-library get europe-pmc PMC13888820 --file PMC13888820.xml
nexus-library learn europe-pmc PMC13888820 --catdb ~/notes.catdb --category papers/biology
nexus-library --accept-share-alike learn github-repos jerrylzy/CS33 --catdb ~/notes.catdb --category code/assembly
```

Advanced:

```sh
nexus-library auto rule.json --dry-run
nexus-library auto rule.json --catdb ~/notes.catdb --category auto/assembly
nexus-library --gutenberg-mirror 'https://mirror.example.org/gutenberg/{id}/{file}' get project-gutenberg 1342
nexus-library sql --service ensembl-mysql --database ensembl_ontology_115 --query "SELECT name FROM ontology"
```

Dangerous options: none of the options turns a safety check off. `--ca-file` widens which TLS certificates are
trusted; use it only for your own proxy.
