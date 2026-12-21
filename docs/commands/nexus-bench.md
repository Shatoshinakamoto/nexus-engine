# `nexus-bench`

> Feature: [network-benchmark-scoring](../features/network-benchmark-scoring.md). Formats:
> [bench-record-formats](../files/bench-record-formats.md). Security: CWE-347 (signatures), CWE-400 (caps),
> CWE-732 (owner-only key), NIST SI-7 / SC-12.

Lists the benchmark registry and weight profiles, signs and verifies benchmark result and import records, scores
a folder of records, and prints citations. Runs as a normal user; it needs no privileges and makes no network
connections.

```
nexus-bench registry [--axis AXIS] [--signature SIG]
nexus-bench profiles
nexus-bench sign-result FILE --key-dir DIR --out FILE [--pq]
nexus-bench sign-import FILE --key-dir DIR --out FILE [--pq]
nexus-bench verify FILE|DIR... [--require-pq]
nexus-bench score FILE|DIR... [--model KEY] [--view all|network] [--rounds N] [--require-pq]
nexus-bench cite FILE [--require-pq]
nexus-bench import epoch|lmarena|huggingface DIR --key-dir DIR --out-dir DIR [--retrieved-at TIME] [--pq]
```

## Options

| Option | Argument | Default | Used by | What it does |
|---|---|---|---|---|
| `--axis` | axis name | all | `registry` | Only benchmarks on this axis (`coding`, `math`, `perception`, ...) |
| `--signature` | model type | all | `registry` | Only benchmarks that score this type (`t2t`, `it2t`, `t2i`, ...) |
| `--key-dir` | folder | required | `sign-*` | Holds `bench-ed25519.pk8` (created owner-only on first use) and, with `--pq`, `mldsa65.pk8` beside it |
| `--out` | file | required | `sign-*` | Where the signed record is written; never overwrites an existing file |
| `--pq` | switch | off | `sign-*` | Adds an ML-DSA-65 signature (hybrid, FIPS 204) |
| `--require-pq` | switch | off (or `NEXUS_REQUIRE_PQ`) | `verify`, `score`, `cite` | Refuse records without the ML-DSA-65 signature |
| `--model` | model key | all | `score` | Score only this model (artefact CID, or `id:<vendor id>` for closed models) |
| `--view` | `all` \| `network` | `all` | `score` | `network` counts only network runs (N1/N2) |
| `--out-dir` | folder | required | `import` | Where signed import records go, one file per record, named `<source>--<benchmark>--<content hash>.json`; existing files are kept |
| `--retrieved-at` | `YYYY-MM-DDTHH:MM:SSZ` | now (UTC) | `import` | Retrieval time written into every citation |
| `--rounds` | 0..2000 | 200 | `score` | Bootstrap rounds for the 95 % interval; 0 = no interval |

`sign-*` reads an unsigned record (any JSON layout); an empty `created_at` is set to the current UTC time.
`import` reads a folder made by `scripts/research/nbs_fetch_sources.py` (`epoch/` = unzipped Epoch AI data,
`lmarena/` = `<config>__latest__<offset>.json` pages, `huggingface/` = `<owner>__<name>.json` per repo) and prints `written`, `already_present` and the `skipped`
reasons (`benchmark_not_mapped`, `duplicate_row`, `no_model`, `no_score`, `value_out_of_range`, ...). It makes no
network connections.
Folders are read one level deep (`*.json`, sorted), at most 20,000 files, each at most 512 KiB; links are refused.

## Environment

- `NEXUS_REQUIRE_PQ`: `1`/`true`/`yes`/`on` = require ML-DSA-65; unset/`0`/`false`/`no`/`off` = off; any other value
  counts as on (fail closed).

## Output and exit codes

JSON on stdout (`score` prints `reports`, `notes` and `refused`; `cite` prints one line). Errors are fixed codes on
stderr (`error: bad_signature`). Exit 0 = ok, 1 = refused or failed (including any bad file in `verify`), 2 = usage.

## Security notes

- Keep `--key-dir` private; anyone with the key can sign results in your name. The tool refuses a key file that
  others can read.
- `score` never counts I3 claims or records that fail verification; refused files are listed with their error.
- `--require-pq` is recommended once all providers sign with `--pq`.

## Examples

```bash
# Basic: what does the registry hold for coding?
nexus-bench registry --axis coding
# Common: sign a provider run and score a folder
nexus-bench sign-result run.json --key-dir ~/.config/nexus/bench --out records/run-1.json --pq
nexus-bench score records/
# Advanced: one model, network-verified view, more bootstrap rounds, PQ required
NEXUS_REQUIRE_PQ=1 nexus-bench score records/ --model bafkrei... --view network --rounds 1000
```
