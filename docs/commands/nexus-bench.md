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
nexus-bench block FILE|DIR... --model KEY [--compare N] [--view all|network] [--rounds N]
                  [--readme FILE --out FILE] [--require-pq]
nexus-bench import epoch|lmarena|huggingface DIR --key-dir DIR --out-dir DIR [--retrieved-at TIME] [--pq]
nexus-bench pack build SPEC --items FILE --out-dir DIR --key-dir DIR [--sealed-permille N] [--pq]
nexus-bench pack verify DIR [--require-pq]
```

## Options

| Option | Argument | Default | Used by | What it does |
|---|---|---|---|---|
| `--axis` | axis name | all | `registry` | Only benchmarks on this axis (`coding`, `math`, `perception`, ...) |
| `--signature` | model type | all | `registry` | Only benchmarks that score this type (`t2t`, `it2t`, `t2i`, ...) |
| `--key-dir` | folder | required | `sign-*`, `import`, `pack build` | Holds `bench-ed25519.pk8` (created owner-only on first use) and, with `--pq`, `mldsa65.pk8` beside it |
| `--out` | file | required | `sign-*`, `block` with `--readme` | Where the signed record / filled README is written; never overwrites an existing file |
| `--pq` | switch | off | `sign-*`, `import`, `pack build` | Adds an ML-DSA-65 signature (hybrid, FIPS 204) |
| `--require-pq` | switch | off (or `NEXUS_REQUIRE_PQ`) | `verify`, `score`, `cite`, `block`, `pack verify` | Refuse records without the ML-DSA-65 signature |
| `--model` | model key | all (`score`), required (`block`) | `score`, `block` | Score only this model / render its block (artefact CID, `name:<name key>` or `id:<vendor id>`; `score` prints the keys) |
| `--compare` | 0..N | 3 | `block` | How many other models with the closest score on the model's strongest type go in the comparison table |
| `--readme` | file | none | `block` | A Markdown description holding exactly one `<!-- nexus-bench:start -->` ... `<!-- nexus-bench:end -->` pair; the block replaces the text between them, everything else is kept byte for byte |
| `--view` | `all` \| `network` | `all` | `score`, `block` | `network` counts only network runs (N1/N2) |
| `--out-dir` | folder | required | `import`, `pack build` | Where signed import records go, one file per record, named `<source>--<benchmark>--<content hash>.json`; existing files are kept |
| `--retrieved-at` | `YYYY-MM-DDTHH:MM:SSZ` | now (UTC) | `import` | Retrieval time written into every citation |
| `--items` | file | required | `pack build` | Items JSONL (one object per line with a unique string `id`); a plain file, links refused |
| `--sealed-permille` | 0..500 | 0 | `pack build` | Hold out about N/1000 of the items as the sealed share (`sealed.jsonl`, owner-only); refused for pointer-only licences |
| `--rounds` | 0..2000 | 200 | `score`, `block` | Bootstrap rounds for the 95 % interval; 0 = no interval |

`sign-*` reads an unsigned record (any JSON layout); an empty `created_at` is set to the current UTC time.
`import` reads a folder made by `scripts/research/nbs_fetch_sources.py` (`epoch/` = unzipped Epoch AI data,
`lmarena/` = `<config>__latest__<offset>.json` pages, `huggingface/` = `<owner>__<name>.json` per repo) and prints `written`, `already_present` and the `skipped`
reasons (`benchmark_not_mapped`, `duplicate_row`, `no_model`, `no_score`, `value_out_of_range`, ...). It makes no
network connections.
`pack build` reads a pack spec (benchmark, version, title, dataset, harness, scorer; see
[bench-record-formats](../files/bench-record-formats.md)), applies the licence gate before copying anything, writes
the new folder `--out-dir` (it must not exist; on any error everything written is removed) with `pack.json`,
`items.jsonl` (redistributable licences only) and `sealed.jsonl` (when asked), and prints the manifest's `items` and
`sealed`. `pack verify` checks the signature, the registry and licence rules, then re-reads `items.jsonl` and
`sealed.jsonl` against their counts, SHA-256 and CID. Pack errors: `licence_not_allowed`, `licence_forbids_packing`,
`harness_licence_not_allowed`, `harness_mismatch`, `version_mismatch`, `import_only_benchmark`, `duplicate_item_id`,
`bad_item_id`, `item_not_object`, `line_too_long`, `not_normalised`, `items_digest_mismatch`, `items_cid_mismatch`,
`items_missing`, `items_not_allowed`, `sealed_digest_mismatch`.
Folders are read one level deep (`*.json`, sorted), at most 20,000 files, each at most 512 KiB; links are refused.

## Environment

- `NEXUS_REQUIRE_PQ`: `1`/`true`/`yes`/`on` = require ML-DSA-65; unset/`0`/`false`/`no`/`off` = off; any other value
  counts as on (fail closed).

## Output and exit codes

JSON on stdout (`score` prints `reports`, `notes` and `refused`; `cite` prints one line; `block` prints Markdown, or
`{"written": FILE}` with `--readme`). `block` errors: `model_not_found`, `no_markers`, `bad_markers` (more than one
pair, or end before start), `out_exists_or_unwritable`. Errors are fixed codes on
stderr (`error: bad_signature`). Exit 0 = ok, 1 = refused or failed (including any bad file in `verify`), 2 = usage.

## Security notes

- Keep `--key-dir` private; anyone with the key can sign results in your name. The tool refuses a key file that
  others can read.
- `score` never counts I3 claims or records that fail verification; refused files are listed with their error.
- `--require-pq` is recommended once all providers sign with `--pq`.
- `pack build`: keep `sealed.jsonl` private and hand it only to the sealed vault; publishing it ends its use as a
  held-out set. Never add a licence to `pack-licences-v1.json` without reading it.
- `block` escapes every text that comes from a record (model names, citations, titles) for Markdown and HTML, and
  writes links only as `https` autolinks, so a hostile record cannot inject HTML, images or script into a model
  page (CWE-79). Imported numbers are always labelled `Imported` and footnoted to their source.

## Examples

```bash
# Basic: what does the registry hold for coding?
nexus-bench registry --axis coding
# Common: sign a provider run and score a folder
nexus-bench sign-result run.json --key-dir ~/.config/nexus/bench --out records/run-1.json --pq
nexus-bench score records/
# Advanced: one model, network-verified view, more bootstrap rounds, PQ required
NEXUS_REQUIRE_PQ=1 nexus-bench score records/ --model bafkrei... --view network --rounds 1000
# Markdown block for a model page (NBS-25), printed or filled into a README copy
nexus-bench block records/ --model name:claude35sonnet20241022 --compare 3
nexus-bench block records/ --model name:claude35sonnet20241022 --readme README.md --out README.new.md
# Benchmark pack with a 10 % sealed share, then verify it
nexus-bench pack build ifeval-spec.json --items ifeval.jsonl --out-dir packs/ifeval --key-dir ~/.config/nexus/bench --sealed-permille 100 --pq
nexus-bench pack verify packs/ifeval --require-pq
```
