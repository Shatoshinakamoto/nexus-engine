# `scripts/dbrt_store_bench.py`

Benchmark of database engines as the store behind a `.dbrt` / nexus-catdb category database. It measures latency,
memory, disk and retrieval quality on real data (20 Newsgroups), with and without category routing. Results and the
decision they support: [research/dbrt-store-benchmark.md](../research/dbrt-store-benchmark.md). Plan:
[roadmap/DBRT-ARCHITECTURE-PLAN.md](../roadmap/DBRT-ARCHITECTURE-PLAN.md).

This is a development benchmark. It is not shipped, and no product code reads its output.

**Privileges:** an ordinary user for every engine except `postgres-pgvector`. That engine uses `runuser` to start a
throw-away PostgreSQL cluster as the unprivileged `postgres` OS user, so it needs root (or that user) on a test
machine. The cluster listens on a Unix socket only, never TCP. The benchmark client connects as a non-superuser role
that owns only the `bench` database. Run it in a container or VM, not on a shared server.

**Synopsis**

```
python3 scripts/dbrt_store_bench.py prepare [--scale N] --work DIR [--cache DIR]
python3 scripts/dbrt_store_bench.py all [--engines a,b,...] --work DIR
python3 scripts/dbrt_store_bench.py engine NAME --work DIR
python3 scripts/dbrt_store_bench.py report --work DIR
```

## Commands

| Command | What it does |
|---|---|
| `prepare` | Downloads the 20 Newsgroups archive once (SHA-256 pinned, fails closed), cuts training posts into ~120-word passages labelled `category/sub-category/leaf`, builds 128-d LSA vectors, a naive-Bayes router, the calibrated gate, and the query sets. Writes `DIR/data/` |
| `all` | For each engine: build its store in a fresh process, then open it cold in another fresh process and run every query set in modes `full`, `route1`, `route2`, `gated`. Writes `DIR/results/<engine>.json` and prints the table |
| `engine NAME` | The same for one engine |
| `report` | Prints the Markdown table from `DIR/results/*.json` |
| `_build`, `_query` | Internal: the per-process phases that `all` and `engine` call |

## Flags

| Flag | Type | Default | Allowed | Meaning |
|---|---|---|---|---|
| `--work` | path | required | any writable dir | Work directory (created 0700): data, stores, results |
| `--cache` | path | `~/.cache/dbrt` | dir | Where the dataset archive is kept (shared with arena-nexus-engine `dbrt`) |
| `--scale` | int | 1 | 1..64 | `prepare` only. Adds N-1 near-duplicate copies of the corpus (30% of words dropped per copy). Use it to measure cost at scale. Quality is only meaningful at 1 |
| `--engines` | list | all | engine names | `all` only: a comma-separated subset; unknown names are refused |

Engines: `sqlite-fts5`, `sqlite-fts5-partitioned`, `sqlite-vec`, `duckdb`, `rocksdb`, `lmdb`, `mmap-extents`,
`tantivy`, `lancedb`, `postgres-pgvector`.

## Security notes

* The dataset archive is untrusted. Its SHA-256 is checked, members are read in memory (never extracted), and
  only regular files under 2 MiB are read, at most 40,000 of them (CWE-22, CWE-59, CWE-400).
* All SQL is parameterized. The only identifiers formatted into SQL are fixed names that pass an allow-list
  (CWE-89). LanceDB filters use leaf names from the fixed taxonomy, never query text.
* `pickle` is used only for the script's own stats/index files inside the 0700 work directory. Never point
  `--work` at a directory other people can write to (CWE-502).
* `duckdb` runs `INSTALL fts`, which downloads a signed extension from DuckDB's extension repository.
* `postgres-pgvector` uses the OS pgvector package. The cloud run used pgvector 0.6.0, which is affected by
  CVE-2026-3172 (buffer overflow in parallel HNSW index builds, CVSS 3.1 8.1). Acceptable for a local, single-user,
  socket-only throw-away cluster; never for a shared server. See `docs/SECURITY-LOG.md`.

## Environment variables

None read. The output is JSON per engine plus a Markdown table on stdout. Exit code 0 means the script ran. A failing
engine is recorded as `"error"` in its JSON, and the other engines still run.

## Examples

```bash
python3 -m venv /tmp/dbbench-venv
/tmp/dbbench-venv/bin/pip install duckdb rocksdict lmdb lancedb pyarrow tantivy sqlite-vec "psycopg[binary]" \
    psutil numpy scipy scikit-learn
# basic: one engine
/tmp/dbbench-venv/bin/python scripts/dbrt_store_bench.py prepare --work /tmp/dbbench
/tmp/dbbench-venv/bin/python scripts/dbrt_store_bench.py engine tantivy --work /tmp/dbbench
# common: every engine
/tmp/dbbench-venv/bin/python scripts/dbrt_store_bench.py all --work /tmp/dbbench
# advanced: cost at 8x scale, embedded engines only
/tmp/dbbench-venv/bin/python scripts/dbrt_store_bench.py prepare --scale 8 --work /tmp/dbbench-x8
/tmp/dbbench-venv/bin/python scripts/dbrt_store_bench.py all --work /tmp/dbbench-x8 \
    --engines sqlite-fts5,sqlite-fts5-partitioned,sqlite-vec,tantivy,lmdb,rocksdb,mmap-extents,lancedb,duckdb
```
