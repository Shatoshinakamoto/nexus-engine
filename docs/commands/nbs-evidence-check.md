# `nbs_evidence_check.sh`: evidence lines from signed benchmark results (NBS-48)

`scripts/real/nbs_evidence_check.sh` checks `nexus-bench evidence` and `nexus-bench evidence-check` (see
[nexus-bench](nexus-bench.md), "Evidence lines for records kept elsewhere") with the built binaries. It signs
results with throwaway keys and expects:

1. every case of the shared vector file `crates/nexus-bench/tests/data/evidence-vectors.json` comes out of the
   real binary byte for byte, also with a model file; several records in one call give one line each in the order
   given, and a folder stands for its `.json` files in name order;
2. the reference reader accepts the good lines (also with blank lines, Windows line endings and a field it does not
   know) and refuses every refused line of the vector file with exactly the stated code and the line number; an
   empty file is refused; 100,000 lines are read and one more is refused;
3. for a fresh record, every field of the line equals a value worked out in the script without the binary: the
   record's SHA-256 (Python's `hashlib`), its id (a raw content id built by hand), the signer, the time in
   milliseconds, and the settings hash as [bench-record-formats](../files/bench-record-formats.md) states it. The
   same settings from another signer give the same settings hash, another seed gives another one, and a word error
   rate is marked `lower`;
4. with a 700,000-byte model file (more than one chunk, so its content id is a tree id that `nexus-share cid`
   works out) the line carries the file's plain SHA-256; a file that differs in one bit, and a record about another
   model in the same call, stop the call with `model_mismatch`; a link, a folder and a missing file are not hashed;
5. what does not verify gets no line and stops the whole call with nothing printed: a value changed after signing,
   one changed letter in the model's name (`bad_signature`), a pretty-printed record (`not_canonical`), a record
   without a signature (`unsigned`), a text file (`bad_json`), an unknown benchmark, another benchmark version, a
   time that is no real date (`bad_time`), a host card and a signed import of a published number (valid records of
   another kind: `bad_json`), a link given as the record, and with `--require-pq` a record without the
   post-quantum half (`pq_required`; one signed with `--pq` passes). A refused record stops the call before the
   model file is opened;
6. 1,000 files in one call pass and 1,001 are refused; a missing argument is a usage error (exit 2); an option the
   command does not take (`--requir-pq`, `--model`, `--now`), or `--model-file` given twice, stops it with exit 2
   and no output; a file name that holds a terminal escape sequence comes back escaped.

| Variable | Required | Meaning |
|---|---|---|
| `NEXUS_BENCH_BIN` | no | built `nexus-bench`; built with cargo when unset |
| `NEXUS_SHARE_BIN` | no | built `nexus-share` (gives the content id of the model file); built with cargo when unset |
| `CARGO_TARGET_DIR` | no | where cargo puts the builds when a binary variable is unset (default `target`) |

The script takes no flags. Privileges: an ordinary user. No network, no GPU, no model. Everything is written to a
temporary folder that is removed on exit; the keys are throwaway. It runs for about ten seconds. Exit code 0 and a
last line `PASS: nbs_evidence_check`: pass; anything else: the Python assertion names the failed check.

```bash
bash scripts/real/nbs_evidence_check.sh
NEXUS_BENCH_BIN=target/debug/nexus-bench NEXUS_SHARE_BIN=target/debug/nexus-share bash scripts/real/nbs_evidence_check.sh
CARGO_TARGET_DIR=/tmp/nbs-target bash scripts/real/nbs_evidence_check.sh
```

The vector file is rewritten only by the crate's own test, after an intended change to the writer:
`NBS_WRITE_EVIDENCE_VECTORS=1 cargo test -p nexus-bench --test evidence_vectors`. Review the diff before committing
it, and tell the readers of the format first (nexus-database reads these lines for model lineage).

Security: the check proves on the real binary that a line exists only for a record that verified (CWE-347,
CWE-345), that one refused input leaves nothing on standard output (CWE-636), that a model's SHA-256 is printed
only for the file the signed record names (CWE-345) and never through a link (CWE-59), that the reader's limits
hold (CWE-400, CWE-20, CWE-436), that a mistyped option can't weaken a check (CWE-636), and that error text can't
carry terminal escapes (CWE-117, CWE-150).

Test evidence: [`2026-12-22_132000Z_bench_9a88a96`](../../HistoryTest/runs/2026-12-22_132000Z_bench_9a88a96/RUN.md) (pass).
