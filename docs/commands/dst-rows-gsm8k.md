# `scripts/real/dst_rows_gsm8k.py`

> Feature: [autonomous-distillation](../features/autonomous-distillation.md). Used by
> [`dst_long_lesson.py`](dst-long-lesson.md) and the gate in [`distil-auto`](distil-auto.md). Security: CWE-494 (one
> pinned file, checked by SHA-256 before it is read), CWE-20 (ranges), CWE-73 (writes two fixed names into the folder
> you name).

Writes the training rows and the held-out questions for a real distillation run from the GSM8K training set, the same
bytes on every machine. Two machines that pass the same numbers get files with the same SHA-256, so a run on a PC can be
compared with a run in the cloud. Runs as an ordinary user. Python 3 standard library only.

```text
python3 -I scripts/real/dst_rows_gsm8k.py --out DIR --heldout N --train T [--source FILE]
```

| Flag | Required | Allowed | What it does |
|---|---|---|---|
| `--out` | yes | a folder | Receives `heldout.jsonl` and `train.jsonl` (one `{"prompt","answer"}` per line). Existing files of these names are replaced |
| `--heldout` | yes | 1..=2000 | Questions the student never trains on. They are the first N rows of the fixed order |
| `--train` | yes | 1..=the rest | Training rows, the next T rows of the same order. No row is in both files |
| `--source` | no | a file | A copy of the pinned `train.jsonl` you already have. Without it the file is downloaded once over HTTPS |

**Source.** `grade_school_math/data/train.jsonl` of the GSM8K repository (MIT licence) at one fixed commit, 7,473 rows.
The script refuses any file whose SHA-256 is not the pinned one (`sha256_mismatch`), so a changed or cut-off download
cannot become training data. Certificate checks stay on. The rows are text from the internet: the training job treats
them as untrusted.

**Order.** Rows are sorted by the SHA-256 of `"distil-1:"` plus the question. The order does not depend on the machine,
the Python version or a random seed, and choosing 60 or 1,000 held-out questions keeps the first 60 the same.

**Benchmark overlap.** These rows come from GSM8K's training set; the benchmark uses its test set. `nexus-runtime distil
--benchmark` removes any training row that repeats a benchmark item all the same.

Output: one JSON line with the row counts and the SHA-256 of both files. Exit codes: 0 written, 2 wrong usage or a file
that is not the pinned one (`bad_heldout`, `bad_train`, `sha256_mismatch`, `download_failed`).

```bash
# The rows of the first real run (60 held-out, 600 training rows).
python3 -I scripts/real/dst_rows_gsm8k.py --out rows --heldout 60 --train 600

# The long lesson: 1,100 held-out questions (1,000 are answered, 100 are spare for rows that are too long for the
# trainer) and 3,000 training rows, from a copy that is already on the disk.
python3 -I scripts/real/dst_rows_gsm8k.py --out rows --heldout 1100 --train 3000 --source gsm8k-train.jsonl
# -> heldout.jsonl sha256 b8090aeff860e039d608afcd6ff37d2eebd3b27cb3242148f6c54b62354201b7
#    train.jsonl   sha256 025a62039505cc35df409d5dad89a77f122fdbd134b5ec5e3ca8cd8ee5b4f419
```

| You see | Do |
|---|---|
| `sha256_mismatch` | The file is not the pinned one. Download it again; do not edit it |
| `download_failed` | No network or the host is blocked. Fetch the file on another machine and pass `--source` |
