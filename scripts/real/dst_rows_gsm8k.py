#!/usr/bin/env python3
"""scripts/real/dst_rows_gsm8k.py -- training and held-out rows for a distillation lesson (plan rows DST-5, DST-14).

Purpose
    Build the two row files `nexus-runtime distil` and `distil-auto` read, from the GSM8K *train* split, so a lesson and
    its answer check can be repeated by anyone with the same rows. The benchmark that scores the models is the GSM8K
    *test* split; no test question is used here, and the job's own overlap check still runs against the benchmark items.

Usage
    dst_rows_gsm8k.py --out DIR --heldout N --train T [--source FILE]

    --out DIR      folder that receives heldout.jsonl and train.jsonl (created; existing row files are replaced)
    --heldout N    held-out rows, 1..2000 (the job reads at most 2,000). Decide N before the lesson:
                   `nexus-distil answer-rows` says how many rows show a gain of a given size.
    --train T      training rows, 1..(7473 - N)
    --source FILE  an already downloaded train.jsonl instead of the download (same SHA-256 check)

Inputs (trust boundaries)
    * The source file is untrusted bytes from the network or from disk. It is accepted only when its SHA-256 equals
      the pin below (CWE-494), is read with a size cap (CWE-400) and parsed with the json module only (no pickle, no
      eval, CWE-502).
    * The download address is fixed in this file: https, one host, one pinned commit (no SSRF surface, CWE-918). TLS is
      verified by the standard library defaults and is never switched off.
    * --out is a path the caller chose; only the two fixed file names are written into it (CWE-22).

Outputs
    heldout.jsonl and train.jsonl, one JSON object per line: {"prompt": ..., "answer": ...}. The answer ends with the
    line "#### <number>", which the job's answer check compares. One JSON line on stdout with counts and SHA-256
    digests of both files, for the run record.

Selection
    Rows are ordered by SHA-256("distil-1:" + question), so no row is picked by hand and the order does not depend on
    the machine. Held-out rows are the first N of that order, training rows the next T. The two sets never share a row.

Source and licence
    openai/grade-school-math, MIT licence, commit pinned in GSM_COMMIT (the same commit scripts/bench/nbs_adapters.py
    pins for the test split).

Dependencies
    Python 3 standard library only. Run it with `python3 -I`.
"""
import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

GSM_COMMIT = "3101c7d5072418e28b9008a6636bde82a006892c"
# SECURITY: fixed https address at a pinned commit; never built from input (CWE-918).
SOURCE_URL = (f"https://raw.githubusercontent.com/openai/grade-school-math/{GSM_COMMIT}/"
              "grade_school_math/data/train.jsonl")
# SECURITY: the only bytes this script accepts (CWE-494).
SOURCE_SHA256 = "17f347dc51477c50d4efb83959dbb7c56297aba886e5544ee2aaed3024813465"
SOURCE_ROWS = 7473
MAX_SOURCE_BYTES = 16 << 20
# The job reads at most this many held-out rows (crates/nexus-runtime/src/distil_job.rs MAX_HELDOUT).
MAX_HELDOUT = 2000
ORDER_TAG = b"distil-1:"
PROMPT = ("Solve the following math problem step by step. At the end, write the final answer as a number on its own "
          "line in the form '#### <number>'.\n\n")


def die(code: str) -> None:
    """Ends with a short code on stderr and exit status 2; no input text is echoed (CWE-117)."""
    print(f"error: {code}", file=sys.stderr)
    sys.exit(2)


def read_source(path: str | None) -> bytes:
    """Returns the pinned train.jsonl bytes from `path`, or from the fixed address when `path` is None.

    Security: size cap before and after the read (CWE-400); the SHA-256 pin decides whether the bytes are used.
    """
    if path is None:
        req = urllib.request.Request(SOURCE_URL, headers={"User-Agent": "nexus-distil-rows/1"})
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                data = r.read(MAX_SOURCE_BYTES + 1)
        except (urllib.error.URLError, TimeoutError):
            die("download_failed")
    else:
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_SOURCE_BYTES + 1)
        except OSError:
            die("source_unreadable")
    if len(data) > MAX_SOURCE_BYTES:
        die("source_too_big")
    if hashlib.sha256(data).hexdigest() != SOURCE_SHA256:
        die("sha256_mismatch")
    return data


def rows_in_order(data: bytes) -> list[dict]:
    """Parses the source and returns its rows in the fixed hash order."""
    rows = []
    for line in data.decode("utf-8").splitlines():
        if line.strip():
            r = json.loads(line)
            if not isinstance(r.get("question"), str) or not isinstance(r.get("answer"), str):
                die("bad_row")
            rows.append(r)
    if len(rows) != SOURCE_ROWS:
        die("bad_row_count")
    rows.sort(key=lambda r: hashlib.sha256(ORDER_TAG + r["question"].encode("utf-8")).hexdigest())
    return rows


def row_line(r: dict) -> str:
    """One output row. The calculator notes `<<...>>` of the source are removed from the answer."""
    answer = re.sub(r"<<[^<>]*>>", "", r["answer"])
    return json.dumps({"prompt": PROMPT + r["question"], "answer": answer}, ensure_ascii=False) + "\n"


def write_rows(path: Path, rows: list[dict]) -> str:
    """Writes `rows` to `path` and returns the file's SHA-256."""
    text = "".join(row_line(r) for r in rows).encode("utf-8")
    path.write_bytes(text)
    return hashlib.sha256(text).hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser(description="GSM8K train rows for a distillation lesson.")
    ap.add_argument("--out", required=True)
    ap.add_argument("--heldout", required=True, type=int)
    ap.add_argument("--train", required=True, type=int)
    ap.add_argument("--source")
    a = ap.parse_args()
    # SECURITY: allow-list of ranges before anything is read or written (CWE-20).
    if not 1 <= a.heldout <= MAX_HELDOUT:
        die("bad_heldout")
    if not 1 <= a.train <= SOURCE_ROWS - a.heldout:
        die("bad_train")
    rows = rows_in_order(read_source(a.source))
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    held, train = rows[:a.heldout], rows[a.heldout:a.heldout + a.train]
    print(json.dumps({
        "source": "openai/grade-school-math train.jsonl", "revision": GSM_COMMIT, "source_sha256": SOURCE_SHA256,
        "heldout_rows": len(held), "heldout_sha256": write_rows(out / "heldout.jsonl", held),
        "train_rows": len(train), "train_sha256": write_rows(out / "train.jsonl", train),
    }))


if __name__ == "__main__":
    main()
