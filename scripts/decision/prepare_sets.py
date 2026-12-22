#!/usr/bin/env python3
# =============================================================================
# File: scripts/decision/prepare_sets.py
# Purpose: Build the item files for measuring NXDB-27 decision primitives (`nexus-runtime decide --items`):
#          ARC-Easy test (multiple choice, CC BY-SA 4.0, allenai/ai2_arc) and BoolQ validation (yes/no,
#          CC BY-SA 3.0, google/boolq), a seeded random sample of each, written as JSONL decision items with the
#          correct answer index.
# Inputs:  rows from the Hugging Face datasets-server JSON API (UNTRUSTED network data).
# Outputs: <out>/arc-easy.jsonl, <out>/boolq.jsonl, <out>/sources.json (dataset ids, revision seen, licence,
#          sample seed, SHA-256 of each file). The data files are not committed (licence attribution stays with the
#          source); HistoryTest records ids, revision and hashes so the sample can be rebuilt.
# Security controls:
#   - JSON only (json.loads); no pickle, no eval, no code from the network (CWE-502, CWE-94).
#   - Every response read with a 16 MiB cap and a timeout; only https://datasets-server.huggingface.co and
#     https://huggingface.co/api are contacted (CWE-400, CWE-918).
#   - Every row validated by type and size before use; options are made one line and capped at 1 KiB, questions
#     at 60 KiB, matching the runtime's limits; ids allow-listed to [A-Za-z0-9._:-] (CWE-20, CWE-117).
#   - Output files are created new (mode "x"); nothing is overwritten (CWE-367).
# Dependencies: Python 3 standard library only.
# Usage: python3 -I scripts/decision/prepare_sets.py --out DIR [--arc N] [--boolq N] [--seed S]
# =============================================================================
"""Fetch and sample ARC-Easy and BoolQ into NXDB-27 decision item files."""

import argparse
import hashlib
import json
import random
import re
import sys
import urllib.parse
import urllib.request
from pathlib import Path

ROWS_API = "https://datasets-server.huggingface.co/rows"
INFO_API = "https://huggingface.co/api/datasets/"
MAX_RESPONSE = 16 << 20
PAGE = 100
ID_RE = re.compile(r"[^A-Za-z0-9._:-]")


def fetch_json(url: str) -> dict:
    """GET a JSON document with a size cap and a timeout.

    Security: only the two fixed API hosts are used (callers build URLs from constants); the body is capped before
    parsing (CWE-400) and parsed as JSON only (CWE-502).
    """
    if not (url.startswith(ROWS_API + "?") or url.startswith(INFO_API)):
        raise ValueError("unexpected URL")
    req = urllib.request.Request(url, headers={"User-Agent": "nexus-decision-sets/1"})
    with urllib.request.urlopen(req, timeout=60) as r:  # nosec B310: fixed https hosts above
        body = r.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE:
        raise ValueError("response larger than 16 MiB")
    return json.loads(body)


def all_rows(dataset: str, config: str, split: str) -> list:
    """Every row of one split, paged 100 at a time (bounded by the reported total, at most 20,000 rows)."""
    rows, offset, total = [], 0, None
    while total is None or offset < total:
        q = urllib.parse.urlencode(
            {"dataset": dataset, "config": config, "split": split, "offset": offset, "length": PAGE}
        )
        d = fetch_json(f"{ROWS_API}?{q}")
        total = min(int(d.get("num_rows_total", 0)), 20_000)
        page = d.get("rows") or []
        if not page:
            break
        rows.extend(x["row"] for x in page)
        offset += len(page)
    return rows


def one_line(s: str, cap: int) -> str:
    """Collapses whitespace (no newlines or control characters) and checks the byte cap."""
    s = " ".join(str(s).split())
    if not s or len(s.encode()) > cap:
        raise ValueError("text empty or too long")
    return s


def clean_id(prefix: str, raw: str) -> str:
    return (prefix + ID_RE.sub("_", str(raw)))[:128]


def arc_items(rows: list) -> list:
    """ARC rows -> choice items. Rows that fail validation are skipped and counted."""
    out = []
    for r in rows:
        try:
            labels = list(r["choices"]["label"])
            texts = [one_line(t, 1024) for t in r["choices"]["text"]]
            if not 2 <= len(texts) <= 26 or len(labels) != len(texts) or r["answerKey"] not in labels:
                continue
            out.append(
                {
                    "id": clean_id("arc-e:", r["id"]),
                    "kind": "choice",
                    "question": one_line(r["question"], 60_000),
                    "options": texts,
                    "answer": labels.index(r["answerKey"]),
                }
            )
        except (KeyError, TypeError, ValueError):
            continue
    return out


def boolq_items(rows: list) -> list:
    """BoolQ rows -> yes/no items (question = passage + question). Answer 0 = yes, 1 = no."""
    out = []
    for i, r in enumerate(rows):
        try:
            if not isinstance(r["answer"], bool):
                continue
            q = one_line(r["passage"], 50_000) + "\n\nQuestion: " + one_line(r["question"], 1_000) + "?"
            out.append({"id": f"boolq:{i}", "kind": "yes_no", "question": q, "answer": 0 if r["answer"] else 1})
        except (KeyError, TypeError, ValueError):
            continue
    return out


def write_new(path: Path, items: list) -> str:
    """Writes JSONL to a new file and returns its SHA-256."""
    data = "".join(json.dumps(x, ensure_ascii=False) + "\n" for x in items).encode()
    with open(path, "xb") as f:  # SECURITY: "x" never overwrites (CWE-367)
        f.write(data)
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path, help="new or empty output folder")
    ap.add_argument("--arc", type=int, default=200, help="ARC-Easy test items to sample (1..2000)")
    ap.add_argument("--boolq", type=int, default=200, help="BoolQ validation items to sample (1..3000)")
    ap.add_argument("--seed", type=int, default=0, help="sampling seed")
    a = ap.parse_args()
    if not (1 <= a.arc <= 2000 and 1 <= a.boolq <= 3000):
        print("prepare_sets: --arc 1..2000, --boolq 1..3000", file=sys.stderr)
        return 2
    a.out.mkdir(parents=True, exist_ok=True)
    sources = {"seed": a.seed, "sets": {}}
    for name, ds, cfg, split, n, conv, lic in [
        ("arc-easy", "allenai/ai2_arc", "ARC-Easy", "test", a.arc, arc_items, "CC BY-SA 4.0"),
        ("boolq", "google/boolq", "default", "validation", a.boolq, boolq_items, "CC BY-SA 3.0"),
    ]:
        rev = fetch_json(INFO_API + ds).get("sha")
        items = conv(all_rows(ds, cfg, split))
        rng = random.Random(f"{a.seed}:{name}")
        sample = rng.sample(items, min(n, len(items)))
        sha = write_new(a.out / f"{name}.jsonl", sample)
        sources["sets"][name] = {
            "dataset": ds, "config": cfg, "split": split, "revision_seen": rev, "licence": lic,
            "valid_rows": len(items), "sampled": len(sample), "sha256": sha,
        }
    with open(a.out / "sources.json", "x", newline="\n") as f:  # same bytes on every system
        json.dump(sources, f, indent=2)
    print(json.dumps(sources, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
