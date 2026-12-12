#!/usr/bin/env python3
"""NTI-12 study: does a semantic (embedding) role picker beat the lexical ones on the labelled task set?

File: scripts/research/nti12_embed_picker.py

Purpose
    The shipped pickers in `nexus-catdb roles` are lexical (category-tree naive Bayes, or BM25 search with a
    division vote). This study embeds every role of a `nexus-roster-v1` file and every labelled task with a native
    NEXUS embedding model (`nexus-runtime serve`, OpenAI-compatible `/v1/embeddings`) and scores two pre-declared
    pickers: nearest role (top-1) and a 1/rank-weighted division vote of the 5 nearest roles. A development study
    only; nothing here ships.

Usage
    python3 -I scripts/research/nti12_embed_picker.py --roster roster.json --tasks tasks.jsonl \
        --endpoint http://127.0.0.1:11511 --model nomic-embed-text-v1.5.Q8_0 [--doc-prefix "search_document: "] \
        [--query-prefix "search_query: "]

Output
    One JSON object on stdout: accuracy of each picker, per-division counts, and misses (line numbers only).

Security
    * CWE-918: the endpoint must be http://127.0.0.1 or http://localhost; the proxy is bypassed for loopback.
    * CWE-400: roster and task files are size-capped; responses are size-capped.
    * Role text is untrusted data: it is only embedded, never executed or followed.
Dependencies: Python standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import sys
import urllib.parse
import urllib.request
from pathlib import Path

MAX_FILE = 64 * 1024 * 1024
MAX_RESPONSE = 64 * 1024 * 1024
BATCH = 16


def check_endpoint(url: str) -> str:
    """SECURITY: loopback only (CWE-918)."""
    u = urllib.parse.urlparse(url)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost"):
        raise SystemExit("endpoint must be http://127.0.0.1:PORT or http://localhost:PORT")
    return url.rstrip("/")


def embed(endpoint: str, model: str, texts: list[str]) -> list[list[float]]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    out: list[list[float]] = []
    for i in range(0, len(texts), BATCH):
        body = json.dumps({"model": model, "input": texts[i:i + BATCH]}).encode()
        req = urllib.request.Request(endpoint + "/v1/embeddings", data=body,
                                     headers={"Content-Type": "application/json"}, method="POST")
        with opener.open(req, timeout=600) as r:
            raw = r.read(MAX_RESPONSE + 1)
        if len(raw) > MAX_RESPONSE:
            raise ValueError("response too large")
        data = sorted(json.loads(raw)["data"], key=lambda d: d["index"])
        out.extend(d["embedding"] for d in data)
    return out


def norm(v: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--roster", required=True)
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--endpoint", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--doc-prefix", default="search_document: ")
    ap.add_argument("--query-prefix", default="search_query: ")
    ap.add_argument("--k", type=int, default=5)
    a = ap.parse_args(argv)
    endpoint = check_endpoint(a.endpoint)
    for p in (a.roster, a.tasks):
        if Path(p).stat().st_size > MAX_FILE:
            raise SystemExit(f"{p}: too large")
    roster = json.loads(Path(a.roster).read_text(encoding="utf-8"))
    profiles = roster["profiles"]
    tasks = [json.loads(x) for x in Path(a.tasks).read_text(encoding="utf-8").splitlines() if x.strip()]
    docs = [f"{a.doc_prefix}{p['name']}. {p['description']} {p.get('vibe', '')}".strip() for p in profiles]
    dv = [norm(v) for v in embed(endpoint, a.model, docs)]
    qv = [norm(v) for v in embed(endpoint, a.model, [a.query_prefix + t["task"] for t in tasks])]
    res = {"top1": {"correct": 0, "misses": []}, f"vote{a.k}": {"correct": 0, "misses": []}}
    # Secondary measure, same as `nexus-catdb roles eval`: a right-division role among the top k suggestions.
    in_suggestions = 0
    for i, (t, q) in enumerate(zip(tasks, qv), start=1):
        sims = sorted(((sum(x * y for x, y in zip(q, d)), j) for j, d in enumerate(dv)), reverse=True)
        top1 = profiles[sims[0][1]]["division"]
        votes: dict[str, float] = {}
        for rank, (_, j) in enumerate(sims[:a.k]):
            votes[profiles[j]["division"]] = votes.get(profiles[j]["division"], 0.0) + 1.0 / (rank + 1)
        vote = max(votes, key=lambda d: votes[d])
        in_suggestions += int(t["division"] in votes)
        for key, got in (("top1", top1), (f"vote{a.k}", vote)):
            if got == t["division"]:
                res[key]["correct"] += 1
            else:
                res[key]["misses"].append({"line": i, "expected": t["division"], "got": got,
                                           "nearest": profiles[sims[0][1]]["slug"]})
    n = len(tasks)
    for v in res.values():
        v["accuracy"] = round(v["correct"] / n, 4) if n else 0.0
    print(json.dumps({"n": n, "roles": len(profiles), "model": a.model, "pickers": res,
                      f"in_suggestions_top{a.k}": in_suggestions,
                      "roster_sha256": hashlib.sha256(Path(a.roster).read_bytes()).hexdigest()}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
