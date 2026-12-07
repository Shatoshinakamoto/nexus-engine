#!/usr/bin/env python3
"""tests/real/runtime/sweep_bench_http.py -- sweep modes on real documents through the desktop's HTTP route.

Purpose:
    The desktop's Runtime > Retrieval "Try a sweep" card calls `POST /v1/nexus/sweep/run` on the native runtime.
    This bench drives that same route (not the CLI) with a real-documents corpus
    (tests/real/runtime/fixtures/sweep_real_corpus.json: project docs cut by the runtime into 1500-char slices)
    and real questions, and compares the sweep modes: the one-shot "full audit" prompt, full sweep in cycles,
    N cycles, till answered (sequential / ranked / ranked + doubling) and incremental (one cycle per call, the
    saved state sent back each time, the way the desktop resumes). It records accuracy, cycles, prompt and
    generated tokens and wall time per (question, configuration). Companion of sweep_bench.py (CLI, planted facts).
    Hypotheses (docs/research/selective-retrieval-plan.md): EXP-SWP-01 (ranked till-answered matches the full
    sweep's accuracy with at most 40% of its prompt tokens), EXP-SWP-02 (false-stop rate: stopped on a wrong
    answer), EXP-SWP-06 (doubling costs at most ~2x the best fixed schedule); also that incremental over HTTP,
    resumed with the saved state, costs the same tokens as till-answered in one call.
Inputs:
    --base http://127.0.0.1:PORT (loopback only), --model NAME (a model the server lists), --fixture JSON,
    --out folder (must not exist), optional --configs a,b and --questions N, --timeout seconds per call.
Outputs:
    <out>/results.json, <out>/summary.md; exit 0 when every call returned a report, 1 otherwise. Accuracy is
    reported, not asserted.
Trust boundary:
    Talks only to a loopback server it is pointed at; reads the fixture it is given; writes only into --out.
Security:
    CWE-918: the base URL must be http on 127.0.0.1/localhost (no SSRF to other hosts). CWE-73: --out must not
    exist. Answers are matched with a whole-word, case-insensitive regex built from escaped fixture strings
    (re.escape, no user-supplied patterns, CWE-1333). No secrets; standard library only.
Dependencies: Python 3.9+ standard library.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

# name -> request options (snake_case, as the route takes them). "oneshot" shows every slice in one prompt.
CONFIGS = {
    "oneshot_full": {"mode": "full", "order": "sequential", "slices_per_cycle": 64},
    "full_k4": {"mode": "full", "order": "sequential", "slices_per_cycle": 4},
    "cycles2_k4": {"mode": "cycles", "cycles": 2, "order": "sequential", "slices_per_cycle": 4},
    "until_seq_k4": {"mode": "until_answered", "order": "sequential", "slices_per_cycle": 4},
    "until_ranked_k4": {"mode": "until_answered", "order": "ranked", "slices_per_cycle": 4},
    "until_ranked_doubling": {"mode": "until_answered", "order": "ranked", "schedule": "doubling",
                              "slices_per_cycle": 2},
    "incremental_ranked_k4": {"mode": "incremental", "order": "ranked", "slices_per_cycle": 4},
}
MAX_INCREMENTAL_CALLS = 64  # CWE-400: bound the resume loop even if the server never reports a final status.


def check_base(base: str) -> str:
    """Return the base URL without a trailing slash; refuse anything but http on loopback (CWE-918)."""
    u = urllib.parse.urlparse(base)
    if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost") or u.path not in ("", "/"):
        raise SystemExit("--base must be http://127.0.0.1:PORT or http://localhost:PORT")
    return base.rstrip("/")


def post(base: str, body: dict, timeout: float) -> dict:
    """POST JSON to the sweep route and return the parsed reply; raises RuntimeError with the server's text."""
    req = urllib.request.Request(base + "/v1/nexus/sweep/run", data=json.dumps(body).encode(),
                                 headers={"content-type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 - loopback checked in check_base
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read()[:400].decode(errors='replace')}") from None


def correct(answer: str | None, expected: list[str]) -> bool:
    """Whole-word, case-insensitive match of any expected string (so "8" does not match "128")."""
    if not answer:
        return False
    a = answer.lower()
    return any(re.search(r"(?<![\w.])" + re.escape(e.lower()) + r"(?![\w])", a) for e in expected)


def run_one(base: str, model: str, fx: dict, q: dict, opts: dict, timeout: float) -> dict:
    """Run one (question, configuration); incremental is driven call by call with the returned state."""
    body = {"model": model, "question": q["q"], "text": fx["text"],
            "slice_chars": fx.get("slice_chars", 1500), "options": opts}
    t0 = time.monotonic()
    calls, cycles, ptok, gtok = 0, [], 0, 0
    report = None
    while True:
        calls += 1
        reply = post(base, body, timeout)
        report = reply["report"]
        cycles += report.get("cycles", [])
        ptok += report.get("prompt_tokens_total", 0)
        gtok += report.get("generated_tokens_total", 0)
        if opts["mode"] != "incremental" or report.get("status") != "in_progress" or calls >= MAX_INCREMENTAL_CALLS:
            break
        body["state"] = report["state"]
    wall = time.monotonic() - t0
    ans = (report.get("answer") or {}).get("text")
    return {
        "question_id": q["qid"], "status": report.get("status"), "answer": ans,
        "unverified_candidate": report.get("unverified_candidate"),
        "correct": correct(ans, q["expected"]),
        "candidate_correct": correct(report.get("unverified_candidate"), q["expected"]),
        "calls": calls, "cycles": len(cycles), "slices_total": report.get("slices_total"),
        "slices_visited": report.get("slices_visited"), "prompt_tokens": ptok, "generated_tokens": gtok,
        "wall_s": round(wall, 2), "outcomes": [c.get("outcome") for c in cycles],
    }


def main() -> int:
    """Parse arguments, run every (question, configuration) pair, write results and a summary table."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--fixture", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--configs", default=",".join(CONFIGS))
    ap.add_argument("--questions", type=int, default=0, help="first N questions only (0 = all)")
    ap.add_argument("--timeout", type=float, default=3600)
    a = ap.parse_args()
    base = check_base(a.base)
    if a.out.exists():
        raise SystemExit(f"--out {a.out} already exists")  # SECURITY: never overwrite (CWE-73)
    names = [c for c in a.configs.split(",") if c]
    bad = [c for c in names if c not in CONFIGS]
    if bad:
        raise SystemExit(f"unknown configs: {bad}")
    fx = json.loads(a.fixture.read_text(encoding="utf-8"))
    qs = fx["questions"][: a.questions or None]
    for i, q in enumerate(qs):
        q["qid"] = f"q{i + 1}"
    a.out.mkdir(parents=True)
    rows, failed = [], 0
    for name in names:
        for q in qs:
            try:
                r = run_one(base, a.model, fx, q, CONFIGS[name], a.timeout)
            except (RuntimeError, OSError, KeyError, ValueError) as e:
                r = {"question_id": q["qid"], "error": str(e)[:400]}
                failed += 1
            r["config"] = name
            rows.append(r)
            print(json.dumps(r), flush=True)
            (a.out / "results.json").write_text(json.dumps(rows, indent=1), encoding="utf-8")
    lines = ["| config | correct | answered | mean cycles | mean prompt tok | mean gen tok | mean wall s | errors |",
             "|---|---|---|---|---|---|---|---|"]
    for name in names:
        rs = [r for r in rows if r["config"] == name and "error" not in r]
        n = len(rs) or 1
        lines.append(
            f"| {name} | {sum(r['correct'] for r in rs)}/{len(qs)} | {sum(r['status'] == 'answered' for r in rs)} "
            f"| {sum(r['cycles'] for r in rs) / n:.1f} | {sum(r['prompt_tokens'] for r in rs) / n:.0f} "
            f"| {sum(r['generated_tokens'] for r in rs) / n:.0f} | {sum(r['wall_s'] for r in rs) / n:.1f} "
            f"| {sum(1 for r in rows if r['config'] == name and 'error' in r)} |")
    (a.out / "summary.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
