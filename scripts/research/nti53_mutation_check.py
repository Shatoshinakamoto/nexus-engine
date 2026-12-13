#!/usr/bin/env python3
"""NTI-53 study: does the explain outline's `checked` mark mean anything? A mutation check.

Purpose
    The explain layer (crates/nexus-codescan/examples/nti53_explain_diff.rs) marks each changed symbol `checked`
    (a test names it), `assumed` (explained, no test names it) or `unexplained`. This script measures the marks:
    for a sample of changed Rust functions it makes one mutant per function (a panic as the first statement of the
    body), runs the crate's tests, and records whether any test failed ("caught") and whether the test the outline
    named was among the failures. A useful `checked` mark should be caught almost always; the share of `assumed`
    and `unexplained` symbols that are caught anyway shows what the mark misses (indirect coverage).

Inputs
    --marks FILE.json   the outline's --json output
    --tree DIR          a throw-away checkout at the diff's HEAD (a git worktree); files are patched and restored
    --crates NAME...    cargo packages to test (e.g. nexus-catdb nexus-redact)
    --sample N          non-checked functions sampled (seeded) in addition to every checked one; default 10
    --out FILE.json     results (mode "x")
    --target DIR        CARGO_TARGET_DIR to share builds between mutants
    --all               (NTI-108 gate) mutate every changed function instead of checked + a sample
    --skip-path TEXT    leave out functions whose path contains TEXT (repeatable; e.g. Windows-only files that
                        are not compiled on Linux, so their mutants could never be caught here)
    Marks may come from the prototype's --json (a list) or from `nexus explain --json` (an object with "symbols").

Security
    Runs only cargo on this repository's own code in a throw-away worktree (never on untrusted repositories:
    build scripts run code, CWE-94). Argument vectors, no shell (CWE-78). Each file is restored from a byte copy
    after every mutant, also on errors (try/finally). Test time is capped per mutant (900 s).

Dependencies
    Python 3.10+ standard library; cargo.
"""
from __future__ import annotations

import argparse
import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path


def body_brace(src: str, start_line: int, name: str) -> int | None:
    """Byte offset just after the opening brace of fn `name` declared at 1-based `start_line`, else None."""
    lines = src.split("\n")
    off = sum(len(l) + 1 for l in lines[: start_line - 1])
    m = re.compile(r"\bfn\s+" + re.escape(name) + r"\b").search(src, off)
    if not m or src.count("\n", off, m.start()) > 6:
        return None
    depth = 0
    for i in range(m.end(), min(len(src), m.end() + 4000)):
        c = src[i]
        if c in "(<[":
            depth += 1
        elif c in ")>]":
            depth -= 1 if not (c == ">" and src[i - 1] == "-") else 0
        elif c == ";" and depth <= 0:
            return None  # a declaration without a body (trait method)
        elif c == "{" and depth <= 0:
            return i + 1
    return None


def run_tests(crates: list[str], cwd: Path, target: str) -> tuple[bool, list[str], str]:
    """Runs cargo test for the crates; returns (built, failed test names, tail of output)."""
    argv = ["cargo", "test", "-q", "--no-fail-fast"]
    for c in crates:
        argv += ["-p", c]
    env = dict(os.environ, CARGO_TARGET_DIR=target, RUSTFLAGS="-Awarnings")
    p = subprocess.run(argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=900)
    out = p.stdout + p.stderr
    built = "error[" not in out and "could not compile" not in out
    failed = sorted(set(re.findall(r"^---- (\S+) stdout ----", out, re.M)))
    return built, failed, out[-1500:]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--marks", required=True)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--crates", nargs="+", required=True)
    ap.add_argument("--sample", type=int, default=10)
    ap.add_argument("--seed", type=int, default=53)
    ap.add_argument("--target", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--skip-path", action="append", default=[])
    a = ap.parse_args()
    tree = Path(a.tree)
    marks = json.load(open(a.marks, encoding="utf-8"))
    if isinstance(marks, dict):  # `nexus explain --json` (NTI-108)
        marks = marks["symbols"]
    roots = tuple(f"crates/{c}/src/" for c in a.crates)
    fns = [m for m in marks if m["kind"] in ("fn", "method") and m["path"].endswith(".rs")
           and m["path"].startswith(roots) and not any(s in m["path"] for s in a.skip_path)]
    checked = [m for m in fns if m["mark"] == "checked"]
    rest = [m for m in fns if m["mark"] != "checked"]
    random.Random(a.seed).shuffle(rest)
    pick = checked + (rest if a.all else rest[: a.sample])
    built, failed, tail = run_tests(a.crates, tree, a.target)
    if not built or failed:
        print("baseline not green:", failed, tail, file=sys.stderr)
        return 2
    rows = []
    with open(a.out, "x", encoding="utf-8") as out_f:
        for m in pick:
            path = tree / m["path"]
            orig = path.read_bytes()
            src = orig.decode("utf-8")
            at = body_brace(src, m["start"], m["name"])
            row = {k: m[k] for k in ("handle", "mark", "tests", "lines")}
            if at is None:
                row["result"] = "no-body"
                rows.append(row)
                continue
            try:
                path.write_text(src[:at] + ' panic!("nti53-mutant"); ' + src[at:], encoding="utf-8")
                t0 = time.time()
                built, failed, tail = run_tests(a.crates, tree, a.target)
                row["seconds"] = round(time.time() - t0, 1)
            finally:
                path.write_bytes(orig)  # SECURITY/integrity: always restore the original bytes
            named = [t.split(":")[-1].split("::")[-1] for t in m["tests"]]
            row["result"] = "no-build" if not built else ("caught" if failed else "survived")
            row["failed_tests"] = failed[:20]
            row["caught_by_named"] = bool(failed) and any(any(f.endswith(n) for f in failed) for n in named if n)
            rows.append(row)
            print(row["mark"], row["handle"], row["result"], row.get("caught_by_named"), flush=True)
        summary = {}
        for mk in ("checked", "reached", "assumed", "unexplained"):
            rs = [r for r in rows if r["mark"] == mk and r["result"] in ("caught", "survived")]
            summary[mk] = {"mutants": len(rs), "caught": sum(r["result"] == "caught" for r in rs),
                           "caught_by_named": sum(bool(r.get("caught_by_named")) for r in rs)}
        json.dump({"summary": summary, "rows": rows}, out_f, indent=1)
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    sys.exit(main())
