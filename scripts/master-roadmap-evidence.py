#!/usr/bin/env python3
"""File: scripts/master-roadmap-evidence.py

Purpose: Triage the 191 UNX task rows of page 09 against the files that exist
and the tests that passed in an archived HistoryTest run. This is a *triage*,
not a verification: it never changes ``REVIEWED_ROWS`` and never marks a row.
Only workstream W8 marks a row, after reading the row, the code and the logs
(``docs/qa/real-run/README.md``).

Inputs (trust boundary: trusted repository files only): page 09 of the UNX plan,
``git ls-files``, one ``HistoryTest/runs/<run>/logs/output.log``.
Output: ``docs/roadmap/MASTER-ROADMAP-EVIDENCE.txt`` (or stdout with --stdout).

Usage:
    python3 -I scripts/master-roadmap-evidence.py [--run RUN_FOLDER] [--stdout] [--check]

Security: read-only except for one generated text file; no shell; fixed argument
list for git (CWE-78); linear regular expressions over bounded text (CWE-1333).
Standards: NIST SSDF PW.8, SP 800-53 SI-7 (integrity of the evidence record).
"""
from __future__ import annotations

import argparse
import pathlib
import re
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parent.parent
PAGE = REPO / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md"
OUT = REPO / "docs/roadmap/MASTER-ROADMAP-EVIDENCE.txt"
DEFAULT_RUN = "2026-11-28_121624Z_workspace_8a63875"
ROW = re.compile(r"^\| `(UNX-[A-Z]+-\d+)` \| (.*)$")
TICK = re.compile(r"`([^`\n]{2,120})`")
PATHLIKE = re.compile(r"^[\w./-]+\.(rs|py|md|json|js|ts|toml|txt|yaml|yml)$")
IDENT = re.compile(r"^[a-z_][a-z0-9_]{5,}$")
# Words in the acceptance text that a unit test cannot satisfy alone.
NEEDS = {
    "real model": r"real (model|checkpoint)|reference engine|published (results|numbers)|corpus",
    "other platform": r"windows|macos|apple|wsl",
    "hardware": r"gpu|vulkan|metal|cuda|hardware",
    "owner action": r"owner|signpath|credential|certificate",
    "live service": r"\blive\b|network|hugging face hub",
}


def tracked() -> set[str]:
    out = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z"], check=True,
                         capture_output=True, timeout=60).stdout
    return {n for n in out.decode("utf-8", "replace").split("\0") if n}


def passed_tests(run: str) -> set[str]:
    log = REPO / "HistoryTest/runs" / run / "logs/output.log"
    names: set[str] = set()
    for line in log.read_text(encoding="utf-8", errors="replace").splitlines():
        m = re.match(r"^test (\S+) \.\.\. ok$", line)
        if m:
            names.add(m.group(1).rsplit("::", 1)[-1])
    return names


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--run", default=DEFAULT_RUN)
    ap.add_argument("--stdout", action="store_true")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    files, tests = tracked(), passed_tests(args.run)
    reviewed = {}
    inv = (REPO / "scripts/master-roadmap-inventory.py").read_text()
    for m in re.finditer(r"'(UNX-[A-Z]+-\d+)':\s*'[0-9a-f]{64}'", inv):
        reviewed[m.group(1)] = True
    lines, counts = [], {}
    for raw in PAGE.read_text(encoding="utf-8").splitlines():
        m = ROW.match(raw)
        if not m:
            continue
        ident, rest = m.groups()
        cells = rest.split(" | ")
        done = " ".join(cells[3:]) if len(cells) > 3 else rest
        ticks = TICK.findall(done)
        paths = [t for t in ticks if PATHLIKE.match(t.split("#")[0])]
        found = [p for p in paths if p in files or (REPO / p).exists()]
        code = [p for p in found if p.endswith((".rs", ".py", ".js", ".ts"))]
        hit = sorted({t for t in ticks if IDENT.match(t) and t in tests})
        flags = [k for k, rx in NEEDS.items() if re.search(rx, done, re.I)]
        key = ""
        if reviewed.get(ident):
            cls = key = "VERIFIED (W8)"
        elif hit and not flags:
            cls = key = "tests pass, acceptance not run (candidate for review)"
        elif hit:
            cls = "tests pass, acceptance needs: " + ", ".join(flags); key = "tests pass, acceptance needs more than a unit test"
        elif code:
            cls = "code cited, no passed test named: needs: " + (", ".join(flags) or "review"); key = "code cited, no passed test named"
        elif paths:
            cls = key = "documents or data only"
        else:
            cls = key = "no file or test identified"
        counts[key] = counts.get(key, 0) + 1
        lines.append(f"{ident} | {cls} | named passed tests={len(hit)} | cited files found={len(found)}/{len(paths)}")
    head = [
        "NEXUS MASTER ROADMAP - EVIDENCE TRIAGE OF THE 191 UNX ROWS (generated, do not edit)",
        f"Generator: scripts/master-roadmap-evidence.py | test run: HistoryTest/runs/{args.run}",
        "This is a triage, NOT a verification. A class here never marks a row; only W8 does, after",
        "reading the row, the code and the logs. 'tests pass' means a test function named in the row",
        "passed in the run above; it does not mean the whole done-when text ran.",
        "", "COUNTS"] + [f"  {k}: {v}" for k, v in sorted(counts.items())] + ["", "ROWS"]
    text = "\n".join(head + lines) + "\n"
    if args.stdout:
        sys.stdout.write(text)
        return 0
    if args.check:
        ok = OUT.exists() and OUT.read_text() == text
        print("PASS: evidence triage current" if ok else "FAIL: evidence triage stale; regenerate")
        return 0 if ok else 1
    OUT.write_text(text, encoding="utf-8")
    print(f"wrote {OUT.relative_to(REPO)} ({len(lines)} rows)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
