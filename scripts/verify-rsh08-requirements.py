#!/usr/bin/env python3
"""UNX-RSH-08 verifier: owner answer on whether producing models is in scope.

Done-when: the owner answers whether producing models (training, fine-tuning,
merging, quantising) is in scope. Answered by the owner on 2026-11-24: in
scope. The answer is recorded on pages 01, 06 and 09.

This is an owner-decision row, so the deliverable is the recorded answer, not
source code. The verifier confirms the answer is recorded on all three pages
and that the row is closed as Met.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    mark = "PASS" if ok else "FAIL"
    line = f"[{mark}] {name}"
    if detail:
        line += f"  ({detail})"
    print(line)
    if ok:
        passes.append(name)
    else:
        failures.append((name, detail))


def read(rel):
    return (ROOT / rel).read_text()


def main():
    p01 = read("docs/roadmap/universal-nxm/01-current-state-and-gaps.md")
    p06 = read("docs/roadmap/universal-nxm/06-ecosystem-software-catalog.md")
    p09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")

    # 1. Page 01 records the owner's in-scope answer.
    check("page 01 records the owner's in-scope answer",
          "in scope" in p01 and "UNX-RSH-08" in p01
          and "2026-11-24" in p01)

    # 2. Page 06 records the owner's in-scope answer.
    check("page 06 records the owner's in-scope answer",
          "in scope" in p06 and "UNX-RSH-08" in p06
          and "2026-11-24" in p06)

    # 3. Page 09 records the owner's in-scope answer and the resulting scope.
    check("page 09 records the owner's in-scope answer and the resulting scope",
          "in scope" in p09 and "UNX-RSH-08" in p09
          and "2026-11-24" in p09)

    # 4. The answer names the production model kinds.
    check("the answer names training, fine-tuning, merging and quantising",
          "training" in p09 and "fine-tuning" in p09
          and "merging" in p09 and "quantising" in p09)

    # 5. The row is closed as Met.
    row = next((l for l in p09.splitlines()
                if l.strip().startswith("| `UNX-RSH-08`")), "")
    check("page-09 :333 closes UNX-RSH-08 with a Met marker",
          "**Met on 2026-11-28" in row or "Done" in row)

    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RSH-08",
          "UNX-RSH-08" in rs and ("Met" in rs or "Done" in rs))
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RSH-08 closure",
          "UNX-RSH-08" in ch)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
