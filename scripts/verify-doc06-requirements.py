#!/usr/bin/env python3
"""UNX-DOC-06 verifier: refresh the catalog and the advisory tables.

Done-when: dates on pages 06 and 08 updated; changes noted.

Checks that page 06 (reference catalog) and page 08 (security and supply
chain) carry a 2026-11-28 refresh note, that the snapshot dates are corrected,
that the changes are noted, and that the docs row is closed as Met.
"""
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
    p06 = read("docs/roadmap/universal-nxm/06-ecosystem-software-catalog.md")
    p08 = read("docs/roadmap/universal-nxm/08-security-and-supply-chain.md")

    # 1. Page 06 has a 2026-11-28 refresh note.
    check("page 06 carries a 2026-11-28 refresh note",
          "2026-11-28" in p06 and "UNX-DOC-06" in p06)

    # 2. Page 06 snapshot date corrected to 2026-11-24.
    check("page 06 snapshot date corrected to 2026-11-24",
          "taken 2026-11-24" in p06 and "read from the project's own" in p06
          and "on 2026-11-24" in p06)

    # 3. Page 06 changes noted.
    check("page 06 notes the changes",
          "Refresh note" in p06 and "changes noted" in p06.lower()
          or "changes noted" in p06)

    # 4. Page 08 has a 2026-11-28 refresh note.
    check("page 08 carries a 2026-11-28 refresh note",
          "2026-11-28" in p08 and "UNX-DOC-06" in p08)

    # 5. Page 08 advisory tables re-dated and changes noted.
    check("page 08 re-dates the advisory tables and notes the changes",
          "Refresh note" in p08 and "2026-11-24" in p08
          and "memmap2" in p08)

    # 6. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-DOC-06`")), "")
    check("page-09 :94 closes UNX-DOC-06 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DOC-06",
          "UNX-DOC-06" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-DOC-06 closure",
          "UNX-DOC-06" in ch and "advisory" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
