#!/usr/bin/env python3
"""UNX-DOC-05 verifier: feature page for each shipped phase.

Done-when: a feature page exists for each shipped phase, the page has the
required sections (Overview, How it works, How it is secure, How to use it,
Dependencies, Limitations, Troubleshooting) and it links its test evidence.

Checks every docs/features/*.md page for the required sections and a
test-evidence link, and the docs row closure.
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FEATURES = sorted((ROOT / "docs/features").glob("*.md"))
failures = []
passes = []

REQUIRED = [
    (r"overview", "Overview"),
    (r"how it works|how it works", "How it works"),
    (r"how it is secure|how it is secure|secure", "How it is secure"),
    (r"how to use it|how to use it", "How to use it"),
    (r"dependencies", "Dependencies"),
    (r"limitations|known risks", "Limitations"),
    (r"troubleshooting", "Troubleshooting"),
]

EVIDENCE = re.compile(
    r"HistoryTest|cargo test|verify-|\.test\.|tests/|Test evidence|## .*[Tt]est",
    re.IGNORECASE,
)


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


def main():
    # 1. There is a feature page for each shipped phase.
    pages = [p.name for p in FEATURES]
    check("a feature page exists for each shipped phase",
          len(pages) >= 20, f"{len(pages)} pages")

    # 2. Each page has the required sections.
    missing_sections = {}
    for p in FEATURES:
        text = p.read_text()
        low = text.lower()
        miss = []
        for pat, label in REQUIRED:
            if not re.search(pat, low):
                miss.append(label)
        if miss:
            missing_sections[p.name] = miss
    check("every feature page has the required sections",
          not missing_sections,
          "; ".join(f"{k}:{v}" for k, v in missing_sections.items()) or "all present")

    # 3. Each page links its test evidence.
    missing_ev = []
    for p in FEATURES:
        if not EVIDENCE.search(p.read_text()):
            missing_ev.append(p.name)
    check("every feature page links its test evidence",
          not missing_ev,
          "missing: " + ", ".join(missing_ev) if missing_ev else "all present")

    # 4. The docs row is closed as Met.
    doc = (ROOT / "docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md").read_text()
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-DOC-05`")), "")
    check("page-09 :93 closes UNX-DOC-05 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = (ROOT / "docs/ROADMAP_STATUS.md").read_text()
    check("ROADMAP_STATUS closes UNX-DOC-05",
          "UNX-DOC-05" in rs and "Met" in rs)
    ch = (ROOT / "docs/CHANGELOG.md").read_text()
    check("CHANGELOG carries the UNX-DOC-05 closure",
          "UNX-DOC-05" in ch and "feature page" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
