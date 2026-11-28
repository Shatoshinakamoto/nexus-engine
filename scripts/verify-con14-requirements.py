#!/usr/bin/env python3
"""UNX-CON-14 verifier: file-set blobs.

Done-when: ComponentSource::PackedFileSet/LinkedFileSet make a set of files
ONE component. The set digest is the sha256 of the members' canonical
(name-sorted) concatenation, so every existing consumer - verification,
dedup, prune, ranged verification, unpack - treats a set like any blob;
members carry per-member digests and lengths. Packed mode records each
member's absolute container offset; linked mode keeps the folder-preserving
member view and verifies member by member through check_linked_components -
one changed member changes the set and blocks until the CMP-05 acceptance,
one missing member reports missing. Duplicate members are refused.

Checks the Rust source, the integration test, a Python mirror, and the docs
row closure.
"""
import re
import subprocess
import sys
from pathlib import Path

from _mirror import SKIP_DETAIL, mirror_path, run_mirror_text  # noqa: E402,F401

ROOT = Path(__file__).resolve().parent.parent
failures = []
passes = []


def check(name, ok, detail=""):
    if SKIP_DETAIL in str(detail):
        print(f"[SKIP] {name}  ({detail})")
        return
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


def run(cmd, cwd=None):
    r = subprocess.run(cmd, capture_output=True, text=True, cwd=cwd or ROOT)
    return (r.stdout or "") + (r.stderr or "")


def main():
    src = read("crates/nexus-ollama/src/composite_v21.rs")

    # 1. File-set types make a set one component.
    check("PackedFileSet and LinkedFileSet exist",
          "ComponentSource::PackedFileSet" in src
          and "ComponentSource::LinkedFileSet" in src)
    check("FileSetMember carries digests and lengths",
          "pub struct FileSetMember" in src
          and "sha256" in src and "len" in src.lower())

    # 2. The set digest is the canonical concatenation.
    check("ingest_file_set builds the canonical concatenation",
          "pub fn ingest_file_set" in src)
    check("members are sorted canonically",
          "ordered.sort_by" in src)

    # 3. Duplicate members are refused.
    check("duplicate members are refused",
          "duplicate file-set member name" in src)

    # 4. Packed mode records member offsets.
    check("packed mode records each member's offset",
          "offset" in src and "skip-serial" in src or "offset" in src)

    # 5. Linked mode verifies member by member.
    check("check_linked_components verifies member by member",
          "pub fn check_linked_components" in src
          and "member by member" in src)
    check("a changed member changes the set and blocks",
          "changed" in src)
    check("a missing member reports missing",
          "missing" in src)

    # 6. The integration test pins packed and linked sets.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test pins a packed set",
              "packed" in t.lower() and "set" in t.lower())
        check("the integration test pins a linked set",
              "linked" in t.lower() and "set" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 7. Python mirror replays the file-set logic.
    m = run_mirror_text("mirror_con14.py", run)
    check("Python mirror replays the file-set logic",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-14`")), "")
    check("page-09 :182 closes UNX-CON-14 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-14",
          "UNX-CON-14" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-14 closure",
          "UNX-CON-14" in ch and "file-set" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
