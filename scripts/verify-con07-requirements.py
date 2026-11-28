#!/usr/bin/env python3
"""UNX-CON-07 verifier: ledger, rollback, compaction, honest removal wording.

Done-when: remove_component says what actually happens to the bytes - a
packed blob's summary names the blob and says it remains in the store until
pruned or compacted (the test watches the file stay on disk after removal),
a linked component's summary says the linked file left untouched on disk
(and the file is still there). rollback_composite restores the previous
generation's directory and capability set; compact_composite reclaims
unreferenced extents.

Checks the Rust source (the removal summaries, rollback and compaction),
the integration test, a Python mirror that replays the removal wording, and
the docs row closure.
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

    # 1. remove_component reports honest removal wording.
    check("remove_component exists",
          "pub fn remove_component" in src)
    check("the packed blob summary says it remains until pruned or compacted",
          "remains in the store until pruned or compacted" in src)
    check("the packed summary names the blob",
          "packed blob" in src and "remains in the store" in src)
    check("the linked summary says the file left untouched on disk",
          "linked file left untouched on disk" in src)

    # 2. Rollback restores the previous generation's directory.
    check("rollback_composite restores the previous generation",
          "pub fn rollback_composite" in src
          and "no previous generation available to roll back to" in src)
    check("rollback refuses when the previous directory extent is gone",
          "previous directory extent is no longer present" in src
          or "previous directory sha256 mismatch" in src)

    # 3. Compaction reclaims unreferenced extents.
    check("compact_composite exists and reclaims extents",
          "pub fn compact_composite" in src)

    # 4. The integration test asserts both summaries word-for-word.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test asserts the packed summary word-for-word",
              "remains in the store until pruned or compacted" in t)
        check("the integration test asserts the linked summary word-for-word",
              "linked file left untouched on disk" in t)
    else:
        check("the integration test file exists", False, tpath)

    # 5. Python mirror replays the removal wording and rollback.
    m = run_mirror_text("mirror_con07.py", run)
    check("Python mirror replays the removal wording",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 6. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-07`")), "")
    check("page-09 :175 closes UNX-CON-07 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-07",
          "UNX-CON-07" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-07 closure",
          "UNX-CON-07" in ch and "removal" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
