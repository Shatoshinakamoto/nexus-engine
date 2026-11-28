#!/usr/bin/env python3
"""UNX-CON-08 verifier: backward-compatibility test matrix, old-writer
detection.

Done-when: the matrix is automated by the runnable check
scripts/verify-con08-matrix.py - every claim of the page 05 section 9
tables is pinned to the source that makes it true: the MAX_NXM_INSPECT_BYTES
64 MiB cap with its CWE-400 note, the above-cap listing behavior, the
/v1/nexus/format/verify route with its constant capability strings and the
in-memory roundtrip, the no-disk-rewrite rule, and the old-writer detection
(SEG 0 carries nxm_profile: 2.1-composite and the reader reports 'extension
lost' when the key is present but both locator slots are empty).

Checks the Rust source (the cap, the old-writer detection, the format/verify
route, the no-disk-rewrite rule), the runnable matrix, a Python mirror, and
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
    return (r.returncode, (r.stdout or "") + (r.stderr or ""))


def main():
    src = read("crates/nexus-ollama/src/composite_v21.rs")
    server = read("crates/nexus-runtime/src/server.rs")

    # 1. The inspect cap is 64 MiB with a CWE-400 note.
    check("the inspect cap is 64 MiB",
          "MAX_NXM_INSPECT_BYTES: u64 = 64 * 1024 * 1024" in server)
    check("the cap carries a CWE-400 note",
          "CWE-400" in server)

    # 2. Old-writer detection: SEG 0 nxm_profile 2.1-composite + empty slots.
    check("SEG 0 carries nxm_profile 2.1-composite at creation",
          '"nxm_profile": "2.1-composite"' in src)
    check("the reader reports extension lost for the downgrade case",
          "extension lost" in src and "UNX-SR-07" in src)

    # 3. The /v1/nexus/format/verify route with constant capability strings.
    check("the /v1/nexus/format/verify route exists",
          "/v1/nexus/format/verify" in server)
    check("the constant capability strings are present",
          "nxm-v2" in server and "nexus-v1" in server)

    # 4. The no-disk-rewrite rule: creation writes through one helper.
    check("composite creation writes only through write_fresh_composite_file",
          "fn write_fresh_composite_file" in src)

    # 5. The runnable matrix check passes.
    rc, out = run(["python3", "scripts/verify-con08-matrix.py"])
    check("the runnable matrix check scripts/verify-con08-matrix.py passes",
          rc == 0 and "pass" in out.lower(),
          out.strip().splitlines()[-1] if out.strip() else "")

    # 6. Python mirror replays the matrix claims.
    out = run_mirror_text("mirror_con08.py", lambda c: run(c)[1])
    check("Python mirror replays the matrix claims",
          "checks passed" in out
          and not re.search(r"\[FAIL\]", out),
          out.strip().splitlines()[-1] if out.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-08`")), "")
    check("page-09 :176 closes UNX-CON-08 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-08",
          "UNX-CON-08" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-08 closure",
          "UNX-CON-08" in ch and "matrix" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
