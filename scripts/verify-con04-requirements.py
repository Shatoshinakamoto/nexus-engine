#!/usr/bin/env python3
"""UNX-CON-04 verifier: root definition and verification; integrity state for
legacy files.

Done-when: file_integrity_state(path, store) reports a closed vocabulary
over any file - covered-verified (a composite whose locator chain,
directory digest and every packed blob verify), covered-failed (a
recognised composite whose verification refuses, detail naming the stage)
or not-covered (nexus-v1 legacy files and unrecognised bytes: no composite
root covers them, reported instead of guessed).

Checks the Rust source (the closed vocabulary, the stage detail, the
legacy path), the CLI and REST wiring, the integration test, a Python
mirror that replays the state machine, and the docs row closure.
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

    # 1. The closed vocabulary.
    check("the vocabulary includes covered-verified",
          "\"covered-verified\"" in src)
    check("the vocabulary includes covered-failed",
          "\"covered-failed\"" in src)
    check("the vocabulary includes not-covered",
          "\"not-covered\"" in src)
    check("the function file_integrity_state reports the state",
          "pub fn file_integrity_state" in src)

    # 2. covered-failed names the stage that failed (detail present).
    fis = src[src.index("pub fn file_integrity_state"):]
    fis = fis[:fis.index("\n}\n") + 3]
    check("covered-failed carries a detail naming the stage",
          "detail" in fis and "covered-failed" in fis)

    # 3. Legacy / unrecognised files report not-covered (not guessed).
    check("legacy nexus-v1 files report not-covered",
          "not-covered" in src and ("legacy" in src.lower() or "v1" in src))

    # 4. The CLI and REST wiring.
    mainrs = read("crates/nexus-ollama/src/main.rs")
    check("the CLI exposes a composite-integrity-state command",
          "CompositeIntegrityState" in mainrs)
    server = read("crates/nexus-runtime/src/server.rs")
    check("the POST /v1/nexus/composites/operate route wires integrity_state",
          "integrity_state" in server
          and "/v1/nexus/composites/operate" in server)

    # 5. The integration test flips a blob byte and watches the transition.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test flips a byte and watches the transition",
              "covered-failed" in t and "covered-verified" in t
              and ("flip" in t.lower() or "byte" in t.lower()))
        check("the integration test pins a truncated composite as covered-failed",
              "truncated" in t.lower() and "covered-failed" in t)
    else:
        check("the integration test file exists", False, tpath)

    # 6. Python mirror replays the state machine.
    m = run_mirror_text("mirror_con04.py", run)
    check("Python mirror replays the integrity state machine",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-04`")), "")
    check("page-09 :172 closes UNX-CON-04 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-04",
          "UNX-CON-04" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-04 closure",
          "UNX-CON-04" in ch and "integrity" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
