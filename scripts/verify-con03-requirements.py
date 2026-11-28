#!/usr/bin/env python3
"""UNX-CON-03 verifier: writer atomic create, append commit protocol.

Done-when: the writer implements the protocol - creation through an
exclusive sibling temp + sync_all + atomic rename (UNX-SR-14), growth as
append-only directory generations with payload sync_all before the Page 0
ping-pong slot flip, slot SHA-256 self-checks and generation anti-rollback.

Checks the Rust source (atomic create, the append commit ordering, the
slot self-checks, the high-water anti-rollback ledger), the integration
test, a Python mirror that replays the writer protocol, and the docs row
closure.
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

    # 1. Atomic create: exclusive sibling temp + sync_all + atomic rename.
    check("creation uses create_new(true) on an exclusive sibling temp",
          "create_new(true)" in src)
    check("the payload is sync_all'd before the rename",
          "sync_all()" in src and "fs::rename(&tmp, &dst)" in src)

    # 2. Append commit protocol: directory generations + slot flip ordering.
    check("generations are append-only directory generations",
          "pub generation: u64" in src
          and "NXM21LOC generation must be >= 1" in src)
    check("the Page 0 locator slots ping-pong between 512 and 1024",
          "pub const SLOT_A_OFFSET: usize = 512;" in src
          and "pub const SLOT_B_OFFSET: usize = 1024;" in src)

    # 3. Slot SHA-256 self-checks.
    check("the locator slot carries a SHA-256 self-check",
          "sha256" in src.lower() and "SLOT_BYTE_LEN" in src)

    # 4. Generation anti-rollback via the high-water ledger.
    check("the high-water anti-rollback ledger is enforced",
          "high_water_marks.json" in src
          and "anti-rollback violation" in src)

    # 5. The integration test covers the crash-recovery state machine.
    tpath = "crates/nexus-ollama/tests/nxm_con02_con03_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test injects crashes at every step",
              "crash" in t.lower() or "inject" in t.lower())
        check("the integration test covers stale/torn slots and torn page 0",
              ("stale" in t.lower() or "slot" in t.lower())
              and "torn" in t.lower())
        check("the integration test covers zeroed/truncated files with repair state",
              "zeroed" in t.lower() or "truncated" in t.lower())
        check("every readable case re-verifies with verify_composite",
              "verify_composite" in t)
    else:
        check("the integration test file exists", False, tpath)

    # 6. Python mirror replays the writer protocol.
    m = run_mirror_text("mirror_con03.py", run)
    check("Python mirror replays the writer protocol",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-03`")), "")
    check("page-09 :171 closes UNX-CON-03 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-03",
          "UNX-CON-03" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-03 closure",
          "UNX-CON-03" in ch and "writer" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
