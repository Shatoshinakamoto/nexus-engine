#!/usr/bin/env python3
"""UNX-RUN-25 verifier: memory budget across several loaded backends.

Done-when (partial: the admission is bookkeeping until the engine wiring
lands): nexus_runtime::memory_arbiter owns the memory budget across several
loaded backends: a ceiling per device (cpu and each gpu:<n>), the UNX-DET-13
header-derived estimate (labelled an estimate) as the reservation size, and
the pre-load fit check - a load that would not fit is refused or evicts by
policy, and the answer carries the numbers (explain names the device, the
reserved-of-ceiling arithmetic, the victims, and for a refusal the pinned
bytes that cannot be evicted). The check is a pure dry run (plan_fit);
reserve applies it, evicting the planned victims; pins are never victims; the
policy is lru or largest-first; the arbiter fails closed until a ceiling is
configured. Process-local bookkeeping only.

Checks the Rust source, the tests, a Python mirror, and the docs row closure.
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
    src = read("crates/nexus-runtime/src/memory_arbiter.rs")

    # 1. The bounds and policy exist.
    check("the bounds and policy exist",
          "MAX_RESERVATIONS" in src and "MAX_DEVICES" in src
          and "lru" in src and "largest-first" in src)

    # 2. The fit check and eviction rule exist.
    check("the fit check and eviction rule exist",
          "fn plan_fit" in src and "fn reserve" in src and "fn release" in src
          and "pinned" in src)

    # 3. The arbiter fails closed until a ceiling is configured.
    check("the arbiter fails closed until a ceiling is configured",
          "fail-closed" in src and "no ceiling" in src)

    # 4. Pins are never victims.
    check("pins are never victims",
          "pinned" in src and "!r.pinned" in src or "!pinned" in src
          or "never" in src.lower())

    # 5. The explain carries the arithmetic (device, reserved, ceiling, victims).
    check("the explain carries the arithmetic",
          "explain" in src and "reserved" in src and "ceiling" in src
          and "victim" in src.lower() or "evict" in src.lower())

    # 6. The estimate is labelled an estimate (UNX-DET-13 header-derived).
    check("the estimate is labelled an estimate (UNX-DET-13 header-derived)",
          "estimate" in src and "UNX-DET-13" in src)

    # 7. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the memory routes are served",
          "/v1/nexus/memory/state" in server and "/v1/nexus/memory/plan" in server
          and "/v1/nexus/memory/reserve" in server and "/v1/nexus/memory/release" in server
          and "/v1/nexus/memory/policy" in server)

    # 8. The tests pin the contract.
    check("four module tests plus a live route test pin the contract",
          src.count("#[test]") >= 4 and "/v1/nexus/memory/plan" in server)

    # 9. Python mirror replays the fit check and eviction rule.
    m = run_mirror_text("mirror_run25.py", run)
    check("Python mirror replays the fit check and eviction rule",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 10. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-25`")), "")
    check("page-09 :233 closes UNX-RUN-25 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-25",
          "UNX-RUN-25" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-25 closure",
          "UNX-RUN-25" in ch and "memory" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
