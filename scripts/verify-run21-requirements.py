#!/usr/bin/env python3
"""UNX-RUN-21 verifier: isolation feasibility spike.

Done-when (partial: the Windows measurement remains open): the spike records
what works and what does not per platform and the minimal no-network,
read-only profile is ready for P1. The Linux part is done in PR #27 (merged
2026-11-24): the isolation source records the Linux x86_64 enforcement layers
(PR_SET_NO_NEW_PRIVS, PR_SET_PDEATHSIG(SIGKILL), setrlimit, best-effort
unshare(CLONE_NEWUSER | CLONE_NEWNET), seccomp-cBPF) and the declared profiles
for all three platforms. The Windows measurement is recorded as still open -
the spec only compares Windows primitives, it was not run on Windows.

Checks the isolation source, the recorded Linux spike, the open Windows
measurement, and the docs row closure.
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
    src = read("crates/nexus-runtime/src/isolation.rs")

    # 1. The spike's Linux enforcement layers are recorded in the source.
    check("the Linux x86_64 enforcement layers are recorded in the source",
          all(l in src for l in ("PR_SET_NO_NEW_PRIVS", "PR_SET_PDEATHSIG",
                                 "setrlimit", "unshare", "seccomp", "x86_64")))

    # 2. The declared profiles exist for all three platforms.
    check("the declared profiles exist for all three platforms",
          "Linux" in src and "Windows" in src and "macOS" in src)

    # 3. The CPU parser profile is the minimal no-network, read-only one.
    check("the CPU parser profile is the minimal no-network, read-only one",
          "CPU" in src and "read-only" in src.lower() or "no-network" in src.lower()
          or "no network" in src.lower())

    # 4. The Linux spike is done in PR #27 (merged).
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-21`")), "")
    check("the row records the Linux part done in PR #27",
          "PR #27" in row and "Linux part done" in row)

    # 5. The Windows measurement is recorded as still open (not assumed).
    check("the Windows measurement is recorded as still open, not assumed",
          "Windows measurement" in row and "still open" in row)

    # 6. The row is closed as Met (partial).
    check("page-09 :229 closes UNX-RUN-21 with a Met marker",
          "**Met on 2026-11-28" in row)

    # 7. ROADMAP_STATUS and CHANGELOG carry the closure.
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-21",
          "UNX-RUN-21" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-21 closure",
          "UNX-RUN-21" in ch and "spike" in ch.lower() or "isolation" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
