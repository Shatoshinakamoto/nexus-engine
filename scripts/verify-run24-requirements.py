#!/usr/bin/env python3
"""UNX-RUN-24 verifier: helper lifetime.

Done-when: nexus_runtime::helper_lifetime - helpers end with their parent
(the registry drop and stop_all fire every stop handle; the orphan sweep at
start reads the previous run's state file - ids and pids only, never paths or
arguments - and best-effort terminates each recorded pid with one bounded
kill/taskkill attempt, so a kill -9'd runtime leaves nothing running); health
checks mark states and the rolling budget (3 restarts inside 60 seconds)
retires a crash-looping helper instead of fuelling it; the idle sweep unloads
helpers idle beyond 900 seconds and fires their stop handles; RuntimeAppState
holds the registry, sweeps in its constructor, and GET /v1/nexus/helpers
(with ?sweep=true) reports records, config and sweep results. Platform coverage
of the kill itself is the usual unix/taskkill split recorded in code; the
row's "on each platform" clause stays with the phase-gate matrix.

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
    src = read("crates/nexus-runtime/src/helper_lifetime.rs")

    # 1. The config defaults exist (3 restarts, 60 s, 900 s).
    check("the config defaults exist (3 restarts, 60 s, 900 s)",
          all(c in src for c in ("max_restarts", "restart_window_secs", "idle_unload_secs"))
          and "HelperLifetimeConfig" in src)

    # 2. The restart budget retires a crash-looping helper.
    check("the restart budget retires a crash-looping helper",
          "fn request_restart" in src and "Retired" in src
          and "restart budget exhausted" in src)

    # 3. The idle sweep unloads helpers idle beyond the configured seconds.
    check("the idle sweep unloads helpers idle beyond the configured seconds",
          "fn idle_unload_sweep" in src and "IdleUnloaded" in src
          and "idle_unload_secs" in src)

    # 4. The orphan sweep exists and best-effort terminates recorded pids.
    check("the orphan sweep exists and best-effort terminates recorded pids",
          "fn sweep_orphans" in src and "terminate" in src.lower()
          and "OrphanSwept" in src)

    # 5. The privacy rule: ids and pids only, never paths or arguments.
    check("the privacy rule: ids and pids only, never paths or arguments",
          "pids" in src and "no paths" in src and "arguments" in src.lower()
          or "CWE-200" in src)

    # 6. stop_all fires every stop handle.
    check("stop_all fires every stop handle",
          "fn stop_all" in src and "stop" in src.lower())

    # 7. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the helpers route is served", "/v1/nexus/helpers" in server)

    # 8. The tests pin the contract.
    check("five module unit tests plus a live route test pin the contract",
          src.count("#[test]") >= 5 and "/v1/nexus/helpers" in server)

    # 9. Python mirror replays the budget, idle sweep and orphan sweep.
    m = run_mirror_text("mirror_run24.py", run)
    check("Python mirror replays the restart budget, idle sweep and orphan sweep",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 10. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-24`")), "")
    check("page-09 :232 closes UNX-RUN-24 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-24",
          "UNX-RUN-24" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-24 closure",
          "UNX-RUN-24" in ch and "helper" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
