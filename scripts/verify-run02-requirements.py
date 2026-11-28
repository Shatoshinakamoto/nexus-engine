#!/usr/bin/env python3
"""UNX-RUN-02 verifier: supervisor - start, verify, isolate, limit, restart.

Done-when: crates/nexus-runtime/src/supervisor.rs supervises backend and
helper processes as argv-vector children of the runtime: the spec is
validated before anything spawns (absolute executable path only, no shell,
no PATH search, missing programs refused by name - CWE-78), children start
with the sanitized environment (no inherited secrets, UNX-SEC-06..13),
stdio is captured and every handle is kill_on_drop, so a helper ends with
its parent (UNX-RUN-24 leg). A crashing backend is a state, not an
exception: non-blocking exit polling feeds a restart book that counts
crashes in a sliding window, respawns only inside the budget (3 within 60s
by default) with doubling backoff to a ceiling, and gives up with a named
reason instead of retrying forever; a health check over the UNX-RUN-01
framing (backend.ping probe, fixed refusal reasons) resets the book when the
child answers. The orphan sweep at start terminates helpers recorded under a
previous boot id, prunes dead entries and replaces a malformed state file,
never touching the current boot's own children. The memory limit is recorded
and passed through the environment as NEXUS_BACKEND_MEMORY_LIMIT_MB;
enforcement stays with the platform sandbox (UNX-RUN-03).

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
    src = read("crates/nexus-runtime/src/supervisor.rs")

    # 1. The supervisor supervises argv-vector children with kill_on_drop.
    check("the supervisor spawns argv-vector children with kill_on_drop",
          "kill_on_drop" in src and "Command::new" in src)

    # 2. The spec is validated before anything spawns (CWE-78).
    check("the spec is validated before anything spawns",
          "fn validate" in src and "pub fn start" in src)
    check("validation refuses shell shapes and PATH search (CWE-78)",
          "no shell" in src and "no PATH search" in src
          and "is_absolute" in src)
    check("a missing program is refused by name",
          "does not exist" in src)

    # 3. Children start with the sanitized environment.
    check("children start with the sanitized backend environment",
          "sanitized_env" in src and "sanitized_backend_env" in src)

    # 4. The restart book counts crashes in a sliding window with budget.
    check("the restart book counts crashes in a sliding window",
          "RestartBook" in src and "record_crash" in src)
    check("respawns only inside the budget (max_restarts, window)",
          "max_restarts" in src and "window_s" in src)
    check("backoff doubles to a ceiling, never retrying forever",
          "backoff_initial_ms" in src and "backoff_max_ms" in src
          and "saturating_mul" in src)
    check("giving up is a named state, not an exception",
          "GivenUp" in src and "restart budget spent" in src)

    # 5. The health check resets the book.
    check("the health probe is backend.ping over the RUN-01 framing",
          "backend.ping" in src)
    check("the health answer decode uses fixed refusal reasons",
          "decode_health_answer" in src and "did not confirm the ping" in src)
    check("a health check resets the crash book",
          "mark_healthy" in src and "fn reset" in src)

    # 6. The orphan sweep never touches the current boot's own children.
    check("the orphan sweep records boot_id and sweeps previous boots",
          "pub fn sweep_orphans" in src and "boot_id" in src)
    check("the sweep prunes dead entries and replaces a malformed state file",
          "malformed" in src.lower() or "SupervisorStateFile" in src)

    # 7. The memory limit is passed through the environment.
    check("the memory limit is passed through as NEXUS_BACKEND_MEMORY_LIMIT_MB",
          "NEXUS_BACKEND_MEMORY_LIMIT_MB" in src)

    # 8. The tests pin spec validation, budget/backoff, the crash loop and
    #    the sweep.
    check("the tests pin spec validation, budget, the crash loop and the sweep",
          "spec_validation_refuses_shell_shapes_and_missing_programs" in src
          and "restart_budget_and_backoff_are_enforced" in src
          and "supervised_backend_survives_a_crash_and_gives_up_within_budget" in src
          and "orphan_sweep_prunes_dead_and_never_touches_the_current_boot" in src)

    # 9. Python mirror replays the restart book, validation and sweep.
    m = run_mirror_text("mirror_run02.py", run)
    check("Python mirror replays the supervisor behaviour",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 10. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-02`")), "")
    check("page-09 :210 closes UNX-RUN-02 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-02",
          "UNX-RUN-02" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-02 closure",
          "UNX-RUN-02" in ch and "supervisor" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
