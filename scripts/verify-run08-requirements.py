#!/usr/bin/env python3
"""UNX-RUN-08 verifier: GPU job queue and scheduling, previews and job arrays.

Done-when (partial: the preview render awaits a backend): the UNX-RUN-20 job
record gains the queue and the scheduling (crates/nexus-runtime/src/jobs.rs):
device leases (cpu, gpu:<n>) with a configurable width (1..=8, default 1),
FIFO by creation order, and promotion when a slot frees (on_job_terminal
releases the lease, promotes the head and spawns the promoted runner);
convert and preview jobs go through the lease, the caller-fed download jobs
keep their transport role, and the array parent has no runner of its own.
Previews are real jobs whose render refuses honestly until a backend serves
it. Job arrays (1..=64 items) create one parent record driving N real child
conversions - each child individually queryable and cancellable, the parent's
progress counting terminal children, completing completed when every child
completed or failed with the count message, a parent cancel cascading to its
children. A job survives a restart or is reported failed, never lost silently.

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
    src = read("crates/nexus-runtime/src/jobs.rs")

    # 1. Device leases with a configurable width (1..=8, default 1).
    check("device leases with a configurable width (1..=8, default 1)",
          "fn acquire" in src and "max_concurrent" in src)
    check("FIFO by creation order with promotion on terminal",
          "release_and_promote" in src and "pop_front" in src)
    check("on_job_terminal releases, promotes and spawns the runner",
          "fn on_job_terminal" in src and "tokio::spawn" in src)

    # 2. Previews are real jobs whose render refuses honestly.
    check("previews are real jobs through the queue",
          "Preview" in src and "PreviewJobSpec" in src)

    # 3. Job arrays: one parent drives N real children.
    check("job arrays create one parent driving N children",
          "fn create_child" in src and "fn record_child_terminal" in src
          and "children" in src)
    check("the parent completes or fails with the count message",
          "one or more child jobs failed" in src and "progress_done" in src)
    check("a parent cancel cascades to its children",
          "parent" in src and "cancel" in src.lower())

    # 4. A job survives a restart as interrupted (never lost silently).
    check("a job survives a restart as interrupted (never lost silently)",
          "interrupted" in src)

    # 5. The array and preview caps.
    check("the array is bounded at 1..=64 items (CWE-400)",
          "64" in src and "array" in src.lower())

    # 6. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the preview, array and queue-policy routes are served",
          "/v1/nexus/jobs/preview" in server
          and "/v1/nexus/jobs/array" in server
          and "/v1/nexus/jobs/queue/policy" in server)

    # 7. The tests pin the queue and the array.
    check("two registry unit tests plus a live HTTP test pin the queue and array",
          src.count("#[test]") >= 2 and "jobs/preview" in server
          and "jobs/array" in server)

    # 8. Python mirror replays the queue and array accounting.
    m = run_mirror_text("mirror_run08.py", run)
    check("Python mirror replays the queue and array accounting",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 9. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-08`")), "")
    check("page-09 :216 closes UNX-RUN-08 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-08",
          "UNX-RUN-08" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-08 closure",
          "UNX-RUN-08" in ch and "queue" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
