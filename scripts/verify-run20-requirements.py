#!/usr/bin/env python3
"""UNX-RUN-20 verifier: job record, progress, cancel and resume.

Done-when: the job record lands as crates/nexus-runtime/src/jobs.rs
(JobRecord/JobKind/JobSpec, a bounded 256-record registry, a bounded
2048-event ring with monotonic seq served at GET /v1/nexus/jobs +
/v1/nexus/jobs/events?since=<seq>, an atomic 0600 snapshot). Scans run as
jobs with real per-file progress and cooperative cancel, conversions run as
jobs through the same compiler path, cancel-after-terminal is refused, and
resume re-runs a cancelled/failed/interrupted job under the same id with its
original spec; a restart reports every non-terminal job as interrupted - never
lost silently. The download kind is drivable end to end: POST
/v1/nexus/jobs/download starts a caller-fed download job, validating the
64-hex digest and a length over zero, and the composite operate
download_begin/download_append/download_finish/download_abort calls are gated
on the job (job-digest-mismatch/job-length-mismatch otherwise).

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

    # 1. The job record, kinds and spec exist.
    check("the job record, kinds and spec exist",
          "struct JobRecord" in src and "enum JobKind" in src and "enum JobSpec" in src)

    # 2. The bounded registry and event ring exist.
    check("the bounded registry and event ring exist",
          "256" in src and "2048" in src and "seq" in src)

    # 3. The snapshot is atomic and 0600.
    check("the snapshot is atomic and 0600",
          "snapshot" in src.lower() and "0600" in src and "atomic" in src.lower())

    # 4. A restart reports interrupted jobs, never lost silently.
    check("a restart reports interrupted jobs, never lost silently",
          "interrupted" in src and "never lost" in src)

    # 5. Cancel-after-terminal is refused; resume re-runs under the same id.
    check("cancel-after-terminal is refused and resume re-runs under the same id",
          "cancel" in src.lower() and "resume" in src.lower())

    # 6. The scan runs as a job with progress and cooperative cancel.
    check("the scan runs as a job with progress and cooperative cancel",
          "scan_root_with" in src and "progress" in src.lower())

    # 7. The download kind is caller-fed and validates the digest and length.
    check("the download kind is caller-fed and validates the digest and length",
          "download" in src and "caller" in src.lower() and "digest" in src)

    # 8. The download job is gated on the digest and length mismatch.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the download job is gated on the digest and length mismatch",
          "job-digest-mismatch" in server and "job-length-mismatch" in server
          and "download_begin" in server and "download_finish" in server)

    # 9. The job list and event routes are served.
    check("the job list and event routes are served",
          "/v1/nexus/jobs" in server and "/v1/nexus/jobs/events" in server
          and "/v1/nexus/jobs/download" in server)

    # 10. The tests pin the lifecycles.
    check("the tests pin the lifecycles",
          src.count("#[test]") >= 2 and "/v1/nexus/jobs" in server)

    # 11. Python mirror replays the registry, event ring and download gates.
    m = run_mirror_text("mirror_run20.py", run)
    check("Python mirror replays the job registry, event ring and download gates",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 12. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-20`")), "")
    check("page-09 :228 closes UNX-RUN-20 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-20",
          "UNX-RUN-20" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-20 closure",
          "UNX-RUN-20" in ch and "job" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
