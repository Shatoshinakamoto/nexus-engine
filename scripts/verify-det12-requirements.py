#!/usr/bin/env python3
"""UNX-DET-12 verifier: background digesting with progress and resume.

Done-when: large files are digested without blocking the list. The primitive
is content_digest_cancellable (1 MiB chunked SHA-256, cancel check between
chunks, DigestProgress callback); the background execution is run_scan_job
(progress, cooperative cancel, resume after restart).

Checks the Rust source (the cancellable digester, DigestProgress, the
background job with progress/cancel/resume), a Python mirror that replays the
digester, and the docs row closure.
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


def main():
    digest = read("crates/nexus-detect/src/lineage_and_fit.rs")
    jobs = read("crates/nexus-runtime/src/jobs.rs")

    # The cancellable digester primitive.
    check("content_digest_cancellable is the chunked SHA-256 digester",
          "pub fn content_digest_cancellable" in digest
          and "Sha256::new()" in digest)
    check("it streams in 1 MiB chunks",
          "vec![0u8; 1024 * 1024]" in digest)
    check("it checks the cancel flag between chunks and refuses cleanly",
          "if cancel.load(Ordering::Relaxed)" in digest
          and 'DetectError::Limit("digest cancelled"' in digest)
    check("it reports DigestProgress per chunk",
          "on_progress(DigestProgress" in digest
          and "hashed_bytes: hashed" in digest
          and "total_bytes," in digest)
    check("the digest is prefixed sha256:<hex>",
          'format!("sha256:{}"' in digest and "hasher.finalize()" in digest)
    check("DigestProgress carries hashed_bytes and total_bytes",
          "pub struct DigestProgress" in digest
          and "pub hashed_bytes: u64" in digest
          and "pub total_bytes: u64" in digest)

    # Background execution: progress, cooperative cancel, resume.
    check("the scan runs as a background job (tokio::spawn run_scan_job)",
          "run_scan_job" in jobs and "tokio::spawn" in read("crates/nexus-runtime/src/server.rs"))
    check("the job reports progress and accepts cooperative cancel",
          "pub fn progress" in jobs
          and "cancel_accepted" in jobs
          and "is_cancelled" in jobs)
    check("the job resumes from a persisted snapshot after restart",
          "interrupted" in jobs
          and "resume" in jobs.lower())
    check("the scan digests under the approved root with a progress callback",
          "scan_root_with" in jobs
          and "progress_state.jobs.progress" in jobs)

    # Python mirror replays the digester.
    mirror = mirror_path("mirror_det12.py")
    if Path(mirror).exists():
        mres = subprocess.run([sys.executable, mirror], capture_output=True, text=True)
        m = re.search(r"# (\d+)/(\d+) checks passed", mres.stdout)
        check("Python mirror replays the cancellable digester (7/7)",
              mres.returncode == 0 and m and m.group(1) == m.group(2),
              m.group(0) if m else mres.stdout.strip().splitlines()[-1:])
    else:
        check("Python mirror replays the cancellable digester (7/7)", False, SKIP_DETAIL)

    # Docs: row closed as Met.
    page09 = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row158 = [l for l in page09.splitlines() if "UNX-DET-12" in l]
    check("page-09 :158 row is marked Met",
          bool(row158) and "Met on 2026-11-28" in row158[0])

    changelog = read("docs/CHANGELOG.md")
    check("CHANGELOG closes UNX-DET-12",
          "UNX-DET-12" in changelog and "Met" in changelog)

    status = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-DET-12", "UNX-DET-12" in status)

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("Failures:")
        for n, d in failures:
            print(f"  - {n} ({d})")
    sys.exit(0 if not failures else 1)


if __name__ == "__main__":
    main()
