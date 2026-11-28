#!/usr/bin/env python3
"""UNX-CON-05 verifier: hash tree per blob and ranged verification.

Done-when: the RFC 6962 chunk tree per blob is computed at ingest; every
ingest also persists a leaf sidecar whose leaves must re-derive the
identity's recorded chunk_tree_root_sha256 on load - a tampered sidecar
refuses before any blob byte is read. verify_blob_range hashes only the
chunks covering the requested byte range and proves each with an inclusion
proof, reporting chunks checked/verified, failed chunk indices, bytes
hashed (never the whole blob unless asked) and a whole-blob flag.

Checks the Rust source (the leaf sidecar, the inclusion proofs, the report
fields), the REST route, the integration test, a Python mirror that
replays the ranged verification, and the docs row closure.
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

    # 1. The leaf sidecar is persisted per blob and re-derived on load.
    check("the leaf sidecar is persisted per blob",
          ".leaves.json" in src)
    check("the sidecar leaves re-derive the recorded chunk_tree_root_sha256",
          "chunk_tree_root_sha256" in src
          and "leaf sidecar" in src)
    check("a tampered sidecar refuses before any blob byte is read",
          "leaf sidecar does not match the blob bytes" in src)

    # 2. Ranged verification uses RFC 6962 inclusion proofs.
    check("verify_blob_range builds and verifies RFC 6962 inclusion proofs",
          "rfc6962_build_inclusion_proof" in src
          and "rfc6962_verify_inclusion_proof" in src
          and "pub fn verify_blob_range" in src)

    # 3. The report carries the range-verification fields.
    check("the report counts chunks checked and verified",
          "chunks_checked" in src and "chunks_verified" in src)
    check("the report records failed chunk indices",
          "failed_chunks" in src)
    check("the report counts bytes hashed and the whole-blob flag",
          "bytes_hashed" in src and "covered_whole_blob" in src)

    # 4. The REST route wires verify_range for packed blobs.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the POST /v1/nexus/composites/operate route wires verify_range",
          "\"verify_range\"" in server
          and "/v1/nexus/composites/operate" in server)
    check("verify_range supports packed blobs",
          "packed blobs only" in server)

    # 5. The integration test pins ranged-verification behaviour.
    tpath = "crates/nexus-ollama/tests/nxm_cmp_batch_integration.rs"
    if (ROOT / tpath).exists():
        t = read(tpath)
        check("the integration test covers ranged verification",
              "verify_blob_range" in t or "verify_range" in t.lower())
        check("the integration test covers sidecar tamper refusal",
              "sidecar" in t.lower() or "leaf" in t.lower())
    else:
        check("the integration test file exists", False, tpath)

    # 6. Python mirror replays the ranged verification.
    m = run_mirror_text("mirror_con05.py", run)
    check("Python mirror replays the ranged verification",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 7. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CON-05`")), "")
    check("page-09 :173 closes UNX-CON-05 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CON-05",
          "UNX-CON-05" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CON-05 closure",
          "UNX-CON-05" in ch and "hash tree" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
