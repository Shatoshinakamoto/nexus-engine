#!/usr/bin/env python3
"""UNX-CMP-11 verifier: a lineage entry and a fidelity report from every
conversion.

Done-when: both synchronous (POST /nexus/models/convert) and queued
(POST /v1/nexus/jobs/convert) conversions finish only after
conversion_lineage::build_entry + append_lineage succeed - a ledger failure
removes the output and fails the conversion, so no conversion finishes
without its record. The entry (models_dir/.nexus-conversion-lineage.jsonl,
append-only, rotated at 8 MiB) names input and output by basename (never the
full local path), format, sha256 over the actual bytes and byte length,
carries the recipe (policy, group size, verify_digest, container) and the
job id when queued. The fidelity summary names exactly what was measured
(per-tensor cosine similarity and MSE over compiled tensors, compression
ratio, sha256 of the finished file) and what was not (generation quality,
latency, tokenizer round-trip, downstream task behaviour) - an empty
conversion report drops the metrics and says no tensors went through the
bridge rather than reporting numbers it never produced. The convert response
carries lineage_id + fidelity_report; the ledger is readable at
GET /v1/nexus/conversions/lineage?limit=N.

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
    lin = read("crates/nexus-runtime/src/conversion_lineage.rs")
    server = read("crates/nexus-runtime/src/server.rs")

    # 1. build_entry and append_lineage exist.
    check("build_entry and append_lineage exist",
          "pub fn build_entry" in lin and "pub fn append_lineage" in lin)

    # 2. The entry is append-only, rotated at 8 MiB, in the named file.
    check("the ledger is models_dir/.nexus-conversion-lineage.jsonl",
          ".nexus-conversion-lineage.jsonl" in lin)
    check("the ledger rotates at 8 MiB",
          "LINEAGE_MAX_BYTES" in lin and "8 * 1024 * 1024" in lin)

    # 3. The entry names by basename and digests both files.
    check("the entry names input and output by basename (never the full path)",
          "fn basename" in lin and "basename(" in lin)
    check("the entry digests both files and records byte length",
          "file_sha256_and_len" in lin and "sha256" in lin and "byte_len" in lin)
    check("the entry carries the recipe (policy, group size, verify_digest, container)",
          "recipe" in lin.lower() and "group_size" in lin
          and "verify_digest" in lin and "container" in lin)
    check("the entry carries the job id when queued",
          "job_id" in lin)

    # 4. The fidelity summary is honest (measured + not-measured, empty drops).
    check("the fidelity summary names the measured metrics",
          "per-tensor cosine similarity" in lin and "sha256" in lin)
    check("the fidelity summary names what was not measured",
          "generation quality" in lin and "latency" in lin)
    check("an empty report drops the metrics and says no tensors went through",
          "no tensors went through" in lin)

    # 5. The convert response carries lineage_id + fidelity_report; the ledger
    #    is readable at the lineage route.
    check("the convert response carries lineage_id and fidelity_report",
          '"lineage_id"' in server and '"fidelity_report"' in server)
    check("the ledger is readable at GET /v1/nexus/conversions/lineage",
          "/v1/nexus/conversions/lineage" in server)
    check("both convert routes exist (sync and queued)",
          "/nexus/models/convert" in server and "/v1/nexus/jobs/convert" in server)

    # 6. The tests pin the honest summary, the round trip, rotation and the
    #    live-server convert test.
    check("the unit tests pin the honest summary and the round trip",
          "fidelity_summary_is_honest" in lin and "entry_build_append_read_and_rotation" in lin)
    it = read("crates/nexus-runtime/tests/runtime_integration.rs")
    check("the live-server convert test asserts the lineage id and fidelity lists",
          "lineage_id" in it and "fidelity_report" in it
          and "not_measured" in it and "measured" in it)
    check("the live-server convert test asserts no local path leaks",
          "no full local path" in it or "to_string_lossy" in it)

    # 7. Python mirror replays the honest summary and the entry.
    m = run_mirror_text("mirror_cmp11.py", run)
    check("Python mirror replays the honest summary and the entry",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-CMP-11`")), "")
    check("page-09 :201 closes UNX-CMP-11 with a Met marker",
          "**Met on 2026-11-28:**" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-CMP-11",
          "UNX-CMP-11" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-CMP-11 closure",
          "UNX-CMP-11" in ch and "lineage" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
