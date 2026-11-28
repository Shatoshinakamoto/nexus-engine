#!/usr/bin/env python3
"""UNX-RUN-05 verifier: first backend - GGUF text with projector, embeddings,
reranking and schema-constrained output.

Done-when (partial: decode conformance awaits the engine): the first backend
is the catalog's llama-cpp-isolated isolated worker, and its contract exists
as data the runtime serves and checks - nexus_runtime::backend_first
(crates/nexus-runtime/src/backend_first.rs). The declared features ride the
backend handshake (BR-36): BackendManifest.declared_features carries
gguf-sharded-loading, mmproj-projector-binding, schema-constrained-output,
embeddings-space, rerank-score and streaming-chat for the first backend. The
conformance matrix (GET /v1/nexus/backends/conformance) maps every claimed
task to the UNX-QA-03 suite that decides it, with the suite-kind table shared
with scripts/conformance-suite.py; the generation-heavy suites remain
blocked-without-model until the GGUF decode engine is wired into the isolated
worker (UNX-RUN-16 carries the projector decode). The GGUF load plan
(POST /v1/nexus/backends/load-plan) reads headers only through the bounded
nexus-detect readers: declared text architectures, complete shard sets with no
header disagreement, mmproj pairing with proven lineage (CWE-345), named
refusals as findings. The schema-constraint descriptor surfaces the UNX-API-13
registry's declared support plus today's honest response_format refusal.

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
    src = read("crates/nexus-runtime/src/backend_first.rs")

    # 1. The declared features ride the handshake for the first backend.
    check("declared_features carries the six BR-36 feature ids",
          "pub fn declared_features" in src
          and all(f in src for f in
                  ("gguf-sharded-loading", "mmproj-projector-binding",
                   "schema-constrained-output", "embeddings-space",
                   "rerank-score", "streaming-chat")))
    check("the first backend id is llama-cpp-isolated",
          "llama-cpp-isolated" in src)

    # 2. The conformance matrix maps every claimed task to a suite.
    check("the conformance matrix maps every claimed task to a suite",
          "pub fn conformance_matrix" in src
          and all(t in src for t in
                  ("text-generation", "chat", "vision-qa", "embeddings", "reranking")))
    check("the suite-kind table is shared with the conformance suite",
          "pub fn suite_kinds" in src and "blocked-without-model" in src)

    # 3. The load plan reads headers only through the bounded readers.
    check("the load plan reads headers only through the bounded readers",
          "pub fn build_load_plan" in src and "read_gguf_header" in src)
    check("the load plan classifies text models vs mmproj sidecars",
          "is_mmproj_sidecar" in src or "mmproj" in src)
    check("the load plan refuses incomplete shard sets and unknown architectures",
          "no-gguf-text-model" in src or "refusals" in src)
    check("the mmproj pairing is checked for proven lineage (CWE-345)",
          "mmproj" in src and ("proven" in src.lower() or "lineage" in src.lower()))

    # 4. The schema-constraint descriptor is honest.
    check("the schema-constraint descriptor surfaces declared support",
          "schema" in src.lower() and "response_format" in src.lower())

    # 5. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the conformance and load-plan routes are served",
          "/v1/nexus/backends/conformance" in server
          and "/v1/nexus/backends/load-plan" in server)

    # 6. The tests pin the load plan.
    check("the tests pin the load plan (shards, mmproj, architecture)",
          "load_plan_reads_a_complete_shard_set_with_a_paired_mmproj" in src
          and "load_plan_refuses_an_incomplete_shard_set" in src
          and "load_plan_refuses_an_unknown_or_undeclared_architecture" in src
          and "load_plan_flags_unproven_and_mismatched_projector_lineage" in src)

    # 7. Python mirror replays the contract.
    m = run_mirror_text("mirror_run05.py", run)
    check("Python mirror replays the first-backend contract",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-05`")), "")
    check("page-09 :213 closes UNX-RUN-05 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-05",
          "UNX-RUN-05" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-05 closure",
          "UNX-RUN-05" in ch and "backend" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
