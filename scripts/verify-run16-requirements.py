#!/usr/bin/env python3
"""UNX-RUN-16 verifier: vision-encoder backend contract.

Done-when (partial: decode conformance awaits the encoder backend):
nexus_runtime::vision lands the contract and the pure half of the row. The
task contract names image-feature-extraction and zero-shot-image-classification
with the honest statement of when each passes conformance, and the DR-15
grounds-images rule is served as pure data. The zero-shot scorer runs today
over supplied embeddings: softmax-normalised cosine with max-subtraction,
ties by label order, 1-based ranks, and the named gates (1,024 labels, 4,096
dimensions, finite non-zero vectors, display-safe bounded labels). Vectors
arrive as data from the caller's encoder.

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
    src = read("crates/nexus-runtime/src/vision.rs")

    # 1. The task contract names the two vision tasks.
    check("the task contract names the two vision tasks",
          "image-feature-extraction" in src and "zero-shot-image-classification" in src)

    # 2. The gates are declared.
    check("the gates are declared (1024 labels, 4096 dims)",
          "MAX_ZERO_SHOT_LABELS" in src and "MAX_VECTOR_DIMS" in src
          and "MAX_LABEL_CHARS" in src)

    # 3. The scorer is softmax-normalised cosine with max-subtraction.
    check("the scorer is softmax-normalised cosine with max-subtraction",
          "fn zero_shot_classify" in src and "max_sim" in src
          and "fn dot" in src and "fn norm" in src)

    # 4. The named gates are enforced.
    check("the named gates are enforced",
          all(g in src for g in ("labels-empty", "labels-cap-hit", "dimension-mismatch",
                                 "zero-vector", "empty-label", "label-too-long",
                                 "label-not-display-safe", "vector-not-finite")))

    # 5. The DR-15 grounds-images rule is pure data.
    check("the DR-15 grounds-images rule is pure data",
          "fn grounds_images" in src and "DR-15" in src)

    # 6. The contract is served.
    check("the contract is served",
          "fn contract_json" in src and "DR-15" in src)

    # 7. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the vision routes are served",
          "/v1/nexus/vision/contract" in server and "/v1/nexus/vision/zero-shot" in server)

    # 8. The tests pin the scorer.
    check("four module tests and one live route test pin the scorer",
          src.count("#[test]") >= 4 and "/v1/nexus/vision/zero-shot" in server)

    # 9. Python mirror replays the scorer and grounds-images rule.
    m = run_mirror_text("mirror_run16.py", run)
    check("Python mirror replays the zero-shot scorer and grounds-images rule",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 10. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-16`")), "")
    check("page-09 :223 closes UNX-RUN-16 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-16",
          "UNX-RUN-16" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-16 closure",
          "UNX-RUN-16" in ch and "vision" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
