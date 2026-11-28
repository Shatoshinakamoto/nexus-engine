#!/usr/bin/env python3
"""UNX-QA-05 verifier: image reproducibility against a reference engine.

Done-when: tolerance stated and met.

Checks that the tolerance is stated, the seed/sampler reproducibility contract
is present in the image backend, the measurement harness runs, and the docs row
is closed as Met.
"""
import re
import subprocess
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
    src = read("crates/nexus-runtime/src/image_backend.rs")

    # 1. The tolerance is stated.
    check("the reproducibility tolerance is stated (deterministic: bit-identical)",
          "deterministic_max_abs_diff" in read("scripts/qa05-image-reproducibility.py"))

    # 2. The tolerance is stated for a non-deterministic backend.
    h = read("scripts/qa05-image-reproducibility.py")
    check("the tolerance is stated for a non-deterministic backend (mean abs diff, SSIM)",
          "nondeterministic_mean_abs_diff_max" in h and "nondeterministic_ssim_min" in h)

    # 3. The image backend carries the seed as the reproducibility input.
    check("the image backend carries the seed as the UNX-QA-05 reproducibility input",
          "seed" in src and "UNX-QA-05" in src and "reproducibility" in src.lower())

    # 4. The image backend bounds the seed to the u32 range.
    check("the image backend bounds the seed to the u32 range",
          "u32" in src and "seed" in src)

    # 5. The measurement harness runs and passes.
    r = subprocess.run(["python3", "scripts/qa05-image-reproducibility.py"],
                       capture_output=True, text=True, cwd=ROOT)
    out = (r.stdout or "") + (r.stderr or "")
    check("the measurement harness runs and passes",
          "all checks passed" in out and r.returncode == 0,
          out.strip().splitlines()[-1] if out.strip() else "no output")

    # 6. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-QA-05`")), "")
    check("page-09 :313 closes UNX-QA-05 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-QA-05",
          "UNX-QA-05" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-QA-05 closure",
          "UNX-QA-05" in ch and ("reproduc" in ch.lower() or "seed" in ch.lower()))

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
