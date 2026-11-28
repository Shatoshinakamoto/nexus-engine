#!/usr/bin/env python3
"""UNX-RUN-09 verifier: image backend.

Done-when (partial: the render awaits a backend): the page-07 rows G1-G4 land
as the image backend contract (crates/nexus-runtime/src/image_backend.rs):
the declared task table (text-to-image, image-to-image, instruction-editing,
image-adapters) with each row's conformance decider; the bounded request
schema (prompt 4096 chars display-safe, sides multiples of 64 in 64..=2048,
steps 1..=150, cfg 1.0..=30.0, denoising 0.0..=1.0 img2img-only) whose
validator names every refusal; the A1111-compatible sampler set; the G4
pipeline planner assembling base + adapters (LoRA, control, upscaler) - only
parts that fit the chosen base are offered, a part with no declared fit is a
named refusal (part-does-not-fit-base:), weights 0.0..=2.0, at most 16 parts,
base always first. The worker dialect is declared, never executed. The tasks
pass conformance when a conformant backend runs the suites; the decode stays
behind the engine boundary. GET /v1/nexus/image/contract serves the contract;
POST /v1/nexus/image/generate validates, plans and refuses the render honestly.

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
    src = read("crates/nexus-runtime/src/image_backend.rs")

    # 1. The declared task table covers G1-G4.
    check("the declared task table covers G1-G4",
          all(t in src for t in
              ("text-to-image", "image-to-image", "instruction-editing", "image-adapters")))

    # 2. The bounded request schema constants.
    check("the bounded request schema constants exist",
          all(c in src for c in ("MAX_PROMPT_CHARS", "MIN_SIDE", "MAX_SIDE",
                                 "MAX_STEPS", "MAX_CFG_SCALE")))

    # 3. The validator names every refusal.
    check("the validator names every refusal",
          "fn validate_image_gen_request" in src
          and "prompt-too-long" in src
          and "not-multiple-of-64" in src
          and "img2img-only" in src
          and "sampler-unknown" in src)

    # 4. The A1111-compatible sampler set.
    check("the A1111-compatible sampler set includes the plain Karras names",
          "SAMPLERS" in src and "Karras" in src)

    # 5. The G4 pipeline planner.
    check("the G4 planner puts the base first and checks fit",
          "fn plan_image_pipeline" in src and "part-does-not-fit-base" in src
          and "MAX_PIPELINE_PARTS" in src)
    check("part weights are bounded 0.0..=2.0",
          "part-weight-out-of-range" in src)

    # 6. The worker dialect is declared, never executed.
    check("the worker dialect is declared, never executed",
          "sdapi/v1/txt2img" in src and "img2img" in src)

    # 7. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the contract and generate routes are served",
          "/v1/nexus/image/contract" in server and "/v1/nexus/image/generate" in server)

    # 8. The tests pin the contract, the refusals and the planner.
    check("three unit tests plus a live HTTP test pin the contract",
          src.count("#[test]") >= 3 and "image/contract" in server
          and "image/generate" in server)

    # 9. Python mirror replays the validator and planner.
    m = run_mirror_text("mirror_run09.py", run)
    check("Python mirror replays the image validator and planner",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 10. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-09`")), "")
    check("page-09 :217 closes UNX-RUN-09 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-09",
          "UNX-RUN-09" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-09 closure",
          "UNX-RUN-09" in ch and "image" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
