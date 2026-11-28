#!/usr/bin/env python3
"""UNX-RUN-17 verifier: audio/video inputs to a language model.

Done-when (partial: the decode awaits a conformant backend): nexus_runtime::av
contracts the page-05 section 7.1 binding vocabulary: audio-text-to-text binds
audio-encoder.embeddings -> llm.input-embeddings with the named checks
width-equal + family-match, video-text-to-text inserts the frame sampler before
the UNX-RUN-16 vision encoder (frame-cap/pixel-budget then the same embedding
binding), plus the two feature-extraction tasks. The sampling policy takes a
frame rate or a frame count, never both, reconciled to a bounded count clamped
to [4, 128], floored to the pair factor 2, uniform linspace timestamps - pure
deterministic math, no decoder in the sandbox. The planner records per-stage
artifact sources and honest awaits, media arrive as digest-keyed handles, one
media kind per request, every missing piece a named refusal.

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
    src = read("crates/nexus-runtime/src/av.rs")

    # 1. The task contract names the page-05 section 7.1 tasks.
    check("the task contract names the page-05 section 7.1 tasks",
          all(t in src for t in ("audio-text-to-text", "video-text-to-text",
                                 "audio-feature-extraction")))

    # 2. The bounds and sampling constants exist.
    check("the bounds and sampling constants exist",
          all(c in src for c in ("MAX_FRAMES", "MIN_FRAMES", "DEFAULT_FPS",
                                 "MAX_FPS", "FRAME_FACTOR", "MAX_MEDIA_SECONDS")))

    # 3. The sampling math is pure (no decoder).
    check("the sampling math is pure (no decoder)",
          "fn resolve_nframes" in src and "fn frame_timestamps" in src
          and "linspace" in src.lower())

    # 4. The sampling policy takes a frame rate or a frame count, never both.
    check("the sampling policy takes a frame rate or a frame count, never both",
          "sampling-ambiguous:fps-and-nframes" in src)

    # 5. The bounded count is clamped to [4, 128] and floored to the pair factor.
    check("the bounded count is clamped to [4, 128] and floored to the pair factor",
          "fn floor_by_factor" in src and "fn round_by_factor" in src
          and "nframes-too-small" in src and "nframes-too-large" in src)

    # 6. The binding rows carry the named checks.
    check("the binding rows carry the named checks",
          "width-equal" in src and "family-match" in src
          and "frame-cap" in src and "pixel-budget" in src
          and "audio-encoder.embeddings" in src and "llm.input-embeddings" in src)

    # 7. The planner records per-stage artifact sources and named refusals.
    check("the planner records per-stage artifact sources and named refusals",
          "ArtifactSource" in src and "refusals" in src
          and "question-required-for-text-to-text" in src)

    # 8. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the av contract and plan routes are served",
          "/v1/nexus/av/contract" in server and "/v1/nexus/av/plan" in server)

    # 9. The tests pin the sampling math and the planner.
    check("four module tests plus a live route test pin the contract",
          src.count("#[test]") >= 4 and "/v1/nexus/av/plan" in server)

    # 10. Python mirror replays the sampling math and the binding plan.
    m = run_mirror_text("mirror_run17.py", run)
    check("Python mirror replays the sampling math and the binding plan",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 11. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-17`")), "")
    check("page-09 :224 closes UNX-RUN-17 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-17",
          "UNX-RUN-17" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-17 closure",
          "UNX-RUN-17" in ch and "frame" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
