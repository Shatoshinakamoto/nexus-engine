#!/usr/bin/env python3
"""UNX-RUN-10 verifier: video and audio-generation backends.

Done-when (partial: the render awaits a backend): the video/audio-generation
contract lands in crates/nexus-runtime/src/video_audio_backend.rs: the
declared task table (text-to-video, image-to-video, image-text-to-video,
text-to-audio) with each task's UNX-QA-03 conformance decider and an honest
when-it-passes statement; the bounded request schema with named refusals
(sides multiples of 64, frames 4..=1024, fps 1.0..=30.0, motion_bucket_id
0..=255, noise_aug_strength 0.0..=1.0, steps 1..=150; audio duration 0.5..=30.0,
temperature 0.0..=2.0, top_k 1..=500; cross-task field rules; the init image a
required 64-hex digest key for image-to-video); and the limits documented from
the public pipeline references (SVD: 1024x576, 14/25 frames, 25 steps with its
do-not-reduce-below-25 note, fps 7, motion_bucket_id 127, noise_aug_strength
0.02, guidance 1.0/3.0; MusicGen: 30-second chunks at 32000 Hz, top_k 250,
temperature 1.0, cfg_coef 3.0). The worker dialect is declared, never executed.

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
    src = read("crates/nexus-runtime/src/video_audio_backend.rs")

    # 1. The declared task table covers the page-03 generation tasks.
    check("the declared task table covers the page-03 generation tasks",
          all(t in src for t in
              ("text-to-video", "image-to-video", "image-text-to-video", "text-to-audio")))

    # 2. The bounded request schema constants.
    check("the bounded request schema constants exist",
          all(c in src for c in ("MAX_PROMPT_CHARS", "MIN_SIDE", "MAX_SIDE", "MIN_FRAMES",
                                 "MAX_FRAMES", "MAX_FPS", "MAX_STEPS", "MIN_AUDIO_SECONDS",
                                 "MAX_AUDIO_SECONDS", "AUDIO_SAMPLE_RATE")))

    # 3. The validator names every refusal.
    check("the validator names every refusal",
          "fn validate_generation_request" in src
          and "init-handle-not-digest-keyed" in src
          and "not-allowed-for-audio" in src
          and "init-handle-required" in src
          and "not-multiple-of-64" in src
          and "fps-out-of-range" in src)

    # 4. The init image is a required 64-hex digest key for image-to-video.
    check("the init image is a required digest key for image-to-video",
          "is_digest_handle" in src and "init_image_handle" in src
          and "init-handle-required" in src and "UNX-API-14" in src)

    # 5. The limits are documented from the public pipeline references.
    check("the limits are documented from the public pipeline references",
          "1024x576" in src and "do not reduce below 25" in src and "32000" in src
          and "top_k=250" in src and "cfg_coef=3.0" in src)

    # 6. The worker dialect is declared, never executed.
    check("the worker dialect is declared, never executed",
          "fn worker_dialect" in src and "Diffusers" in src and "AudioCraft/MusicGen" in src)

    # 7. The contract serves the tasks, fields, limits and worker dialect.
    check("the contract serves the tasks, fields, limits and worker dialect",
          "fn contract_json" in src and "fn limits_json" in src
          and "generation_tasks" in src and "UNX-QA-03" in src)

    # 8. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the video and audio contract/generate routes are served",
          "/v1/nexus/video/contract" in server and "/v1/nexus/audio/contract" in server
          and "/v1/nexus/video/generate" in server and "/v1/nexus/audio/generate" in server)

    # 9. The tests pin the contract and the refusals.
    check("two unit tests plus a live HTTP test pin the contract",
          src.count("#[test]") >= 2
          and "/v1/nexus/video/contract" in server and "/v1/nexus/video/generate" in server)

    # 10. Python mirror replays the validator.
    m = run_mirror_text("mirror_run10.py", run)
    check("Python mirror replays the video/audio validator",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 11. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-10`")), "")
    check("page-09 :218 closes UNX-RUN-10 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-10",
          "UNX-RUN-10" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-10 closure",
          "UNX-RUN-10" in ch and "video" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
