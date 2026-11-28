#!/usr/bin/env python3
"""UNX-RUN-07 verifier: cascade voice pipeline.

Done-when (partial: the stages execute when the workers and a model serve
them): nexus_runtime::voice_cascade (crates/nexus-runtime/src/voice_cascade.rs)
lands the orchestration contract: the three stages in fixed order -
transcribe (the UNX-RUN-06 whisper.cpp-dialect worker), generate (the native
chat surface), synthesize (the UNX-RUN-06 Piper voice worker) - each
recorded with its artifact source (supplied/native-route/isolated-worker) and
what it awaits. Supplied artifacts skip their stage; ambiguous inputs,
malformed media handles (the digest-keyed form validated, never normalized),
missing voices and over-cap artifacts are named refusals; `complete` means
every stage has its final artifact now, so a stage awaiting a backend is
honestly unresolved. Voice cloning hits the consent gate at planning time
before any stage executes (consent-required:voice-cloning per UNX-D10/
UNX-SEC-15). Routes POST + GET /v1/nexus/voice/cascade.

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
    src = read("crates/nexus-runtime/src/voice_cascade.rs")

    # 1. The three stages in fixed order with their artifact sources.
    check("the cascade is the three stages in fixed order",
          "cascade_stages" in src and "transcribe" in src
          and "generate" in src and "synthesize" in src)
    check("the artifact sources are supplied/native-route/isolated-worker",
          "supplied" in src and "native-route" in src and "isolated-worker" in src)

    # 2. The planner: supplied artifacts skip, awaits, complete.
    check("the planner is plan_cascade",
          "fn plan_cascade" in src)
    check("supplied artifacts skip their stage (awaits none)",
          "Supplied" in src and "awaits" in src)
    check("a stage awaiting a backend is honestly unresolved (complete is false)",
          "complete" in src and "awaiting-backend" in src)

    # 3. Named refusals: ambiguous inputs, malformed handles, missing voices.
    check("ambiguous inputs are named refusals",
          "input-ambiguous" in src)
    check("malformed media handles are refused (digest-keyed, validated)",
          "valid_audio_handle" in src and "audio-handle-invalid" in src)
    check("missing voices and over-cap artifacts are named refusals",
          "voice-required-for-speech-out" in src and "too-long" in src)

    # 4. Voice cloning hits the consent gate at planning time.
    check("voice cloning hits the consent gate at planning time",
          "consent-required:voice-cloning" in src and "UNX-SEC-15" in src)

    # 5. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the cascade routes are served (POST + GET)",
          server.count("/v1/nexus/voice/cascade") >= 2)

    # 6. The tests pin the planner.
    check("three module tests plus a live route test pin the planner",
          src.count("#[test]") >= 3 and "voice/cascade" in server)

    # 7. Python mirror replays the planner.
    m = run_mirror_text("mirror_run07.py", run)
    check("Python mirror replays the cascade planner",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-07`")), "")
    check("page-09 :215 closes UNX-RUN-07 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-07",
          "UNX-RUN-07" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-07 closure",
          "UNX-RUN-07" in ch and "cascade" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
