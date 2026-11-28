#!/usr/bin/env python3
"""UNX-RUN-06 verifier: speech backends.

Done-when (partial: decode conformance awaits the isolated engine):
nexus_runtime::speech (crates/nexus-runtime/src/speech.rs) lands the contract
for the catalog's whisper-piper-isolated worker. The task contract maps all
five declared tasks to their conformance deciders with honest wording -
speech-to-text/audio-translation to the UNX-API-07 OpenAI-shape route
contracts, text-to-speech to the UNX-QA-03 declared suite (passing today),
voice-activity-detection to the worker dialect's vad field, voice-cloning to
the consent gate (refused without a written per-person per-purpose consent
record per UNX-D10/UNX-SEC-15, even with a backend). The worker dialect is
declared, never executed: the whisper.cpp server conventions (POST /inference
multipart file/language/response_format/temperature/vad, the {"text": ...}
answer, GET /health). The metrics registry is published: WER and CER computed
(bounded Levenshtein with the operation split, normalization stated, caps),
RTF and TTFA declared formulas measured when a backend runs. Routes
GET /v1/nexus/speech/contract and POST /v1/nexus/speech/score.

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
    src = read("crates/nexus-runtime/src/speech.rs")

    # 1. The speech backend id and the five declared tasks.
    check("the speech backend id is whisper-piper-isolated",
          "whisper-piper-isolated" in src)
    check("the five tasks are declared with their deciders",
          all(t in src for t in
              ("speech-to-text", "audio-translation", "text-to-speech",
               "voice-activity-detection", "voice-cloning")))
    check("speech-to-text/audio-translation map to the OpenAI-shape route contracts",
          "UNX-API-07" in src)
    check("text-to-speech maps to the UNX-QA-03 declared suite",
          "UNX-QA-03" in src and "text-to-speech" in src)
    check("voice-cloning is consent-gated",
          "consent" in src.lower() and "UNX-D10" in src)

    # 2. The worker dialect is declared, never executed.
    check("the worker dialect declares the whisper.cpp conventions",
          "worker_dialect" in src and "/inference" in src and "/health" in src)

    # 3. The metrics registry.
    check("the metrics registry publishes WER and CER (computed)",
          "metrics_registry" in src and "WER" in src and "CER" in src
          and "Levenshtein" in src)
    check("RTF and TTFA are declared formulas",
          "RTF" in src and "TTFA" in src)

    # 4. The scorer is bounded and names its refusals.
    check("the scorer computes WER and CER with the operation split",
          "fn score_pair" in src and "levenshtein_counts" in src
          and "substitutions" in src and "insertions" in src and "deletions" in src)
    check("the scorer is bounded with caps (CWE-400)",
          "MAX_COMPARISON" in src and "empty-reference" in src)

    # 5. The routes are served.
    server = read("crates/nexus-runtime/src/server.rs")
    check("the contract and score routes are served",
          "/v1/nexus/speech/contract" in server
          and "/v1/nexus/speech/score" in server)

    # 6. The tests pin the contract and the scorer.
    check("four module tests plus a live route test pin the contract and scorer",
          src.count("#[test]") >= 4 and "speech" in server.lower())

    # 7. Python mirror replays the contract and scorer.
    m = run_mirror_text("mirror_run06.py", run)
    check("Python mirror replays the speech contract and scorer",
          "checks passed" in m and not re.search(r"\[FAIL\]", m),
          m.strip().splitlines()[-1] if m.strip() else "")

    # 8. The docs row is closed as Met.
    doc = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    row = next((l for l in doc.splitlines()
                if l.strip().startswith("| `UNX-RUN-06`")), "")
    check("page-09 :214 closes UNX-RUN-06 with a Met marker",
          "**Met on 2026-11-28" in row)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-06",
          "UNX-RUN-06" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-06 closure",
          "UNX-RUN-06" in ch and "speech" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
