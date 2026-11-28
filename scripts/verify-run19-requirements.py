#!/usr/bin/env python3
"""UNX-RUN-19 verifier: speech backend comparison and the recorded choice.

Done-when: the comparison with licence, platform and model-coverage columns is
page 06, section 5.3: whisper.cpp (MIT, permissive end to end, not native
streaming) is the ASR first candidate; sherpa-onnx (Apache-2.0, native
streaming, the widest platform matrix, per-model licence checks) the streaming
alternative; Piper is not bundlable (GPL-3.0-or-later engine; espeak-ng
GPL-3.0-or-later travels inside the archives through piper-phonemize), so TTS
stays user-installed connections per UNX-D13/UNX-D6 with Kokoro-82M and Kitten
TTS (Apache-2.0 weights via sherpa-onnx) as the phonemizer-question candidates
to verify at UNX-RUN-06; the phonemizer is recorded as a required auxiliary
carrying espeak-ng GPL-3.0-or-later transitively; llama.cpp's server speech
routes are recorded as not found in the fetched sources. The choice is the
owner's to confirm at the UNX-RUN-06 gate (UNX-RUN-06 is merged).

Checks the catalog section, the comparison columns, the recorded choice, and
the docs row closure.
"""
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
    cat = read("docs/roadmap/universal-nxm/06-ecosystem-software-catalog.md")

    # 1. Section 5.3 is the speech backend comparison and recorded choice.
    idx = cat.find("### 5.3 Speech backend comparison")
    check("section 5.3 is the speech backend comparison and recorded choice",
          idx != -1)

    sec = cat[idx: idx + 6000] if idx != -1 else ""

    # 2. The comparison columns: licence, platform, model-coverage.
    check("the comparison has licence, platform and model-coverage columns",
          "Licence (code · weights)" in sec and "Platforms" in sec and "Model coverage" in sec)

    # 3. The runtimes are compared: whisper.cpp, sherpa-onnx, Piper, Kokoro,
    #    and llama.cpp marked not-found.
    check("the comparison rows cover the runtimes",
          all(r in sec for r in ("whisper.cpp", "sherpa-onnx", "Piper",
                                 "Kokoro-82M", "llama.cpp server")))

    # 4. The recorded choice: whisper.cpp is the ASR first candidate.
    check("whisper.cpp is recorded as the ASR first candidate",
          "whisper.cpp" in sec and "ASR first backend candidate" in sec)

    # 5. sherpa-onnx is the streaming alternative.
    check("sherpa-onnx is recorded as the streaming alternative",
          "sherpa-onnx" in sec and "Streaming ASR alternative" in sec)

    # 6. Piper is not bundlable (GPL + espeak-ng).
    check("Piper is recorded as not bundlable (GPL + espeak-ng)",
          "Not bundlable" in sec or "not bundlable" in sec
          and "espeak-ng" in sec and "GPL" in sec)

    # 7. The phonemizer is a required auxiliary with its licence.
    check("the phonemizer is recorded as a required auxiliary with its licence",
          "phonemizer" in sec and "required auxiliary" in sec
          and "GPL-3.0-or-later" in sec)

    # 8. llama.cpp speech routes are recorded as not found, not assumed.
    check("llama.cpp speech routes are recorded as not found, not assumed",
          "not found" in sec and "not-found" in sec)

    # 9. Kokoro-82M and Kitten TTS are the phonemizer-question candidates.
    check("Kokoro-82M and Kitten TTS are the phonemizer-question candidates",
          "Kokoro-82M" in sec and "Kitten TTS" in sec)

    # 10. The choice gate is UNX-RUN-06, which is merged.
    row = read("docs/roadmap/universal-nxm/09-roadmap-goals-and-tasks.md")
    run06 = next((l for l in row.splitlines()
                  if l.strip().startswith("| `UNX-RUN-06`")), "")
    check("the choice gate UNX-RUN-06 is closed as Met",
          "**Met on 2026-11-28" in run06)

    # 11. The docs row is closed as Met.
    run19 = next((l for l in row.splitlines()
                  if l.strip().startswith("| `UNX-RUN-19`")), "")
    check("page-09 :227 closes UNX-RUN-19 with a Met marker",
          "**Met on 2026-11-28" in run19)
    rs = read("docs/ROADMAP_STATUS.md")
    check("ROADMAP_STATUS closes UNX-RUN-19",
          "UNX-RUN-19" in rs and "Met" in rs)
    ch = read("docs/CHANGELOG.md")
    check("CHANGELOG carries the UNX-RUN-19 closure",
          "UNX-RUN-19" in ch and "speech" in ch.lower())

    print(f"\n# {len(passes)}/{len(passes) + len(failures)} checks passed")
    if failures:
        print("\nFailures:")
        for n, d in failures:
            print(f"  - {n}: {d}")
        sys.exit(1)


if __name__ == "__main__":
    main()
