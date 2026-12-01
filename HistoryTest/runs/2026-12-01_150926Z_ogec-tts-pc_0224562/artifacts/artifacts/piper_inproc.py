"""OGEC-6 supplementary Piper timing, in process (model loaded once, CPU ONNX Runtime).

Purpose: the CLI timing in piper_time.ps1 includes Python start and model load on every
call; NEXUS reports load separately (load_ms). This measures load once, then per sentence
time to first audio chunk and total synthesis time, 3 repeats, so the two engines can be
compared on synthesis alone. Writes one JSON line per run to stdout; no files written.
Security: fixed benign sentences; model path from argv (local file the person installed);
no network, no GPU (Piper uses the CPU provider unless use_cuda is set).
Dependency: piper-tts 1.8.0 (installed in the A: venv for this run only).
"""
import json
import sys
import time

from piper import PiperVoice

SENTENCES = [
    "The quick brown fox jumps over the lazy dog.",
    "Please turn off the kitchen lights before you go to bed.",
    "Our meeting starts at nine thirty tomorrow morning.",
]


def main() -> None:
    t0 = time.perf_counter()
    voice = PiperVoice.load(sys.argv[1])
    load_ms = (time.perf_counter() - t0) * 1000
    for n, text in enumerate(SENTENCES, 1):
        for rep in range(1, 4):
            start = time.perf_counter()
            first = None
            samples = 0
            rate = 22050
            for chunk in voice.synthesize(text):
                if first is None:
                    first = (time.perf_counter() - start) * 1000
                samples += len(chunk.audio_int16_bytes) // 2
                rate = chunk.sample_rate
            total = (time.perf_counter() - start) * 1000
            audio_s = samples / rate
            print(json.dumps({"engine": "piper-1.8.0-ljspeech-medium-inproc", "sentence": n, "rep": rep,
                              "load_ms": round(load_ms, 1), "first_audio_ms": round(first, 1),
                              "total_ms": round(total, 1), "audio_s": round(audio_s, 3),
                              "rtf": round(total / 1000 / audio_s, 4)}))


if __name__ == "__main__":
    main()
