#!/usr/bin/env python3
# =============================================================================
# File: scripts/workers/voice_clone/knnvc_worker.py
# Purpose: The user-installed voice-cloning worker (kNN-VC, MIT). The runtime
#          starts it as a one-shot isolated child process: it reads a source
#          WAV (speech to convert, usually Piper output) and a reference WAV
#          (the consented voice), and writes the source speech re-voiced in the
#          reference speaker's voice.
# Inputs:  --models: `<models>/voice-clone-knnvc/` (safetensors + JSON only)
#          --code:   a checkout of github.com/bshall/knn-vc (model classes only;
#                    default: `knn-vc` next to this script)
#          --source, --reference: mono PCM16 WAV files in the runtime's scratch
#          --output: where to write the result (mono PCM16, 16 kHz)
# Outputs: the output WAV and one JSON line on stdout: {"ok": true, ...}.
# Trust boundary: the runtime has already applied the content gate and the
#          voice-cloning consent check; this worker never decides policy.
# Security controls:
#   - CWE-502: weights come ONLY from `.safetensors` (no pickle at run time);
#     the manifest digests are checked before loading (CWE-345).
#   - CWE-400: WAV sizes and durations are capped; only PCM16 mono/stereo is
#     accepted (a bounded parser via the `wave` standard module).
#   - The process runs with no network (seccomp in the runtime's GpuHelper
#     profile), a cleared environment and CPU/descriptor limits.
# Dependencies: torch, torchaudio (CPU wheels) and safetensors, in the worker's
#          own virtual environment; the kNN-VC model code (MIT).
# =============================================================================
import argparse
import hashlib
import json
import os
import sys
import wave
from pathlib import Path

MAX_SOURCE_SECONDS = 120.0
MAX_REFERENCE_SECONDS = 60.0
MIN_REFERENCE_SECONDS = 3.0
SR = 16000


def sha256(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def read_wav(path: Path, max_seconds: float):
    """Reads a PCM16 WAV as a float list in [-1, 1] (mono mixdown) and its rate.

    SECURITY: rejects anything that is not 16-bit PCM with 1-2 channels, and
    anything longer than `max_seconds`, before reading the frames (CWE-400).
    """
    with wave.open(str(path), "rb") as w:
        if w.getsampwidth() != 2 or w.getnchannels() not in (1, 2) or w.getcomptype() != "NONE":
            raise ValueError("wav-format-unsupported")
        rate, n, ch = w.getframerate(), w.getnframes(), w.getnchannels()
        if not (8000 <= rate <= 48000) or n == 0 or n / rate > max_seconds:
            raise ValueError("wav-length-or-rate-invalid")
        raw = w.readframes(n)
    import array

    a = array.array("h")
    a.frombytes(raw[: len(raw) // 2 * 2])
    if sys.byteorder == "big":
        a.byteswap()
    if ch == 2:
        samples = [(a[i] + a[i + 1]) / 65536.0 for i in range(0, len(a) - 1, 2)]
    else:
        samples = [s / 32768.0 for s in a]
    return samples, rate


def write_wav(path: Path, samples, rate: int) -> None:
    import array

    a = array.array("h", (max(-32768, min(32767, int(round(s * 32767.0)))) for s in samples))
    if sys.byteorder == "big":
        a.byteswap()
    with wave.open(str(path), "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(2)
        w.setframerate(rate)
        w.writeframes(a.tobytes())


def main() -> int:
    ap = argparse.ArgumentParser(description="kNN-VC voice-cloning worker")
    ap.add_argument("--models", required=True, type=Path)
    ap.add_argument("--code", type=Path, default=Path(__file__).resolve().parent / "knn-vc")
    ap.add_argument("--source", required=True, type=Path)
    ap.add_argument("--reference", required=True, type=Path)
    ap.add_argument("--output", required=True, type=Path)
    ap.add_argument("--topk", type=int, default=4)
    a = ap.parse_args()
    if not 1 <= a.topk <= 16:
        print(json.dumps({"ok": False, "error": "topk-invalid"}))
        return 2

    # SECURITY: check every weight file against the manifest before loading (CWE-345).
    manifest = json.loads((a.models / "MANIFEST.json").read_text())
    for name in ("wavlm-large.safetensors", "hifigan-prematched.safetensors",
                 "wavlm-large.config.json", "hifigan.config.json"):
        if sha256(a.models / name) != manifest["files"].get(name):
            print(json.dumps({"ok": False, "error": "model-digest-mismatch"}))
            return 3

    try:
        src, src_rate = read_wav(a.source, MAX_SOURCE_SECONDS)
        ref, ref_rate = read_wav(a.reference, MAX_REFERENCE_SECONDS)
    except (ValueError, wave.Error, EOFError):
        print(json.dumps({"ok": False, "error": "wav-invalid"}))
        return 4
    if len(ref) / ref_rate < MIN_REFERENCE_SECONDS:
        print(json.dumps({"ok": False, "error": "reference-too-short"}))
        return 4

    sys.path.insert(0, str(a.code))
    import torch
    import torchaudio.functional as AF
    from safetensors.torch import load_file
    from hifigan.models import Generator as HiFiGAN
    from hifigan.utils import AttrDict
    from matcher import KNeighborsVC
    from wavlm.WavLM import WavLM, WavLMConfig

    torch.set_num_threads(max(1, min(8, os.cpu_count() or 1)))
    cfg = json.loads((a.models / "wavlm-large.config.json").read_text())
    wavlm = WavLM(WavLMConfig(cfg))
    wavlm.load_state_dict(load_file(str(a.models / "wavlm-large.safetensors")))
    wavlm.eval()
    h = AttrDict(json.loads((a.models / "hifigan.config.json").read_text()))
    gen = HiFiGAN(h)
    gen.load_state_dict(load_file(str(a.models / "hifigan-prematched.safetensors")))
    gen.eval()
    gen.remove_weight_norm()
    vc = KNeighborsVC(wavlm, gen, h, device="cpu")

    def to16k(samples, rate):
        t = torch.tensor(samples, dtype=torch.float32)[None]
        return AF.resample(t, rate, SR) if rate != SR else t

    with torch.inference_mode():
        query = vc.get_features(to16k(src, src_rate), vad_trigger_level=0)
        matching = vc.get_matching_set([to16k(ref, ref_rate)], vad_trigger_level=0)
        out = vc.match(query, matching, topk=a.topk)
    samples = out.clamp(-1.0, 1.0).tolist()
    write_wav(a.output, samples, SR)
    print(json.dumps({"ok": True, "seconds": round(len(samples) / SR, 3),
                      "reference_frames": int(matching.shape[0])}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
