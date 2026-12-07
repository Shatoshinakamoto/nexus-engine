#!/usr/bin/env python3
"""tests/real/production/live_voice_cascade.py -- UNX-RUN-07 voice cascade, run for real (TEST TOOLING, not shipped).

Purpose: prove "speech in -> language model -> speech out" on `POST /v1/nexus/voice/cascade/run` with real models:
  * VC-001 a spoken question (synthesized once by the native VITS voice, so the words are known) goes through the
    cascade: Whisper transcribes it, Qwen2.5-0.5B-Instruct answers, VITS speaks the answer; the transcript matches
    the question (WER <= 0.25), the answer names Paris, the audio is a RIFF/WAVE file, the three stages are timed.
  * VC-002 the spoken answer, transcribed back through Whisper, matches the reply text (WER <= 0.35).
  * VC-003 a real human recording (LibriSpeech test-clean 1089-134686-0001, converted with ffmpeg) is transcribed
    within WER 0.25 of its reference and answered.
  * VC-010..015 hostile requests are refused before any engine runs: bad base64, oversized max_tokens, path-like
    model name, unknown field, uppercase language, and a missing model gives the chat stage's own named refusal.
Inputs: argv: --bin <nexus-runtime> (with `nexus-ollama` beside it), --librispeech <folder with LibriSpeech/test-clean> (optional; VC-003 skips
  without it); NEXUS_REAL_MODELS with whisper-tiny, vits-ljs, distilbert-nsfw-text, qwen2.5-0.5b-instruct-gguf.
Outputs: JSON lines per check; `--out-wav` keeps the VC-001 answer audio.
Trust boundary: loopback only (NIST SC-7); ffmpeg runs with list arguments on a file this script names (CWE-78).
Security: a throw-away management token; models are hard-linked into a temporary folder that is removed afterwards.
Dependencies: Python standard library, ffmpeg (test machine only, VC-003).
"""
import argparse, base64, json, os, shutil, subprocess, sys, tempfile, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--librispeech", default="")
ap.add_argument("--port", type=int, default=18795)
ap.add_argument("--out-wav", default="")
args = ap.parse_args()

ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
NEED = ("whisper-tiny", "vits-ljs", "distilbert-nsfw-text", "qwen2.5-0.5b-instruct-gguf")
for m in NEED:
    if not os.path.isdir(os.path.join(ROOT, m)):
        print(json.dumps({"skipped": f"missing model {m}"}))
        sys.exit(0)
models = tempfile.mkdtemp(prefix="vc_models_")
os.makedirs(os.path.join(models, "safety"))
for m in NEED[:3]:
    dst = os.path.join(models, "safety", m) if m == "distilbert-nsfw-text" else os.path.join(models, m)
    try:
        shutil.copytree(os.path.join(ROOT, m), dst, copy_function=os.link)
    except OSError:
        shutil.copytree(os.path.join(ROOT, m), dst)
# The chat model: the Q8_0 GGUF compiled once to a Q8_0 `.nexus` in the models folder (the chat route serves
# `.nexus`/`.nxm` names). The compiler is the `nexus-ollama` binary next to `--bin` (list arguments, CWE-78).
src = os.path.join(ROOT, "qwen2.5-0.5b-instruct-gguf", "qwen2.5-0.5b-instruct-q8_0.gguf")
compiler = os.path.join(os.path.dirname(os.path.abspath(args.bin)), "nexus-ollama")
subprocess.run([compiler, "compile", src, "--output", os.path.join(models, "qwen-0.5b.nexus"), "--policy", "q8_0"],
               check=True, capture_output=True, timeout=1800)
MODEL = "qwen-0.5b"
QUESTION = "What is the capital city of France? Answer in one short sentence."
SYSTEM = "You are a helpful voice assistant. Answer briefly."


def wer(S, ref, hyp):
    s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": ref, "hypothesis": hyp}]}, timeout=60)
    pairs = j["report"]["pairs"] if "report" in j else j.get("pairs", [])
    return pairs[0]["wer"] if s == 200 and pairs else 9.9


def transcribe(S, wav):
    b = "----nexusvc"
    body = (f'--{b}\r\nContent-Disposition: form-data; name="model"\r\n\r\nwhisper-tiny\r\n'
            f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="a.wav"\r\nContent-Type: audio/wav\r\n\r\n').encode()
    body += wav + f"\r\n--{b}--\r\n".encode()
    s, j = S.call("POST", "/v1/audio/transcriptions", raw=body,
                  headers={"content-type": f"multipart/form-data; boundary={b}"}, timeout=600)
    return j.get("text", "").strip() if s == 200 else ""


def cascade(S, wav, **extra):
    body = {"audio_base64": base64.b64encode(wav).decode(), "model": MODEL, "system": SYSTEM, "max_tokens": 48}
    body.update(extra)
    return S.call("POST", "/v1/nexus/voice/cascade/run", body, timeout=1800)


TOKEN = "test-token-vc"
with H.Server(args.bin, args.port, token=TOKEN, models_dir=models) as S:
    # The spoken question, made once by the native voice (its words are known).
    # H.Server.call parses JSON, so the raw WAV comes from a direct request.
    rq = urllib.request.Request(S.base + "/v1/audio/speech", method="POST", headers={"content-type": "application/json"},
                                data=json.dumps({"model": "vits", "input": QUESTION, "voice": "default",
                                                 "response_format": "wav"}).encode())
    with urllib.request.urlopen(rq, timeout=600) as r:
        q_wav = r.read()
    s, j = cascade(S, q_wav)
    ok = s == 200 and j.get("ok") is True
    audio = base64.b64decode(j.get("audio_base64", "")) if ok else b""
    q_wer = wer(S, QUESTION, j.get("transcript", "")) if ok else 9.9
    H.check("VC-001", ok and q_wer <= 0.25 and "paris" in j.get("reply", "").lower()
            and audio[:4] == b"RIFF" and audio[8:12] == b"WAVE" and [x["stage"] for x in j.get("stages", [])]
            == ["transcribe", "respond", "speak"],
            {"status": s, "transcript": j.get("transcript"), "transcript_wer": q_wer, "reply": j.get("reply"),
             "audio_bytes": len(audio), "stages": j.get("stages"), "error": j.get("error")})
    if args.out_wav and audio:
        with open(args.out_wav, "wb") as f:
            f.write(audio)
    back = transcribe(S, audio) if audio else ""
    rt = wer(S, j.get("reply", ""), back) if back else 9.9
    H.check("VC-002", rt <= 0.35, {"reply": j.get("reply"), "heard_back": back, "wer": rt})

    flac = os.path.join(args.librispeech, "LibriSpeech/test-clean/1089/134686/1089-134686-0001.flac") if args.librispeech else ""
    if flac and os.path.isfile(flac) and shutil.which("ffmpeg"):
        with tempfile.TemporaryDirectory() as td:
            out = os.path.join(td, "a.wav")
            subprocess.run(["ffmpeg", "-loglevel", "error", "-i", flac, "-ac", "1", "-ar", "16000", out],
                           check=True, timeout=120)
            with open(out, "rb") as f:
                human = f.read()
        ref = "STUFF IT INTO YOU HIS BELLY COUNSELLED HIM"
        s, j = cascade(S, human)
        w = wer(S, ref.lower(), j.get("transcript", "").lower()) if s == 200 else 9.9
        H.check("VC-003", s == 200 and j.get("ok") and w <= 0.25 and j.get("reply"),
                {"status": s, "transcript": j.get("transcript"), "wer": w, "reply": j.get("reply"), "error": j.get("error")})
    else:
        print(json.dumps({"skipped": "VC-003 needs --librispeech and ffmpeg"}))

    good = base64.b64encode(q_wav).decode()
    cases = [
        ("VC-010", {"audio_base64": "not base64!", "model": MODEL}, 400, "audio-base64-invalid"),
        ("VC-011", {"audio_base64": good, "model": MODEL, "max_tokens": 9999}, 400, "max-tokens-out-of-range"),
        ("VC-012", {"audio_base64": good, "model": "../../etc/passwd"}, 400, "model-name-invalid"),
        ("VC-013", {"audio_base64": good, "model": MODEL, "extra": 1}, 422, None),
        ("VC-014", {"audio_base64": good, "model": MODEL, "language": "EN"}, 400, "language-invalid"),
    ]
    for tid, body, want, err in cases:
        s, j = S.call("POST", "/v1/nexus/voice/cascade/run", body, timeout=120)
        H.check(tid, s == want and (err is None or str(j.get("error", "")).startswith(err)), {"status": s, "answer": j})
    s, j = S.call("POST", "/v1/nexus/voice/cascade/run", {"audio_base64": good, "model": "no-such-model"}, timeout=600)
    H.check("VC-015", s >= 400 and j.get("stage") == "respond" and j.get("ok") is False, {"status": s, "answer": j})

shutil.rmtree(models, ignore_errors=True)
H.finish("live_voice_cascade")
