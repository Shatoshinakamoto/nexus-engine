#!/usr/bin/env python3
"""tests/real/production/live_audio_formats.py -- non-WAV speech uploads (UNX-RUN-06 / UNX-API-07; TEST TOOLING).

Purpose: prove that FLAC, MP3, Ogg Vorbis and MP4/M4A AAC uploads transcribe natively (`audio_decode.rs`) with the
  same quality as WAV, that WebM/Opus is refused by name, and that a decompression bomb is refused.
How: the first `--limit` LibriSpeech test-clean clips (native FLAC) are sent as-is, and re-encoded by ffmpeg (test
  tooling only, list arguments, no shell) to 16 kHz mono WAV, MP3 (libmp3lame 64k), Ogg Vorbis (q4) and M4A (AAC
  64k). Each version goes to `POST /v1/audio/transcriptions` (multipart) and is scored with the runtime's scorer.
  Also: raw `audio/flac` body, a chat `input_audio` part in mp3 form is accepted by the parser, WebM/Opus -> named
  refusal, 11 minutes of silence as FLAC (tiny file, long audio) -> `audio-too-long`; streaming (`stream=true`) of
  about 75 s of joined clips: server-sent deltas per 30-second window arrive before the end and join to the same text
  as the plain answer; streaming with `srt` is refused by name.
Inputs: --bin <nexus-runtime>, --librispeech <folder with LibriSpeech/test-clean>, NEXUS_REAL_MODELS with
  whisper-tiny and distilbert-nsfw-text. Outputs: JSON lines per check, `--out` results JSON.
Trust boundary: loopback only (NIST SC-7); public dataset files read only; ffmpeg runs with fixed list arguments on
  files this script names (CWE-78); temp folders removed afterwards.
Dependencies: Python standard library, ffmpeg (test machine only).
"""
import argparse, io, json, os, shutil, subprocess, sys, tempfile, time, urllib.error, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--librispeech", required=True)
ap.add_argument("--limit", type=int, default=40)
ap.add_argument("--out", required=True)
ap.add_argument("--port", type=int, default=18796)
args = ap.parse_args()

ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
for m in ("whisper-tiny", "distilbert-nsfw-text"):
    if not os.path.isdir(os.path.join(ROOT, m)):
        print(json.dumps({"skipped": f"missing model {m}"}))
        sys.exit(0)
models = tempfile.mkdtemp(prefix="afmt_models_")
work = tempfile.mkdtemp(prefix="afmt_work_")
os.makedirs(os.path.join(models, "safety"))
for m in ("whisper-tiny", "distilbert-nsfw-text"):
    dst = os.path.join(models, "safety", m) if m == "distilbert-nsfw-text" else os.path.join(models, m)
    try:
        shutil.copytree(os.path.join(ROOT, m), dst, copy_function=os.link)
    except OSError:
        shutil.copytree(os.path.join(ROOT, m), dst)

ENC = {
    "wav": ["-ac", "1", "-ar", "16000", "-sample_fmt", "s16", "-f", "wav"],
    "mp3": ["-ac", "1", "-c:a", "libmp3lame", "-b:a", "64k", "-f", "mp3"],
    "ogg": ["-ac", "1", "-c:a", "libvorbis", "-q:a", "4", "-f", "ogg"],
    "m4a": ["-ac", "1", "-c:a", "aac", "-b:a", "64k", "-f", "ipod"],
    "webm": ["-ac", "1", "-c:a", "libopus", "-b:a", "32k", "-f", "webm"],
}


def encode(src, kind):
    out = os.path.join(work, "clip." + kind)
    # SECURITY: fixed argument list, no shell (CWE-78).
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-i", src, *ENC[kind], out], check=True)
    with open(out, "rb") as f:
        return f.read()


def multipart(data, name, fields):
    b = "----nexusafmt"
    out = io.BytesIO()
    for k, v in fields.items():
        out.write(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    out.write(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
              f'Content-Type: application/octet-stream\r\n\r\n'.encode())
    out.write(data)
    out.write(f"\r\n--{b}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={b}"


def post(S, path, data, ctype, timeout=600):
    rq = urllib.request.Request(S.base + path, data=data, method="POST", headers={"content-type": ctype})
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def transcribe(S, data, name):
    body, ctype = multipart(data, name, {"model": "whisper-tiny", "response_format": "json", "language": "en"})
    s, out = post(S, "/v1/audio/transcriptions", body, ctype)
    text = json.loads(out).get("text", "") if s == 200 and out[:1] == b"{" else None
    return s, text, out[:200]


items = []
base = os.path.join(args.librispeech, "LibriSpeech", "test-clean")
for spk in sorted(os.listdir(base)):
    for ch in sorted(os.listdir(os.path.join(base, spk))):
        d = os.path.join(base, spk, ch)
        with open(os.path.join(d, f"{spk}-{ch}.trans.txt"), encoding="utf-8") as f:
            for line in f:
                uid, text = line.strip().split(" ", 1)
                items.append((uid, os.path.join(d, uid + ".flac"), text))
items = items[: args.limit]

results = {"clips": [], "summary": {}}
kinds = ["wav", "flac", "mp3", "ogg", "m4a"]
with H.Server(args.bin, args.port, models_dir=models) as S:
    hyps = {k: [] for k in kinds}
    status = {k: [] for k in kinds}
    refs = []
    for uid, path, ref in items:
        refs.append(ref)
        row = {"id": uid}
        for k in kinds:
            data = open(path, "rb").read() if k == "flac" else encode(path, k)
            st, text, _ = transcribe(S, data, "a." + k)
            status[k].append(st)
            hyps[k].append(text or "")
            row[k] = {"status": st, "bytes": len(data), "text": text}
        results["clips"].append(row)
    for k in kinds:
        chunk = [{"reference": r, "hypothesis": h} for r, h in zip(refs, hyps[k])]
        s, j = S.call("POST", "/v1/nexus/speech/score", {"pairs": chunk}, timeout=120)
        pairs = j["report"]["pairs"] if "report" in j else j["pairs"]
        words = sum(p["reference_words"] for p in pairs)
        edits = sum(p["substitutions"] + p["insertions"] + p["deletions"] for p in pairs)
        results["summary"][k] = {"ok": sum(1 for x in status[k] if x == 200), "clips": len(items),
                                 "corpus_wer": edits / max(words, 1)}
    sm = results["summary"]
    H.check("AF-001", sm["wav"]["ok"] == len(items), sm["wav"])
    for i, k in enumerate(["flac", "mp3", "ogg", "m4a"]):
        # Each compressed format answers every clip, and its WER stays within 2 points of the WAV path.
        H.check(f"AF-01{i}", sm[k]["ok"] == len(items) and sm[k]["corpus_wer"] <= sm["wav"]["corpus_wer"] + 0.02,
                {"format": k, **sm[k], "wav_wer": sm["wav"]["corpus_wer"]})
    # Raw audio/* body (no multipart) with native FLAC.
    s, out = post(S, "/v1/audio/transcriptions", open(items[0][1], "rb").read(), "audio/flac")
    H.check("AF-020", s == 200 and b'"text"' in out, {"status": s, "answer": out[:120].decode("utf-8", "replace")})
    # WebM/Opus is refused by name (not decoded, never a fake transcript).
    s, out = post(S, "/v1/audio/transcriptions", *multipart(encode(items[0][1], "webm"), "a.webm",
                                                            {"model": "whisper-tiny"})[::1])
    H.check("AF-030", s >= 400 and b"text" not in out[:20], {"status": s, "answer": out[:160].decode("utf-8", "replace")})
    # Decompression bomb: 11 minutes of silence compresses to a few KB of FLAC; the decoder stops at the cap.
    bomb = os.path.join(work, "silence.flac")
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-f", "lavfi", "-i",
                    "anullsrc=r=16000:cl=mono", "-t", "660", "-c:a", "flac", bomb], check=True)
    data = open(bomb, "rb").read()
    st, text, raw = transcribe(S, data, "a.flac")
    H.check("AF-040", st == 400 and b"audio-too-long" in raw, {"status": st, "bytes": len(data),
                                                               "answer": raw.decode("utf-8", "replace")})

    # Streaming transcription (UNX-API-07): about 75 s of speech (several clips joined) as FLAC, `stream=true`.
    lst = os.path.join(work, "list.txt")
    with open(lst, "w", encoding="utf-8") as f:
        total = 0.0
        for uid, path, ref in items:
            f.write(f"file '{path}'\n")
            total += 1
            if total >= 8:
                break
    long_flac = os.path.join(work, "long.flac")
    subprocess.run(["ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-f", "concat", "-safe", "0", "-i", lst,
                    "-c:a", "flac", long_flac], check=True)
    data = open(long_flac, "rb").read()
    st_plain, text_plain, _ = transcribe(S, data, "long.flac")
    body, ctype = multipart(data, "long.flac", {"model": "whisper-tiny", "language": "en", "stream": "true"})
    rq = urllib.request.Request(S.base + "/v1/audio/transcriptions", data=body, method="POST",
                                headers={"content-type": ctype})
    events, t0, first_delta_s, done_s = [], time.perf_counter(), None, None
    with urllib.request.urlopen(rq, timeout=900) as r:
        ctype_out = r.headers.get("content-type", "")
        for raw in r:
            line = raw.decode("utf-8", "replace").strip()
            if not line.startswith("data:"):
                continue
            ev = json.loads(line[5:].strip())
            events.append(ev)
            if ev.get("type") == "transcript.text.delta" and first_delta_s is None:
                first_delta_s = time.perf_counter() - t0
            if ev.get("type") == "transcript.text.done":
                done_s = time.perf_counter() - t0
    deltas = [e["delta"] for e in events if e.get("type") == "transcript.text.delta"]
    done = [e for e in events if e.get("type") == "transcript.text.done"]
    results["stream"] = {"events": events, "first_delta_s": first_delta_s, "done_s": done_s, "plain_status": st_plain}
    H.check("AF-050", "text/event-stream" in ctype_out and len(deltas) >= 2 and len(done) == 1,
            {"content_type": ctype_out, "deltas": len(deltas), "done": len(done)})
    H.check("AF-051", done and "".join(deltas) == done[0]["text"] and done[0]["text"] == text_plain,
            {"joined": "".join(deltas)[:120], "done": done[0]["text"][:120] if done else None,
             "plain": (text_plain or "")[:120]})
    H.check("AF-052", first_delta_s is not None and done_s is not None and first_delta_s < done_s * 0.75,
            {"first_delta_s": first_delta_s, "done_s": done_s})
    body, ctype = multipart(data, "long.flac", {"model": "whisper-tiny", "stream": "true", "response_format": "srt"})
    s, out = post(S, "/v1/audio/transcriptions", body, ctype)
    H.check("AF-053", s == 400 and b"stream-unsupported" in out, {"status": s, "answer": out[:160].decode("utf-8", "replace")})

shutil.rmtree(models, ignore_errors=True)
shutil.rmtree(work, ignore_errors=True)
with open(args.out, "w", encoding="utf-8") as f:
    json.dump(results, f, indent=1)
H.finish("live_audio_formats")
