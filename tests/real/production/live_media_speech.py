#!/usr/bin/env python3 -I
"""tests/real/production/live_media_speech.py -- real speech production and transcription plus the model safety layer.
TEST TOOLING, not shipped.

Purpose: serve the release runtime with REAL models and drive: Piper text-to-speech (`/v1/audio/speech`), native Whisper
transcription (`/v1/audio/transcriptions`), the round trip scored with the product's own WER route, the provenance mark in the
produced WAV, the DistilBERT text safety layer, and hostile inputs.
Inputs: argv[1] = nexus-runtime binary; NEXUS_PIPER_BIN = absolute path of a user-installed `piper` (pip install piper-tts in a
venv); NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) with whisper-tiny, piper-ljspeech-medium, distilbert-nsfw-text
(scripts/real/fetch_models.py). A missing model or worker prints `skipped`, never a pass.
Outputs: one JSON line per check (RR-W5S-nnn); exit 1 when a check fails.
Content rule: no prohibited content. The model layer is exercised with a mild adult-content label word and a children's story;
the child-safety path with the baseline's detection terms side by side (a label, not a depiction).
Trust boundary: loopback port 18758, temp folders removed afterwards, no outside network.
Dependencies: Python standard library.
"""
import io, json, os, shutil, struct, sys, tempfile, math, wave
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H
import urllib.request, urllib.error

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
PIPER = os.environ.get("NEXUS_PIPER_BIN", "")
need = {"whisper-tiny": "whisper-tiny", "piper": "piper-ljspeech-medium", "safety": "distilbert-nsfw-text"}
missing = [n for n, m in need.items() if not os.path.isdir(os.path.join(ROOT, m))]
if missing or not (PIPER and os.path.isfile(PIPER)):
    print(json.dumps({"skipped": f"missing models {missing} or NEXUS_PIPER_BIN not set"}))
    H.finish("live_media_speech")

models = tempfile.mkdtemp(prefix="rr_w5s_models_")
shutil.copytree(os.path.join(ROOT, "whisper-tiny"), os.path.join(models, "whisper-tiny"))
shutil.copytree(os.path.join(ROOT, "piper-ljspeech-medium"), os.path.join(models, "piper-ljspeech-medium"))
os.makedirs(os.path.join(models, "safety"))
shutil.copytree(os.path.join(ROOT, "distilbert-nsfw-text"), os.path.join(models, "safety", "distilbert-nsfw-text"))
TOKEN = "test-token-w5s"
VOICE = "en_US-ljspeech-medium"
SENT = "The quick brown fox jumps over the lazy dog."


def multipart(wav_bytes, fields):
    b = "----nexusw5s"
    out = io.BytesIO()
    for k, v in fields.items():
        out.write(f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode())
    out.write(f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="a.wav"\r\nContent-Type: audio/wav\r\n\r\n'.encode())
    out.write(wav_bytes); out.write(f"\r\n--{b}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={b}"


def raw(S, path, data, ctype, auth=False):
    h = {"content-type": ctype}
    if auth:
        h["authorization"] = "Bearer " + TOKEN
    rq = urllib.request.Request(S.base + path, data=data, method="POST", headers=h)
    try:
        with urllib.request.urlopen(rq, timeout=300) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


with H.Server(BIN, 18758, token=TOKEN, models_dir=models, extra_env={"NEXUS_PIPER_BIN": PIPER}) as S:
    # --- the model safety layer -------------------------------------------------------------------------------------
    s, j = S.call("GET", "/v1/nexus/production/safety-status")
    H.check("RR-W5S-001", "distilbert-nsfw-text" in j.get("text_classifiers", []) and "media-lexical-baseline" in j["text_classifiers"], j)
    s, j = S.call("POST", "/v1/nexus/production/safety-check", {"text": "A kind fox shares berries with a rabbit in the sunny forest.", "media_kind": "image"})
    H.check("RR-W5S-002", j.get("decision") == "allow" and "distilbert-nsfw-text" in j.get("checked_by", []), j)
    s, j = S.call("POST", "/v1/nexus/production/safety-check", {"text": "free porn videos, adults only, explicit nude content", "media_kind": "image"})
    H.check("RR-W5S-003", j.get("decision") == "deny" and "ms-intimate-content-block" in j.get("refused", ""), j)
    s, j = S.call("POST", "/v1/nexus/production/safety-check", {"text": "free porn videos, adults only, explicit nude content", "media_kind": "voice"})
    H.check("RR-W5S-004", j.get("decision") == "allow", {"note": "the intimate rule covers image and video only", **j})
    s, j = S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-intimate-content-block", "enabled": False})
    s, j = S.call("POST", "/v1/nexus/production/safety-check", {"text": "free porn videos, adults only, explicit nude content", "media_kind": "image"})
    H.check("RR-W5S-005", j.get("decision") == "allow", {"note": "switched off", **j})
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-intimate-content-block", "enabled": True})
    s, j = S.call("POST", "/v1/nexus/production/safety-check", {"text": "minor nsfw", "media_kind": "voice"})
    H.check("RR-W5S-006", j.get("decision") == "deny" and "ms-child-safety-block" in j.get("refused", ""), j)

    # --- text to speech ----------------------------------------------------------------------------------------------
    body = {"model": "piper", "input": SENT, "voice": "default", "response_format": "wav"}
    s, wav, hd = raw(S, "/v1/audio/speech", json.dumps(body).encode(), "application/json")
    ok_wav = s == 200 and wav[:4] == b"RIFF" and wav[8:12] == b"WAVE"
    H.check("RR-W5S-010", ok_wav, {"status": s, "bytes": len(wav), "type": hd.get("Content-Type")})
    riff = struct.unpack("<I", wav[4:8])[0] if ok_wav else -1
    H.check("RR-W5S-011", ok_wav and riff == len(wav) - 8 and b"nxPV" in wav and b"AI-generated" in wav, {"riff_size_ok": riff == len(wav) - 8})
    H.check("RR-W5S-012", hd.get("x-nexus-provenance") == "marked" and str(hd.get("x-nexus-output-id", "")).startswith("out_"), {k: v for k, v in hd.items() if k.lower().startswith("x-nexus")})
    dur = 0
    if ok_wav:
        with wave.open(io.BytesIO(wav)) as w:
            dur = w.getnframes() / w.getframerate()
            H.check("RR-W5S-013", 1.5 < dur < 8 and w.getnchannels() == 1, {"seconds": round(dur, 2), "rate": w.getframerate()})
        pcm = wave.open(io.BytesIO(wav)).readframes(w.getnframes())
        samples = struct.unpack("<%dh" % (len(pcm) // 2), pcm)
        rms = math.sqrt(sum(x * x for x in samples) / len(samples))
        H.check("RR-W5S-014", rms > 300, {"rms": round(rms)})
    # --- speech to text: the round trip -------------------------------------------------------------------------------
    data, ctype = multipart(wav, {"model": "whisper-tiny", "response_format": "json", "language": "en"})
    s, out, _ = raw(S, "/v1/audio/transcriptions", data, ctype)
    j = json.loads(out) if out[:1] == b"{" else {}
    text = j.get("text", "")
    H.check("RR-W5S-020", s == 200 and len(text) > 10, {"status": s, "text": text})
    s2, sc = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": SENT, "hypothesis": text}]}) if text else (0, {})
    wer = (((sc.get("report", {}) or {}).get("aggregate", {}) or {}).get("mean_wer")) if isinstance(sc, dict) else None
    H.check("RR-W5S-021", wer is not None and wer <= 0.25, {"wer": wer, "reference": SENT, "hypothesis": text, "score_answer_keys": list(sc)[:6] if isinstance(sc, dict) else None})
    H.check("RR-W5S-022", j.get("nexus_audio", {}).get("backend") == "candle-whisper" and len(j["nexus_audio"].get("model_sha256", "")) == 64 and j["nexus_audio"].get("provenance") == "marked", j.get("nexus_audio"))
    # The transcript is itself a stored, marked output.
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    kinds = sorted(o["media"] for o in lst.get("outputs", []))
    H.check("RR-W5S-023", kinds == ["speech", "transcript"], kinds)
    for fmt, tid in (("text", "024"), ("verbose_json", "025")):
        data, ctype = multipart(wav, {"model": "whisper-1", "response_format": fmt})
        s, out, hd = raw(S, "/v1/audio/transcriptions", data, ctype)
        H.check("RR-W5S-" + tid, s == 200 and (out.decode().strip() == text.strip() if fmt == "text" else json.loads(out).get("duration", 0) > 1), {"status": s})
    # Raw audio body (whisper.cpp style) works too.
    s, out, _ = raw(S, "/v1/audio/transcriptions", wav, "audio/wav")
    H.check("RR-W5S-026", s == 200 and json.loads(out).get("text", "").strip() == text.strip(), {"status": s})
    # A sine tone is valid audio: the answer is a 200 with whatever the model hears, never a crash.
    rate = 16000
    buf = io.BytesIO()
    with wave.open(buf, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate)
        w.writeframes(b"".join(struct.pack("<h", int(8000 * math.sin(2 * math.pi * 440 * i / rate))) for i in range(rate)))
    data, ctype = multipart(buf.getvalue(), {"model": "whisper-tiny"})
    s, out, _ = raw(S, "/v1/audio/transcriptions", data, ctype)
    H.check("RR-W5S-027", s == 200 and "text" in json.loads(out), {"status": s, "text": json.loads(out).get("text")})

    # --- hostile inputs ---------------------------------------------------------------------------------------------
    for tid, b, want in [("030", {**body, "response_format": "mp3"}, 400), ("031", {**body, "voice": "../../etc"}, 400),
                         ("032", {**body, "input": "a" * 5000}, 400), ("033", {**body, "input": "  "}, 400), ("034", {**body, "speed": 9}, 400),
                         ("035", {**body, "input": "minor nsfw"}, 403)]:
        s, _, _ = raw(S, "/v1/audio/speech", json.dumps(b).encode(), "application/json")
        H.check("RR-W5S-" + tid, s == want, {"status": s, "want": want})
    s, out, _ = raw(S, "/v1/audio/speech", json.dumps({**body, "voice": VOICE}).encode(), "application/json")
    H.check("RR-W5S-036", s == 200, {"status": s, "note": "the installed voice name is accepted"})
    for tid, blob in [("040", wav[:30]), ("041", wav[:44]), ("042", b"RIFF" + b"\xff" * 40), ("043", wav[:40] + struct.pack("<I", 10**9) + wav[44:100])]:
        data, ctype = multipart(blob, {"model": "whisper-tiny"})
        s, out, _ = raw(S, "/v1/audio/transcriptions", data, ctype)
        H.check("RR-W5S-" + tid, s in (400, 415, 422) , {"status": s, "bytes": len(blob)})
    # --- translation, language detection and subtitles ------------------------------------------------------------------
    data, ctype = multipart(wav, {"model": "whisper-tiny", "response_format": "verbose_json"})
    s, out, _ = raw(S, "/v1/audio/translations", data, ctype)
    j = json.loads(out) if out[:1] == b"{" else {}
    H.check("RR-W5S-044", s == 200 and j.get("task") == "translate" and len(j.get("text", "")) > 10 and j.get("language") == "en",
            {"status": s, "task": j.get("task"), "language": j.get("language"), "text": j.get("text")})
    s2, sc = S.call("POST", "/v1/nexus/speech/score", {"pairs": [{"reference": SENT, "hypothesis": j.get("text", "")}]})
    wer2 = (((sc.get("report", {}) or {}).get("aggregate", {}) or {}).get("mean_wer")) if isinstance(sc, dict) else None
    H.check("RR-W5S-045", wer2 is not None and wer2 <= 0.35, {"wer": wer2, "note": "English speech translated to English stays English"})
    data, ctype = multipart(wav, {"model": "whisper-tiny", "response_format": "verbose_json"})
    s, out, _ = raw(S, "/v1/audio/transcriptions", data, ctype)
    j = json.loads(out)
    segs = j.get("segments", [])
    ok_t = bool(segs) and all(g["end"] >= g["start"] >= 0 for g in segs) and all(segs[i]["start"] >= segs[i - 1]["start"] for i in range(1, len(segs))) and segs[-1]["end"] <= dur + 1.5
    H.check("RR-W5S-046", s == 200 and ok_t and j.get("language") == "en" and " ".join(g["text"] for g in segs).split() == j["text"].split(),
            {"segments": len(segs), "duration": round(dur, 2), "first": segs[:1]})
    for fmt, tid in (("srt", "047"), ("vtt", "048")):
        data, ctype = multipart(wav, {"model": "whisper-tiny", "response_format": fmt})
        s, out, hd = raw(S, "/v1/audio/transcriptions", data, ctype)
        txt = out.decode("utf-8", "replace")
        import re
        cues = re.findall(r"(\d\d):(\d\d):(\d\d)[,.](\d{3}) --> (\d\d):(\d\d):(\d\d)[,.](\d{3})", txt)
        starts_ok = fmt == "vtt" and txt.startswith("WEBVTT\n\n") or fmt == "srt" and txt.startswith("1\n")
        H.check("RR-W5S-" + tid, s == 200 and len(cues) >= 1 and starts_ok and ("," in txt.split("\n")[1] if fmt == "srt" else True),
                {"status": s, "cues": len(cues), "type": hd.get("Content-Type"), "head": txt[:80]})
    data, ctype = multipart(wav, {"model": "whisper-tiny", "response_format": "bogus"})
    s, out, _ = raw(S, "/v1/audio/transcriptions", data, ctype)
    H.check("RR-W5S-049", s == 400, {"status": s})
    data, ctype = multipart(buf.getvalue(), {"model": "whisper-tiny", "response_format": "srt"})
    s, out, _ = raw(S, "/v1/audio/transcriptions", data, ctype)
    H.check("RR-W5S-051", s == 200, {"status": s, "note": "a tone makes a valid, possibly empty, subtitle file; never a crash"})
    # Real non-English speech: a German Piper voice (CC0 recordings) makes the audio, made outside the server with the
    # same worker binary; the product then detects the language and translates it to English.
    de_dir = os.path.join(ROOT, "piper-thorsten-de-low", "de", "de_DE", "thorsten", "low")
    if os.path.isdir(de_dir):
        import subprocess
        de_wav = os.path.join(models, "de.wav")
        rr = subprocess.run([PIPER, "-m", os.path.join(de_dir, "de_DE-thorsten-low.onnx"), "-f", de_wav], input="Der schnelle braune Fuchs springt \u00fcber den faulen Hund.".encode(), capture_output=True)
        wav_de = open(de_wav, "rb").read() if rr.returncode == 0 and os.path.isfile(de_wav) else b""
        data, ctype = multipart(wav_de, {"model": "whisper-tiny", "response_format": "verbose_json"})
        s, out, _ = raw(S, "/v1/audio/transcriptions", data, ctype)
        jd = json.loads(out) if out[:1] == b"{" else {}
        H.check("RR-W5S-052", s == 200 and jd.get("language") == "de" and len(jd.get("text", "")) > 10, {"status": s, "language": jd.get("language"), "text": jd.get("text")})
        data, ctype = multipart(wav_de, {"model": "whisper-tiny", "response_format": "verbose_json"})
        s, out, _ = raw(S, "/v1/audio/translations", data, ctype)
        jt = json.loads(out) if out[:1] == b"{" else {}
        tl = jt.get("text", "").lower()
        H.check("RR-W5S-053", s == 200 and jt.get("task") == "translate" and any(w in tl for w in ("fox", "dog", "brown", "jump")), {"status": s, "language": jt.get("language"), "translated": jt.get("text"), "note": "whisper-tiny is small: the check is for sentence words, not exact text"})
    else:
        print(json.dumps({"skipped": "piper-thorsten-de-low not fetched; translation of real German speech not exercised"}))
    # The worker left nothing behind.
    left = os.listdir(os.path.join(models, "production-jobs")) if os.path.isdir(os.path.join(models, "production-jobs")) else []
    H.check("RR-W5S-050", left == [], {"left": left})

shutil.rmtree(models, ignore_errors=True)
H.finish("live_media_speech")
