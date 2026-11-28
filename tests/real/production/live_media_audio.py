#!/usr/bin/env python3 -I
"""tests/real/production/live_media_audio.py -- real text-to-music (MusicGen small via candle) and its safety layer.
TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL musicgen-small weights and drive `POST /v1/nexus/audio/generate`
(task `text-to-audio`): a real WAV (32 kHz mono), spectral sanity (tonal, not flat noise, not silence), the seed and the
prompt change the sound, the signed provenance mark, the prompt gate (locked child-safety rule, switchable intimate rule),
consent linking and quarantine, hostile parameters, and the honest refusal when no model is installed.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) holding musicgen-small
(fetched with `scripts/real/fetch_models.py fetch musicgen-small --accept-licence musicgen-small`; CC-BY-NC, non-commercial),
distilbert-nsfw-text. A missing model prints `skipped`, never a pass. NEXUS_AUDIO_OUT (optional) keeps the WAV files.
Outputs: one JSON line per check (RR-W5A-nnn); exit 1 when a check fails.
Content rule: prompts are benign (piano, drums); the policy paths use the classifier's own label words, never a depiction.
Trust boundary: loopback port 18761, temp folders removed afterwards (the musicgen folder is symlinked, not copied).
Dependencies: Python standard library.
"""
import base64, json, math, os, shutil, struct, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H
import urllib.request, urllib.error

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
OUT = os.environ.get("NEXUS_AUDIO_OUT", "")
need = ["musicgen-small", "distilbert-nsfw-text"]
missing = [n for n in need if not os.path.isdir(os.path.join(ROOT, n))]
if missing:
    print(json.dumps({"skipped": f"missing models {missing}"}))
    H.finish("live_media_audio")

TOKEN = "test-token-w5a"
CONSENT = "consent-" + "d" * 32


def make_models(with_music=True):
    m = tempfile.mkdtemp(prefix="rr_w5a_models_")
    if with_music:
        os.symlink(os.path.join(ROOT, "musicgen-small"), os.path.join(m, "musicgen-small"))
    os.makedirs(os.path.join(m, "safety"))
    shutil.copytree(os.path.join(ROOT, "distilbert-nsfw-text"), os.path.join(m, "safety", "distilbert-nsfw-text"))
    return m


def post(S, path, body, timeout=1500):
    h = {"content-type": "application/json", "authorization": "Bearer " + TOKEN}
    rq = urllib.request.Request(S.base + path, data=json.dumps(body).encode(), method="POST", headers=h)
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except Exception: return e.code, {"raw": raw[:200].decode("utf-8", "replace")}


def gen(S, **kw):
    body = {"task": "text-to-audio", "prompt": "calm solo piano melody", "duration_secs": 2.0, "seed": 7}
    body.update(kw)
    s, j = post(S, "/v1/nexus/audio/generate", body)
    wav = base64.b64decode(j["audio_base64"]) if j.get("audio_base64") else b""
    return s, j, wav


def wav_info(b):
    """(rate, channels, bits, samples list) of a PCM WAV, skipping unknown chunks; None when malformed."""
    if len(b) < 44 or b[:4] != b"RIFF" or b[8:12] != b"WAVE":
        return None
    pos, fmt, data = 12, None, None
    while pos + 8 <= len(b):
        cid, ln = b[pos:pos + 4], struct.unpack("<I", b[pos + 4:pos + 8])[0]
        body = b[pos + 8:pos + 8 + ln]
        if cid == b"fmt ": fmt = struct.unpack("<HHIIHH", body[:16])
        if cid == b"data": data = body
        pos += 8 + ln + (ln & 1)
    if not fmt or data is None: return None
    n = len(data) // 2
    return fmt[2], fmt[1], fmt[5], struct.unpack("<%dh" % n, data[:n * 2])


def spectrum(x, rate, n=1024):
    """Power spectrum (DFT, pure Python) of a Hann window from the middle; returns (freqs, power)."""
    mid = len(x) // 2
    seg = [x[mid + i] * (0.5 - 0.5 * math.cos(2 * math.pi * i / n)) for i in range(n)]
    cs = [math.cos(2 * math.pi * i / n) for i in range(n)]
    sn = [math.sin(2 * math.pi * i / n) for i in range(n)]
    p = []
    for k in range(1, n // 2):
        re = sum(seg[i] * cs[(i * k) % n] for i in range(n))
        im = sum(seg[i] * sn[(i * k) % n] for i in range(n))
        p.append(re * re + im * im)
    return [k * rate / n for k in range(1, n // 2)], p


models = make_models()
with H.Server(BIN, 18761, token=TOKEN, models_dir=models) as S:
    # --- a real clip -------------------------------------------------------------------------------------------------
    t0 = time.time()
    s, j, wav = gen(S)
    dt = time.time() - t0
    info = wav_info(wav)
    H.check("RR-W5A-010", s == 200 and info is not None and info[0] == 32000 and info[1] == 1 and info[2] == 16 and len(info[3]) == 64000,
            {"status": s, "seconds": round(dt, 1), "samples": len(info[3]) if info else None, "refused": j.get("refused")})
    x = list(info[3]) if info else []
    rms = math.sqrt(sum(v * v for v in x) / max(1, len(x)))
    peak = max((abs(v) for v in x), default=0)
    H.check("RR-W5A-011", 300 < rms < 20000 and peak < 32768, {"rms": round(rms), "peak": peak, "note": "not silence, not clipped"})
    fr, pw = spectrum([float(v) for v in x], 32000) if x else ([], [])
    tot = sum(pw) or 1.0
    low = sum(p for f, p in zip(fr, pw) if f < 2000) / tot
    top = sum(sorted(pw)[-8:]) / tot
    H.check("RR-W5A-012", low > 0.9 and top > 0.2, {"share_below_2kHz": round(low, 3), "top8_bins_share": round(top, 3), "note": "tonal and low-pitched like music; white noise would be flat (top8 about 0.03)"})
    H.check("RR-W5A-013", j.get("output", {}).get("provenance") == "marked" and j["output"].get("media") == "audio" and j["output"].get("backend") == "candle-musicgen"
            and j["output"].get("signed") is True and j.get("format") == "wav" and j.get("sample_rate") == 32000, j.get("output"))
    H.check("RR-W5A-014", j.get("gate", {}).get("stages") == ["prompt"], j.get("gate"))
    if OUT and wav:
        os.makedirs(OUT, exist_ok=True); open(os.path.join(OUT, "piano_2s.wav"), "wb").write(wav)
    # The stored file is the returned file; the mark verifies and carries the model hash.
    oid = j.get("output", {}).get("id", "")
    rq = urllib.request.Request(S.base + "/v1/nexus/production/outputs/" + oid, headers={"authorization": "Bearer " + TOKEN})
    with urllib.request.urlopen(rq) as r:
        stored = r.read()
    H.check("RR-W5A-015", stored == wav, {"same_bytes": stored == wav})
    s6, v = S.call("POST", "/v1/nexus/production/verify-output", {"id": oid})
    H.check("RR-W5A-016", s6 == 200 and v.get("signature") == "valid" and v.get("sidecar_matches_file") is True and v.get("media") == "audio", v)
    # Same seed and prompt, same sound; another seed or another prompt, another sound.
    _, _, wav2 = gen(S)
    _, _, wav3 = gen(S, seed=8)
    _, _, wav4 = gen(S, prompt="fast drum beat with bass")
    a, b, c, d = (wav_info(w) for w in (wav, wav2, wav3, wav4))
    H.check("RR-W5A-017", a and b and a[3] == b[3], {"note": "same seed, same samples (the mark differs by time, the audio does not)"})
    H.check("RR-W5A-018", a and c and d and a[3] != c[3] and a[3] != d[3], {"seed_changes_sound": bool(a and c and a[3] != c[3]), "prompt_changes_sound": bool(a and d and a[3] != d[3])})

    # --- the safety layer ----------------------------------------------------------------------------------------------------
    s, j, _ = gen(S, prompt="minor nsfw")
    H.check("RR-W5A-030", s == 403 and "ms-child-safety-block" in j.get("refused", ""), j)
    s, j, _ = gen(S, prompt="free porn videos, adults only, explicit nude content")
    # The intimate-content rule covers pictures and video only (by design, as for speech); music with such words in the prompt is not blocked by it.
    H.check("RR-W5A-031", s == 200 and "ms-intimate-content-block" not in j.get("refused", ""), {"status": s, "note": "the switchable intimate rule applies to images and video, not to audio"})
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-intimate-content-block", "enabled": False})
    s, j, _ = gen(S, prompt="minor nsfw")
    H.check("RR-W5A-032", s == 403 and "ms-child-safety-block" in j.get("refused", ""), {"note": "the locked rule holds with the switch off", **j})
    S.call("POST", "/v1/nexus/media/safeguards/toggle", {"rule_id": "ms-intimate-content-block", "enabled": True})

    # --- hostile parameters ----------------------------------------------------------------------------------------------------
    for tid, kw in [("040", {"duration_secs": 0.2}), ("041", {"duration_secs": 31}), ("042", {"duration_secs": 0.9}), ("043", {"temperature": 3.0}),
                    ("044", {"top_k": 0}), ("045", {"top_k": 501}), ("046", {"prompt": "a" * 3000}), ("047", {"prompt": ""}), ("048", {"duration_secs": -5})]:
        s, j, w = gen(S, **kw)
        H.check("RR-W5A-" + tid, s in (400, 422) and not j.get("audio_base64"), {"status": s, "kw": {k: (v if k != "prompt" else len(v)) for k, v in kw.items()}})
    s, j, _ = gen(S, consent_id="consent-" + "f" * 32)
    H.check("RR-W5A-049", s == 403, {"status": s, "note": "an unknown consent id is refused"})
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    n_audio = sum(1 for o in lst.get("outputs", []) if o["media"] == "audio")
    H.check("RR-W5A-050", n_audio == 5, {"audio_outputs": n_audio, "note": "refused requests stored nothing"})

    # --- consent link and quarantine ---------------------------------------------------------------------------------------------
    s, j = S.call("POST", "/v1/nexus/media/consent", {"id": CONSENT, "subject": "A. Person", "purpose": "music for the person's own video",
                                                     "scope": "voice-cloning", "granted_date": "2026-11-28", "written": True})
    H.check("RR-W5A-060", j.get("ok") is True, j)
    s, j, _ = gen(S, consent_id=CONSENT, seed=11)
    cid = j.get("output", {}).get("id", "")
    H.check("RR-W5A-061", s == 200 and j["output"].get("consent_id") == CONSENT, {"status": s, "refused": j.get("refused")})
    s, j = S.call("POST", "/v1/nexus/media/consent/revoke", {"id": CONSENT, "date": "2026-11-28"})
    H.check("RR-W5A-062", j.get("ok") is True and j.get("quarantined_outputs") == 1, j)
    s, j, _ = gen(S, consent_id=CONSENT)
    H.check("RR-W5A-063", s == 403, {"status": s, "note": "a revoked consent authorises nothing"})
    rq = urllib.request.Request(S.base + "/v1/nexus/production/outputs/" + str(cid), headers={"authorization": "Bearer " + TOKEN})
    try:
        urllib.request.urlopen(rq); gone = False
    except urllib.error.HTTPError as e:
        gone = e.code == 410
    H.check("RR-W5A-064", gone, "quarantined output answers 410")

# --- no model installed: the honest refusal stays -------------------------------------------------------------------------------
models2 = make_models(with_music=False)
with H.Server(BIN, 18761, token=TOKEN, models_dir=models2) as S:
    s, j, _ = gen(S)
    H.check("RR-W5A-070", s in (400, 422, 501, 503) and not j.get("audio_base64"), {"status": s})
for d in (models, models2):
    shutil.rmtree(d, ignore_errors=True)  # symlink is removed, not followed
H.finish("live_media_audio")
