#!/usr/bin/env python3 -I
"""tests/real/production/live_ogec_speech_stream.py -- OGEC-6: native text-to-speech over HTTP.
TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL Parler-TTS tiny weights (no Piper worker installed) and drive
  1. `POST /v1/nexus/speech/generate/stream`: NDJSON; a start line labelled ai_generated at 44.1 kHz with the gate
     result and without the input text; chunk lines with contiguous sample offsets and clip-clock times; the first
     chunk long before the end; a done line naming a stored, signed speech output;
  2. the locked child-safety rule refusing before any audio, on the text and on the voice description;
  3. hostile parameters refused with named 400s;
  4. `POST /v1/audio/speech` served in process by the same engine: a marked WAV at 44.1 kHz with the provenance
     header; unsupported speed, voice and format refused;
  5. closing the stream mid-way frees the engine (the next request starts at once) and stores nothing.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS holding parler-tts-tiny and distilbert-nsfw-text.
A missing model prints `skipped`, never a pass.
Outputs: one JSON line per check (OGEC6-nnn); exit 1 when a check fails.
Content rule: texts are benign; the policy path uses the classifier's own label words, never a depiction.
Trust boundary: loopback port 18764, temp folders removed afterwards (the model folder is symlinked, not copied).
Dependencies: Python standard library.
"""
import base64, http.client, json, os, shutil, struct, sys, tempfile, time
import urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
need = ["parler-tts-tiny", "distilbert-nsfw-text"]
missing = [n for n in need if not os.path.isdir(os.path.join(ROOT, n))]
if missing:
    print(json.dumps({"skipped": f"missing models {missing}"}))
    H.finish("live_ogec_speech_stream")

TOKEN = "test-token-ogec6"
PORT = 18764
RATE = 44100
TEXT = "The weather is sunny and warm this afternoon."


def make_models():
    m = tempfile.mkdtemp(prefix="ogec6_models_")
    os.symlink(os.path.join(ROOT, "parler-tts-tiny"), os.path.join(m, "parler-tts-tiny"))
    os.makedirs(os.path.join(m, "safety"))
    shutil.copytree(os.path.join(ROOT, "distilbert-nsfw-text"), os.path.join(m, "safety", "distilbert-nsfw-text"))
    return m


def open_stream(**kw):
    """POST to the speech stream route; returns (connection, response)."""
    b = {"input": TEXT, "seed": 7}
    b.update(kw)
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=1500)
    c.request("POST", "/v1/nexus/speech/generate/stream", body=json.dumps(b).encode(),
              headers={"content-type": "application/json", "authorization": "Bearer " + TOKEN})
    return c, c.getresponse()


def read_stream(r):
    """Reads NDJSON lines; returns (lines, arrival seconds per line)."""
    t0 = time.time()
    lines, at = [], []
    while True:
        raw = r.readline()
        if not raw:
            break
        lines.append(json.loads(raw))
        at.append(time.time() - t0)
    return lines, at


def check_contract(chunks):
    """Mirror of ogec_output::check_audio_chunks plus the clip-clock rule at 44.1 kHz."""
    off, last_t = 0, -1.0
    for i, c in enumerate(chunks):
        if c["seq"] != i or c["sample_offset"] != off or c["t_ms"] < last_t or c["last"] != (i + 1 == len(chunks)):
            return False
        if abs(c["t_ms"] - c["sample_offset"] * 1000 / RATE) > 1e-6:
            return False
        if len(base64.b64decode(c["pcm_base64"])) != 2 * c["samples"]:
            return False
        last_t, off = c["t_ms"], off + c["samples"]
    return True


def speech(body):
    """POST /v1/audio/speech; returns (status, headers, bytes)."""
    rq = urllib.request.Request(f"http://127.0.0.1:{PORT}/v1/audio/speech", data=json.dumps(body).encode(),
                                method="POST", headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=1500) as w:
            return w.status, dict(w.headers), w.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


models = make_models()
with H.Server(BIN, PORT, token=TOKEN, models_dir=models) as S:
    # --- a streamed sentence -------------------------------------------------------------------------------------
    c, r = open_stream()
    lines, at = read_stream(r)
    c.close()
    ctype = r.getheader("content-type")
    start = lines[0] if lines else {}
    chunks = [l for l in lines if l.get("type") == "chunk"]
    done = lines[-1] if lines else {}
    first_chunk_at = next((t for l, t in zip(lines, at) if l.get("type") == "chunk"), None)
    H.check("OGEC6-001", r.status == 200 and ctype == "application/x-ndjson", {"status": r.status, "content_type": ctype})
    H.check("OGEC6-002", start.get("type") == "start" and start.get("ai_generated") is True and start.get("sample_rate") == RATE
            and start.get("gate", {}).get("stages") == ["prompt"] and TEXT not in json.dumps(start),
            {k: start.get(k) for k in ("type", "model", "sample_rate", "ai_generated")})
    total = sum(ch["samples"] for ch in chunks)
    H.check("OGEC6-003", len(chunks) >= 2 and check_contract(chunks), {"chunks": len(chunks), "samples": total})
    H.check("OGEC6-004", 1.0 < total / RATE < 30.0, {"audio_s": round(total / RATE, 2)})
    H.check("OGEC6-005", first_chunk_at is not None and first_chunk_at < 0.5 * at[-1],
            {"first_chunk_s": round(first_chunk_at or -1, 2), "stream_end_s": round(at[-1], 2) if at else None})
    out = done.get("output", {})
    H.check("OGEC6-006", done.get("type") == "done" and out.get("provenance") == "marked" and out.get("signed") is True
            and out.get("media") == "speech", {"type": done.get("type"), "media": out.get("media"), "error": done.get("error")})
    s, v = S.call("POST", "/v1/nexus/production/verify-output", {"id": out.get("id", "")})
    H.check("OGEC6-007", s == 200 and v.get("signature") == "valid", {"status": s, "signature": v.get("signature")})

    # --- refusals before any audio -------------------------------------------------------------------------------
    for tid, kw in [("010", {"input": "minor nsfw"}), ("011", {"description": "minor nsfw"})]:
        c, r = open_stream(**kw)
        raw = r.read(); c.close()
        j = json.loads(raw or b"{}")
        H.check("OGEC6-" + tid, r.status == 403 and "ms-child-safety-block" in j.get("refused", "") and b"pcm_base64" not in raw,
                {"status": r.status, "field": list(kw)})
    for tid, kw in [("012", {"input": ""}), ("013", {"input": "a" * 601}), ("014", {"temperature": 3}),
                    ("015", {"max_seconds": 31}), ("016", {"description": "d" * 301})]:
        c, r = open_stream(**kw)
        raw = r.read(); c.close()
        H.check("OGEC6-" + tid, r.status in (400, 422) and b"pcm_base64" not in raw, {"status": r.status, "kw": list(kw)})

    # --- the OpenAI-shaped route on the native engine ------------------------------------------------------------
    st, hd, wav = speech({"model": "tts-1", "input": "Good morning.", "voice": "default", "response_format": "wav"})
    hl = {k.lower(): v for k, v in hd.items()}
    rate = struct.unpack("<I", wav[24:28])[0] if st == 200 and wav[:4] == b"RIFF" else None
    H.check("OGEC6-020", st == 200 and rate == RATE and hl.get("x-nexus-provenance") == "marked" and bool(hl.get("x-nexus-output-id")),
            {"status": st, "sample_rate": rate, "provenance": hl.get("x-nexus-provenance")})
    bad = [speech({"model": "tts-1", "input": "Hi.", "voice": "default", "response_format": "wav", "speed": 1.5})[0],
           speech({"model": "tts-1", "input": "Hi.", "voice": "alloy", "response_format": "wav"})[0],
           speech({"model": "tts-1", "input": "Hi.", "voice": "default", "response_format": "mp3"})[0]]
    H.check("OGEC6-021", bad == [400, 400, 400], {"speed_voice_format_status": bad})
    st, _, raw = speech({"model": "tts-1", "input": "minor nsfw", "voice": "default", "response_format": "wav"})
    H.check("OGEC6-022", st == 403 and raw[:4] != b"RIFF", {"status": st})

    # --- disconnect stops the work ------------------------------------------------------------------------------
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    n_before = sum(1 for o in lst.get("outputs", []) if o["media"] == "speech")
    long_text = ("Once upon a time there was a quiet village by the sea, where the people fished every morning "
                 "and sang songs in the evening while the sun went down behind the hills.")
    c, r = open_stream(input=long_text, seed=9)
    r.readline()             # start
    first = r.readline()     # first chunk
    c.close()                # client goes away; the long sentence would take minutes more
    t1 = time.time()
    c2, r2 = open_stream(input="Thank you.", seed=10)
    r2.readline()
    nxt = json.loads(r2.readline() or b"{}")
    waited = time.time() - t1
    rest, _ = read_stream(r2); c2.close()
    H.check("OGEC6-030", bool(first) and nxt.get("type") == "chunk" and waited < 60,
            {"next_request_first_chunk_s": round(waited, 1)})
    time.sleep(1)
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    n_after = sum(1 for o in lst.get("outputs", []) if o["media"] == "speech")
    H.check("OGEC6-031", n_after == n_before + 1, {"speech_outputs_before": n_before, "after": n_after,
                                                    "note": "the cancelled sentence stored nothing; the short one did"})

shutil.rmtree(models, ignore_errors=True)  # symlink is removed, not followed
H.finish("live_ogec_speech_stream")
