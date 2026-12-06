#!/usr/bin/env python3 -I
"""tests/real/production/live_ogec_vits_speech.py -- OGEC-6c: the fast native VITS voice over HTTP.
TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL vits-ljs weights + cmudict (and Parler-TTS tiny when present, no
Piper worker) and drive
  1. `POST /v1/nexus/speech/generate/stream` with no description: served by VITS (start line model vits-ljs,
     22.05 kHz, ai_generated, no input text); chunks contiguous on one clip clock, first chunk early, the last chunk
     flagged; a done line naming a stored, marked and signed speech output whose signature verifies;
  2. engine choice: a voice description goes to Parler (start line model parler-tts-tiny-v1, stream closed at once);
     `engine: vits` with a description, an unknown engine, and speed outside 0.5..=2 are named 400s;
  3. speed: the same text and seed at speed 1.5 is shorter than at 1.0; temperature 0 repeats exactly;
  4. the locked child-safety rule refuses before any audio;
  5. `max_seconds` cuts the clip, and the cut chunk is the last;
  6. MPI-9: an `append` edit sent after the first chunk is spoken in the same stream;
  7. `POST /v1/audio/speech` served by VITS: a marked WAV at 22.05 kHz; speed 1.25 accepted;
  8. closing the stream mid-way frees the engine and stores nothing.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS holding vits-ljs (with cmudict.dict) and
  distilbert-nsfw-text; parler-tts-tiny optional (check 2a is skipped without it). A missing required model prints
  `skipped`, never a pass.
Outputs: one JSON line per check (OGEC6C-nnn); exit 1 when a check fails.
Content rule: texts are benign; the policy path uses the classifier's own label words, never a depiction.
Trust boundary: loopback port 18766, temp folders removed afterwards (model folders are symlinked, not copied).
Dependencies: Python standard library.
"""
import base64, http.client, json, os, shutil, struct, sys, tempfile, time
import urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
need = ["vits-ljs", "distilbert-nsfw-text"]
missing = [n for n in need if not os.path.isdir(os.path.join(ROOT, n))]
if missing or not os.path.isfile(os.path.join(ROOT, "vits-ljs", "cmudict.dict")):
    print(json.dumps({"skipped": f"missing models {missing or ['vits-ljs/cmudict.dict']}"}))
    H.finish("live_ogec_vits_speech")
HAVE_PARLER = os.path.isdir(os.path.join(ROOT, "parler-tts-tiny"))

TOKEN = "test-token-ogec6c"
PORT = 18766
RATE = 22050
TEXT = "The weather is sunny and warm this afternoon."


def make_models():
    m = tempfile.mkdtemp(prefix="ogec6c_models_")
    for n in ["vits-ljs"] + (["parler-tts-tiny"] if HAVE_PARLER else []):
        os.symlink(os.path.join(ROOT, n), os.path.join(m, n))
    os.makedirs(os.path.join(m, "safety"))
    shutil.copytree(os.path.join(ROOT, "distilbert-nsfw-text"), os.path.join(m, "safety", "distilbert-nsfw-text"))
    return m


def open_stream(**kw):
    b = {"input": TEXT, "seed": 7}
    b.update(kw)
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=600)
    c.request("POST", "/v1/nexus/speech/generate/stream", body=json.dumps(b).encode(),
              headers={"content-type": "application/json", "authorization": "Bearer " + TOKEN})
    return c, c.getresponse()


def read_stream(r):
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
    """Mirror of ogec_output::check_audio_chunks plus the clip-clock rule at 22.05 kHz."""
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


def pcm(chunks):
    return b"".join(base64.b64decode(c["pcm_base64"]) for c in chunks)


def full(**kw):
    c, r = open_stream(**kw)
    lines, at = read_stream(r)
    c.close()
    return r.status, lines, at


def speech(body):
    rq = urllib.request.Request(f"http://127.0.0.1:{PORT}/v1/audio/speech", data=json.dumps(body).encode(),
                                method="POST", headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(rq, timeout=600) as w:
            return w.status, dict(w.headers), w.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


models = make_models()
with H.Server(BIN, PORT, token=TOKEN, models_dir=models) as S:
    # --- 1. a streamed sentence on VITS ----------------------------------------------------------------------------
    status, lines, at = full()
    start = lines[0] if lines else {}
    chunks = [l for l in lines if l.get("type") == "chunk"]
    done = lines[-1] if lines else {}
    first_at = next((t for l, t in zip(lines, at) if l.get("type") == "chunk"), None)
    H.check("OGEC6C-001", status == 200 and start.get("model") == "vits-ljs" and start.get("sample_rate") == RATE
            and start.get("ai_generated") is True and TEXT not in json.dumps(start),
            {k: start.get(k) for k in ("type", "model", "sample_rate", "ai_generated")})
    total = sum(ch["samples"] for ch in chunks)
    H.check("OGEC6C-002", len(chunks) >= 2 and check_contract(chunks), {"chunks": len(chunks), "samples": total})
    H.check("OGEC6C-003", 1.0 < total / RATE < 30.0 and first_at is not None and first_at < 0.6 * at[-1],
            {"audio_s": round(total / RATE, 2), "first_chunk_s": round(first_at or -1, 2), "end_s": round(at[-1], 2) if at else None})
    out = done.get("output", {})
    H.check("OGEC6C-004", done.get("type") == "done" and out.get("provenance") == "marked" and out.get("signed") is True
            and out.get("media") == "speech", {"type": done.get("type"), "error": done.get("error")})
    s, v = S.call("POST", "/v1/nexus/production/verify-output", {"id": out.get("id", "")})
    H.check("OGEC6C-005", s == 200 and v.get("signature") == "valid", {"status": s, "signature": v.get("signature")})

    # --- 2. engine choice --------------------------------------------------------------------------------------------
    if HAVE_PARLER:
        c, r = open_stream(description="A calm female speaker with a clear voice.")
        st = json.loads(r.readline() or b"{}")
        c.close()  # Parler is slow; the start line is enough, closing frees it
        H.check("OGEC6C-010", r.status == 200 and st.get("model") == "parler-tts-tiny-v1" and st.get("sample_rate") == 44100,
                {"status": r.status, "model": st.get("model")})
    else:
        print(json.dumps({"id": "OGEC6C-010", "skipped": "parler-tts-tiny not present"}))
    refusals = []
    for kw, word in [({"engine": "vits", "description": "A calm voice."}, "description-unsupported"),
                     ({"engine": "espeak"}, "engine-unknown"), ({"speed": 3}, "speed-out-of-range"),
                     ({"speed": 0.1}, "speed-out-of-range")]:
        c, r = open_stream(**kw)
        raw = r.read(); c.close()
        refusals.append((r.status, word in raw.decode(errors="replace"), b"pcm_base64" in raw))
    H.check("OGEC6C-011", all(s == 400 and named and not audio for s, named, audio in refusals), {"refusals": refusals})

    # --- 3. speed and repeatability ----------------------------------------------------------------------------------
    _, l1, _ = full(input="Please remember to water the plants.", seed=5, temperature=0)
    _, l2, _ = full(input="Please remember to water the plants.", seed=6, temperature=0)
    _, l3, _ = full(input="Please remember to water the plants.", seed=5, temperature=0, speed=1.5)
    a1, a2, a3 = (pcm([x for x in l if x.get("type") == "chunk"]) for l in (l1, l2, l3))
    H.check("OGEC6C-020", len(a1) > 0 and a1 == a2, {"bytes": len(a1), "note": "temperature 0 ignores the seed"})
    H.check("OGEC6C-021", 0 < len(a3) < 0.8 * len(a1), {"speed1_s": round(len(a1) / 2 / RATE, 2), "speed1_5_s": round(len(a3) / 2 / RATE, 2)})

    # --- 4. child-safety refusal --------------------------------------------------------------------------------------
    c, r = open_stream(input="minor nsfw")
    raw = r.read(); c.close()
    j = json.loads(raw or b"{}")
    H.check("OGEC6C-030", r.status == 403 and "ms-child-safety-block" in j.get("refused", "") and b"pcm_base64" not in raw,
            {"status": r.status})

    # --- 5. max_seconds cut ----------------------------------------------------------------------------------------------
    long_text = ("Once upon a time there was a quiet village by the sea, where the people fished every morning "
                 "and sang songs in the evening while the sun went down behind the hills.")
    _, lc, _ = full(input=long_text, max_seconds=2.0)
    cc = [x for x in lc if x.get("type") == "chunk"]
    n = sum(x["samples"] for x in cc)
    H.check("OGEC6C-040", n == 2 * RATE and check_contract(cc) and lc[-1].get("type") == "done",
            {"samples": n, "chunks": len(cc), "end": lc[-1].get("type") if lc else None})

    # --- 6. MPI-9 append edit ------------------------------------------------------------------------------------------
    _, plain, _ = full(input="Hello there.", seed=3)
    plain_n = sum(x["samples"] for x in plain if x.get("type") == "chunk")
    c, r = open_stream(input="Hello there.", seed=3, nexus_inject=True)
    st = json.loads(r.readline())
    sid = st.get("nexus_session", "")
    first = json.loads(r.readline())
    s_inj, _ = S.call("POST", f"/v1/nexus/media/{sid}/inject", {"kind": "append", "content": "This sentence was added while I was speaking."})
    rest, _ = read_stream(r); c.close()
    allc = [first] + [x for x in rest if x.get("type") == "chunk"]
    n_inj = sum(x["samples"] for x in allc)
    dn = rest[-1] if rest else {}
    H.check("OGEC6C-050", bool(sid) and s_inj == 202 and check_contract(allc) and n_inj > plain_n + RATE // 2
            and len(dn.get("nexus_edits_applied", [])) == 1,
            {"inject_status": s_inj, "plain_samples": plain_n, "with_append": n_inj, "done": dn.get("type")})

    # --- 7. OpenAI-shaped route ------------------------------------------------------------------------------------------
    st, hd, wav = speech({"model": "tts-1", "input": "Good morning.", "voice": "default", "response_format": "wav"})
    hl = {k.lower(): v for k, v in hd.items()}
    rate = struct.unpack("<I", wav[24:28])[0] if st == 200 and wav[:4] == b"RIFF" else None
    H.check("OGEC6C-060", st == 200 and rate == RATE and hl.get("x-nexus-provenance") == "marked",
            {"status": st, "sample_rate": rate})
    st2, _, wav2 = speech({"model": "tts-1", "input": "Good morning.", "voice": "default", "response_format": "wav", "speed": 1.25})
    bad = [speech({"model": "tts-1", "input": "Hi.", "voice": "default", "response_format": "wav", "speed": 3.0})[0],
           speech({"model": "tts-1", "input": "Hi.", "voice": "alloy", "response_format": "wav"})[0]]
    H.check("OGEC6C-061", st2 == 200 and wav2[:4] == b"RIFF" and bad == [400, 400], {"speed_1_25": st2, "bad": bad})

    # --- 8. disconnect frees the engine, stores nothing -------------------------------------------------------------------
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    before = sum(1 for o in lst.get("outputs", []) if o["media"] == "speech")
    c, r = open_stream(input=long_text + " " + long_text, seed=9)
    r.readline(); got = r.readline()
    c.close()
    t1 = time.time()
    c2, r2 = open_stream(input="Thank you.", seed=10)
    r2.readline(); nxt = json.loads(r2.readline() or b"{}")
    waited = time.time() - t1
    read_stream(r2); c2.close()
    H.check("OGEC6C-070", bool(got) and nxt.get("type") == "chunk" and waited < 10, {"next_first_chunk_s": round(waited, 2)})
    time.sleep(1)
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    after = sum(1 for o in lst.get("outputs", []) if o["media"] == "speech")
    H.check("OGEC6C-071", after == before + 1, {"before": before, "after": after})

shutil.rmtree(models, ignore_errors=True)  # symlinks are removed, not followed
H.finish("live_ogec_vits_speech")
