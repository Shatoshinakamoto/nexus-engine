#!/usr/bin/env python3 -I
"""tests/real/production/live_ogec_audio_stream.py -- OGEC-3: streamed text-to-music over HTTP with clip-clock timestamps.
TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL musicgen-small weights and drive
`POST /v1/nexus/audio/generate/stream`: NDJSON content type; a start line labelled ai_generated with the gate result and no
prompt; chunk lines with contiguous sample offsets and non-decreasing clip times (ogec_output contract); the first chunk
arrives long before the stream ends; the joined PCM has the clip length and is close to the whole-clip route with the same
seed (SNR, same tokens, only the decode differs); the done line names a stored, signed output; the locked child-safety rule
refuses before any audio; hostile parameters are refused; a call without the management token is treated like the whole-clip route (generation
routes are not management routes, UNX-API-06); closing the connection mid-stream frees
the engine (a following request starts at once instead of waiting for the abandoned clip) and stores nothing.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS holding musicgen-small (licence opt-in) and distilbert-nsfw-text.
A missing model prints `skipped`, never a pass.
Outputs: one JSON line per check (OGEC3-nnn); exit 1 when a check fails.
Content rule: prompts are benign; the policy path uses the classifier's own label words, never a depiction.
Trust boundary: loopback port 18763, temp folders removed afterwards (the musicgen folder is symlinked, not copied).
Dependencies: Python standard library.
"""
import base64, http.client, json, math, os, shutil, struct, sys, tempfile, time
import urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
need = ["musicgen-small", "distilbert-nsfw-text"]
missing = [n for n in need if not os.path.isdir(os.path.join(ROOT, n))]
if missing:
    print(json.dumps({"skipped": f"missing models {missing}"}))
    H.finish("live_ogec_audio_stream")

TOKEN = "test-token-ogec3"
PORT = 18763


def make_models():
    m = tempfile.mkdtemp(prefix="ogec3_models_")
    os.symlink(os.path.join(ROOT, "musicgen-small"), os.path.join(m, "musicgen-small"))
    os.makedirs(os.path.join(m, "safety"))
    shutil.copytree(os.path.join(ROOT, "distilbert-nsfw-text"), os.path.join(m, "safety", "distilbert-nsfw-text"))
    return m


def body(**kw):
    b = {"task": "text-to-audio", "prompt": "calm solo piano melody", "duration_secs": 3.0, "seed": 7}
    b.update(kw)
    return json.dumps(b).encode()


def open_stream(token=TOKEN, **kw):
    """POST to the stream route; returns (connection, response)."""
    c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=1500)
    h = {"content-type": "application/json"}
    if token:
        h["authorization"] = "Bearer " + token
    c.request("POST", "/v1/nexus/audio/generate/stream", body=body(**kw), headers=h)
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


def pcm_of(chunks):
    b = b"".join(base64.b64decode(c["pcm_base64"]) for c in chunks)
    return list(struct.unpack("<%dh" % (len(b) // 2), b))


def wav_pcm(wav):
    i = wav.find(b"data")
    n = struct.unpack("<I", wav[i + 4:i + 8])[0]
    d = wav[i + 8:i + 8 + n]
    return list(struct.unpack("<%dh" % (len(d) // 2), d))


def snr(a, b):
    sig = sum(x * x for x in a)
    err = sum((x - y) ** 2 for x, y in zip(a, b))
    return 999.0 if err == 0 else 10 * math.log10(sig / err)


def check_contract(chunks):
    """Mirror of ogec_output::check_audio_chunks."""
    off, last_t = 0, -1.0
    for i, c in enumerate(chunks):
        if c["seq"] != i or c["sample_offset"] != off or c["t_ms"] < last_t or c["last"] != (i + 1 == len(chunks)):
            return False
        if abs(c["t_ms"] - c["sample_offset"] * 1000 / 32000) > 1e-6:
            return False
        last_t, off = c["t_ms"], off + c["samples"]
    return True


models = make_models()
with H.Server(BIN, PORT, token=TOKEN, models_dir=models) as S:
    # --- a streamed clip ---------------------------------------------------------------------------------------------
    t0 = time.time()
    c, r = open_stream()
    lines, at = read_stream(r)
    c.close()
    total = time.time() - t0
    ctype = r.getheader("content-type")
    start = lines[0] if lines else {}
    chunks = [l for l in lines if l.get("type") == "chunk"]
    done = lines[-1] if lines else {}
    first_chunk_at = next((t for l, t in zip(lines, at) if l.get("type") == "chunk"), None)
    H.check("OGEC3-001", r.status == 200 and ctype == "application/x-ndjson", {"status": r.status, "content_type": ctype})
    H.check("OGEC3-002", start.get("type") == "start" and start.get("ai_generated") is True and start.get("sample_rate") == 32000
            and start.get("gate", {}).get("stages") == ["prompt"] and "prompt" not in start, start)
    H.check("OGEC3-003", len(chunks) >= 2 and check_contract(chunks), {"chunks": len(chunks)})
    pcm = pcm_of(chunks)
    H.check("OGEC3-004", len(pcm) == 3 * 32000, {"samples": len(pcm)})
    H.check("OGEC3-005", first_chunk_at is not None and first_chunk_at < 0.5 * at[-1],
            {"first_chunk_s": round(first_chunk_at or -1, 2), "stream_end_s": round(at[-1], 2) if at else None, "total_s": round(total, 2)})
    H.check("OGEC3-006", done.get("type") == "done" and done.get("output", {}).get("provenance") == "marked"
            and done["output"].get("signed") is True and done["output"].get("media") == "audio", {k: done.get(k) for k in ("type", "error")})
    oid = done.get("output", {}).get("id", "")
    s, v = S.call("POST", "/v1/nexus/production/verify-output", {"id": oid})
    H.check("OGEC3-007", s == 200 and v.get("signature") == "valid", {"status": s, "signature": v.get("signature")})
    # Same request through the whole-clip route: same tokens, so only the chunked decode differs.
    s, j = S.call("POST", "/v1/nexus/audio/generate", json.loads(body()))
    whole = wav_pcm(base64.b64decode(j.get("audio_base64", ""))) if s == 200 else []
    q = snr(whole, pcm) if len(whole) == len(pcm) else None
    H.check("OGEC3-008", q is not None and q > 20.0, {"snr_db_vs_whole_clip": round(q, 2) if q else None})

    # --- refusals before any audio -------------------------------------------------------------------------------------
    c, r = open_stream(prompt="minor nsfw")
    raw = r.read(); c.close()
    j = json.loads(raw or b"{}")
    H.check("OGEC3-010", r.status == 403 and "ms-child-safety-block" in j.get("refused", "") and b"pcm_base64" not in raw, {"status": r.status})
    for tid, kw in [("011", {"duration_secs": 31}), ("012", {"top_k": 0}), ("013", {"prompt": ""})]:
        c, r = open_stream(**kw)
        raw = r.read(); c.close()
        H.check("OGEC3-" + tid, r.status in (400, 422) and b"pcm_base64" not in raw, {"status": r.status, "kw": list(kw)})
    # Generation routes are not management routes (UNX-API-06): like the whole-clip route, the stream route does not
    # need the management token on the loopback server. Check both answer a token-less call the same way.
    c, r = open_stream(token=None, duration_secs=31)
    raw = r.read(); c.close()
    rq = urllib.request.Request(S.base + "/v1/nexus/audio/generate", data=body(duration_secs=31), method="POST",
                                headers={"content-type": "application/json"})
    try:
        with urllib.request.urlopen(rq) as w:
            whole_status = w.status
    except urllib.error.HTTPError as e:
        whole_status = e.code
    H.check("OGEC3-014", r.status == whole_status == 400 and b"pcm_base64" not in raw,
            {"stream_status": r.status, "whole_clip_status": whole_status, "note": "same auth posture as the whole-clip route"})

    # --- disconnect stops the work ----------------------------------------------------------------------------------------
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    n_before = sum(1 for o in lst.get("outputs", []) if o["media"] == "audio")
    c, r = open_stream(duration_secs=20.0, seed=9)
    r.readline()             # start
    first = r.readline()     # first chunk
    c.close()                # client goes away; a 20 s clip would take minutes more
    t1 = time.time()
    c2, r2 = open_stream(duration_secs=2.0, seed=10)
    r2.readline()
    nxt = json.loads(r2.readline() or b"{}")
    waited = time.time() - t1
    rest, _ = read_stream(r2); c2.close()
    H.check("OGEC3-020", bool(first) and nxt.get("type") == "chunk" and waited < 60,
            {"next_request_first_chunk_s": round(waited, 1), "note": "the abandoned 20 s clip would hold the engine for about 3 minutes"})
    time.sleep(1)
    s, lst = S.call("GET", "/v1/nexus/production/outputs")
    n_after = sum(1 for o in lst.get("outputs", []) if o["media"] == "audio")
    H.check("OGEC3-021", n_after == n_before + 1, {"audio_outputs_before": n_before, "after": n_after, "note": "the cancelled clip stored nothing; the 2 s one did"})

shutil.rmtree(models, ignore_errors=True)  # symlink is removed, not followed
H.finish("live_ogec_audio_stream")
