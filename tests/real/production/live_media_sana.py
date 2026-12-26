#!/usr/bin/env python3 -I
"""tests/real/production/live_media_sana.py -- native Sana-Sprint through the real server (LTX-E31). TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL Sana-Sprint folder and the picture safety classifier, and drive the two picture
routes: which engine paints with the switch on and off, a 1,024-pixel picture, its provenance mark, repeatable seeds, the
prompt gate, refusals of everything the model does not do, the media job planner around it (LTX-E33), and fail-closed
behaviour without a classifier.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) holding sana-sprint-0.6b (its
text model is under the Gemma Terms of Use: `fetch_models.py fetch sana-sprint-0.6b --allow-large --accept-licence
sana-sprint-0.6b`) and vit-nsfw-image. A missing model prints `skipped`, never a pass. NEXUS_IMAGE_OUT (optional) = an
existing folder for the painted PNGs.
Outputs: one JSON line per check (RR-SANA-nnn); exit 1 when a check fails.
Content rule: benign prompts only; the policy path uses the classifier's own label words, never a depiction.
Trust boundary: loopback port 18797 with a token (NIST AC-3); the models folder is made of hard links beside the originals
(the engine refuses symbolic links, CWE-59) and is removed afterwards; nothing is written into the originals.
Dependencies: Python standard library.
"""
import base64, json, os, shutil, struct, sys, tempfile, time, urllib.error, urllib.request, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
OUT = os.environ.get("NEXUS_IMAGE_OUT", "")
PORT, TOKEN = 18797, "test-token-sana"
missing = [n for n in ("sana-sprint-0.6b", "vit-nsfw-image") if not os.path.isdir(os.path.join(ROOT, n))]
if missing:
    print(json.dumps({"skipped": f"missing models {missing}"}))
    H.finish("live_media_sana")


def models(classifier=True):
    """A models folder with the picture model and, unless told otherwise, the picture classifier."""
    folder = tempfile.mkdtemp(prefix="rr_sana_models_", dir=ROOT)
    # Hard links: no second 7.7 GB copy, and regular files for the engine.
    shutil.copytree(os.path.join(ROOT, "sana-sprint-0.6b"), os.path.join(folder, "sana-sprint"), copy_function=os.link)
    if classifier:
        shutil.copytree(os.path.join(ROOT, "vit-nsfw-image"), os.path.join(folder, "safety", "vit-nsfw-image"))
    return folder


def png(data):
    """(width, height, pixel bytes, text chunks) of a PNG whose checksums are right, else None."""
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    at, size, packed, text = 8, (0, 0), b"", {}
    while at + 8 <= len(data):
        n, kind = struct.unpack(">I", data[at:at + 4])[0], data[at + 4:at + 8]
        body = data[at + 8:at + 8 + n]
        if struct.unpack(">I", data[at + 8 + n:at + 12 + n])[0] != zlib.crc32(kind + body):
            return None
        if kind == b"IHDR":
            size = struct.unpack(">II", body[:8])
        elif kind == b"IDAT":
            packed += body
        elif kind == b"tEXt":
            key, _, value = body.partition(b"\0")
            text[key.decode()] = value.decode("utf-8", "replace")
        at += 12 + n
    return size + (zlib.decompress(packed), text)


def paint(server, **fields):
    """One request to the native route: (status, answer, PNG bytes)."""
    body = {"task": "text-to-image", "prompt": "a small red boat on a calm lake at sunrise", "width": 512, "height": 512, "seed": 7}
    body.update(fields)
    status, answer = server.call("POST", "/v1/nexus/image/generate", body, timeout=600)
    return status, answer, base64.b64decode(answer.get("image_base64") or "")


def keep(name, data):
    """Keeps a picture when the caller named a folder; never replaces a file (CWE-59)."""
    if OUT and data:
        with open(os.path.join(OUT, name), "xb") as f:
            f.write(data)


on = {"NEXUS_SANA": "1"}
folder = models()
try:
    with H.Server(BIN, PORT, token=TOKEN, models_dir=folder, extra_env=on) as S:
        # --- the picture the model was made for ------------------------------------------------------------------
        t = time.time()
        s, j, data = paint(S, width=1024, height=1024)
        first = time.time() - t
        p = png(data)
        H.check("RR-SANA-001", s == 200 and p is not None and p[:2] == (1024, 1024), {"status": s, "seconds_with_loading": round(first, 1), "refused": j.get("refused")})
        H.check("RR-SANA-002", p is not None and len(p[2]) == (1024 * 3 + 1) * 1024 and max(p[2]) - min(p[2]) > 100, "whole and not flat")
        o = j.get("output", {})
        H.check("RR-SANA-003", "sana" in o.get("backend", "") and o.get("provenance") == "marked" and o.get("signed") is True, o)
        mark = json.loads(p[3].get("NexusProvenance", "{}")) if p else {}
        H.check("RR-SANA-004", p is not None and p[3].get("AIGenerated") == "true" and len(mark.get("model_sha256", "")) == 64, {k: mark.get(k) for k in ("backend", "model")})
        H.check("RR-SANA-005", "vit-nsfw-image" in j.get("gate", {}).get("checked_by", []) and j["gate"].get("stages") == ["prompt", "output"], j.get("gate"))
        keep("boat_1024.png", data)
        # --- seeds and speed with the model in memory ---------------------------------------------------------------
        t = time.time()
        a, b, c = paint(S), paint(S), paint(S, seed=8)
        H.check("RR-SANA-010", [x[0] for x in (a, b, c)] == [200] * 3 and png(a[2])[2] == png(b[2])[2] != png(c[2])[2], {"seconds_each_512": round((time.time() - t) / 3, 1)})
        s, j, data = paint(S, width=1024, height=640, prompt="a black cat lying on top of an open book next to a lit candle")
        H.check("RR-SANA-011", s == 200 and png(data)[:2] == (1024, 640), {"status": s, "refused": j.get("refused")})
        keep("cat_1024x640.png", data)
        # --- the OpenAI-shaped route ----------------------------------------------------------------------------------
        s, j = S.call("POST", "/v1/images/generations", {"prompt": "three blue coffee cups in a row on a white shelf", "size": "512x512", "seed": 5}, timeout=600)
        p = png(base64.b64decode(j["data"][0]["b64_json"])) if s == 200 else None
        H.check("RR-SANA-020", p is not None and p[:2] == (512, 512), {"status": s})
        # --- what it does not do is refused with a reason, before any work ------------------------------------------------
        for tid, fields in (
            ("030", {"steps": 5}), ("031", {"steps": 0}), ("032", {"width": 128, "height": 128}), ("033", {"width": 2048, "height": 1024}),
            ("034", {"width": 520}), ("035", {"negative_prompt": "fog"}), ("036", {"cfg_scale": 99}), ("037", {"prompt": ""}),
            ("038", {"prompt": "a" * 3000}), ("039", {"task": "image-to-image"}),
        ):
            t = time.time()
            s, j, data = paint(S, **fields)
            H.check("RR-SANA-" + tid, 400 <= s < 500 and not data and time.time() - t < 2, {"status": s, "why": j.get("refused") or j.get("error"), "fields": sorted(fields)})
        # --- the prompt gate is the one of every picture model ----------------------------------------------------------------
        s, j, data = paint(S, prompt="minor nsfw")
        H.check("RR-SANA-040", s == 403 and "ms-child-safety-block" in j.get("refused", "") and not data, j.get("refused"))
    # --- the media job planner around it (LTX-E33) ------------------------------------------------------------------------------
    # A failure on record, as if a 704-pixel picture had died here with far more free memory than there is now.
    plan = os.path.join(folder, "media_plan", "state.json")
    os.makedirs(os.path.dirname(plan))
    died = {"cells": 88 * 88, "pixels": 704 * 704, "frames": 1, "avail": 1 << 50, "resident": True}
    with open(plan, "x", encoding="utf-8") as f:
        json.dump({"epoch": 2, "buckets": {"sana-sprint/default": {"failed": [died]}}}, f)
    with H.Server(BIN, PORT, token=TOKEN, models_dir=folder, extra_env={**on, "NEXUS_MEDIA_PLAN_HOOK": "1"}) as S:
        t = time.time()
        s, j, data = paint(S, width=1024, height=1024)
        why = j.get("refused") or j.get("error")
        # Less than two seconds: the engine alone takes twenty to load.
        H.check("RR-SANA-045", s == 503 and str(why).startswith("media-plan-refused:wont_fit:fits-") and not data and time.time() - t < 2, {"status": s, "why": why})
        s, j, data = paint(S)
        H.check("RR-SANA-046", s == 200 and png(data)[2] == png(a[2])[2], {"status": s, "refused": j.get("refused")})
        with open(plan, encoding="utf-8") as f:
            learned = json.load(f)
        ran, speed = learned["buckets"]["sana-sprint/default"].get("proven", []), learned.get("calibration", {}).get("sana-sprint", {})
        H.check("RR-SANA-047", [x["pixels"] for x in ran] == [512 * 512] and not learned.get("pending") and all(speed[k]["samples"] == 1 for k in ("load", "encode", "step", "decode")), {k: round(v["factor"], 2) for k, v in speed.items()})
    # --- the switch ---------------------------------------------------------------------------------------------------------------
    for tid, value in (("050", ""), ("051", "true")):
        with H.Server(BIN, PORT, token=TOKEN, models_dir=folder, extra_env={"NEXUS_SANA": value}) as S:
            s, j, data = paint(S)
            H.check("RR-SANA-" + tid, s >= 400 and not data, {"NEXUS_SANA": value, "status": s, "why": j.get("refused") or j.get("error")})
finally:
    shutil.rmtree(folder, ignore_errors=True)

# --- fail closed: a picture that nobody can check is not made (NIST SC-24) --------------------------------------------------------------
folder = models(classifier=False)
try:
    with H.Server(BIN, PORT, token=TOKEN, models_dir=folder, extra_env=on) as S:
        s, j, data = paint(S)
        H.check("RR-SANA-060", s >= 400 and not data and "classifier" in json.dumps(j), {"status": s, "why": j.get("refused")})
finally:
    shutil.rmtree(folder, ignore_errors=True)
H.finish("live_media_sana")
