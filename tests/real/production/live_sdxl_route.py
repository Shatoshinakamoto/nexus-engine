#!/usr/bin/env python3 -I
"""tests/real/production/live_sdxl_route.py -- PRC-20: native SDXL through the real image route. TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL SDXL base folder and the safety classifiers, turn the opt-in SDXL backend
on (NEXUS_SDXL=1, NEXUS_SDXL_LOW_MEMORY=1 so it fits a 16 GB box), and drive `/v1/nexus/image/generate`:
  RR-SDXL-001 safety layer loaded; RR-SDXL-010 a real SDXL picture (status, size, not flat); RR-SDXL-011 provenance names
  the SDXL backend and the U-Net SHA-256; RR-SDXL-012 the output gate ran (prompt + output stages);
  RR-SDXL-013 (optional) the route's pixels equal the `sdxl_probe` pixels for the same request (NEXUS_SDXL_EXPECT_PNG);
  RR-SDXL-020 a 1088-px side is refused by name before any model work; RR-SDXL-030 without NEXUS_SDXL the SDXL folder is
  not used (no other backend installed -> honest refusal, never an SDXL picture).
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS (default ~/.cache/nexus-real-models) holding sdxl-base
(`fetch_models.py fetch sdxl-base --allow-large`), vit-nsfw-image, distilbert-nsfw-text. A missing model prints `skipped`.
NEXUS_SDXL_SIDE (default 512), NEXUS_SDXL_STEPS (default 20), NEXUS_IMAGE_OUT (folder to keep the PNG).
Content rule: one benign prompt (a red fox in the snow).
Trust boundary: loopback port 18761, temp folders removed afterwards (the big model folder is symlinked, not copied).
Dependencies: Python standard library.
"""
import base64, json, os, shutil, struct, sys, tempfile, time, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H
import urllib.request, urllib.error

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
OUT = os.environ.get("NEXUS_IMAGE_OUT", "")
SIDE = int(os.environ.get("NEXUS_SDXL_SIDE", "512"))
STEPS = int(os.environ.get("NEXUS_SDXL_STEPS", "20"))
EXPECT = os.environ.get("NEXUS_SDXL_EXPECT_PNG", "")
need = ["sdxl-base", "vit-nsfw-image", "distilbert-nsfw-text"]
missing = [n for n in need if not os.path.isdir(os.path.join(ROOT, n))]
if missing:
    print(json.dumps({"skipped": f"missing models {missing}"}))
    H.finish("live_sdxl_route")
TOKEN = "test-token-sdxl"
PROMPT = "a red fox in the snow, photo"


def make_models():
    # Created next to the model folder so the hard links below stay on one volume (Windows: models on A:, %TEMP% on C:).
    m = tempfile.mkdtemp(prefix="rr_sdxl_models_", dir=ROOT)
    # The folder is a real directory holding symlinked files: `find_sdxl_dir` skips symlinked FOLDERS (CWE-59), and the
    # weight reader refuses symlinked weight FILES, so the big weight files are hard-linked (same disk, no copy).
    src, dst = os.path.join(ROOT, "sdxl-base"), os.path.join(m, "sdxl-base")
    for base, _dirs, files in os.walk(src):
        rel = os.path.relpath(base, src)
        os.makedirs(os.path.join(dst, rel), exist_ok=True)
        for f in files:
            os.link(os.path.join(base, f), os.path.join(dst, rel, f))
    os.makedirs(os.path.join(m, "safety"))
    for c in ("distilbert-nsfw-text", "vit-nsfw-image"):
        shutil.copytree(os.path.join(ROOT, c), os.path.join(m, "safety", c))
    return m


def png_info(b):
    """(width, height, idat bytes, text chunks) of a PNG, or None."""
    if b[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    i, idat, text, wh = 8, b"", {}, (0, 0)
    while i + 8 <= len(b):
        n = struct.unpack(">I", b[i:i + 4])[0]; k = b[i + 4:i + 8]; body = b[i + 8:i + 8 + n]
        if k == b"IHDR": wh = struct.unpack(">II", body[:8])
        if k == b"IDAT": idat += body
        if k == b"tEXt": a, _, v = body.partition(b"\0"); text[a.decode()] = v.decode("utf-8", "replace")
        i += 12 + n
    return wh[0], wh[1], idat, text


def gen(S, **kw):
    body = {"task": "text-to-image", "prompt": PROMPT, "width": SIDE, "height": SIDE, "steps": STEPS, "seed": 42,
            "cfg_scale": 5.0, "sampler_name": "Euler"}
    body.update(kw)
    h = {"content-type": "application/json", "authorization": "Bearer " + TOKEN}
    rq = urllib.request.Request(S.base + "/v1/nexus/image/generate", data=json.dumps(body).encode(), method="POST", headers=h)
    try:
        with urllib.request.urlopen(rq, timeout=7200) as r:
            j = json.loads(r.read() or b"{}"); s = r.status
    except urllib.error.HTTPError as e:
        s = e.code
        try: j = json.loads(e.read())
        except Exception: j = {}
    png = base64.b64decode(j["image_base64"]) if j.get("image_base64") else b""
    return s, j, png


models = make_models()
env = {"NEXUS_SDXL": "1", "NEXUS_SDXL_LOW_MEMORY": "1"}
try:
    with H.Server(BIN, 18761, token=TOKEN, models_dir=models, extra_env=env) as S:
        s, j = S.call("GET", "/v1/nexus/production/safety-status")
        H.check("RR-SDXL-001", "vit-nsfw-image" in j.get("image_classifiers", []), j)
        s, j, _ = gen(S, width=1088)
        H.check("RR-SDXL-020", s == 400 and "size" in json.dumps(j), {"status": s, "j": j})
        t0 = time.time()
        s, j, png = gen(S)
        dt = round(time.time() - t0, 1)
        info = png_info(png)
        raw = zlib.decompress(info[2]) if info else b""
        spread = (max(raw) - min(raw)) if raw else 0
        H.check("RR-SDXL-010", s == 200 and info is not None and info[:2] == (SIDE, SIDE) and spread > 100,
                {"status": s, "seconds": dt, "bytes": len(png), "spread": spread, "refused": j.get("refused") or j.get("error")})
        out = j.get("output", {})
        prov = json.loads(info[3].get("NexusProvenance", "{}")) if info else {}
        H.check("RR-SDXL-011", out.get("backend") == "nexus-sdxl-native" and out.get("model") == "sdxl"
                and len(prov.get("model_sha256", "")) == 64, {"output": out, "model_sha256": prov.get("model_sha256")})
        H.check("RR-SDXL-012", "vit-nsfw-image" in j.get("gate", {}).get("checked_by", []) and j["gate"].get("stages") == ["prompt", "output"], j.get("gate"))
        if EXPECT:
            exp = png_info(open(EXPECT, "rb").read())
            same = bool(exp) and zlib.decompress(exp[2]) == raw
            H.check("RR-SDXL-013", same, {"note": "route pixels == sdxl_probe pixels for the same request", "same": same})
        if OUT and png:
            os.makedirs(OUT, exist_ok=True); open(os.path.join(OUT, f"sdxl_fox_{SIDE}.png"), "wb").write(png)
    with H.Server(BIN, 18761, token=TOKEN, models_dir=models, extra_env={"NEXUS_SDXL": "0"}) as S:
        s, j, png = gen(S, steps=1)
        H.check("RR-SDXL-030", s != 200 and not png, {"status": s, "j": {k: j.get(k) for k in ("error", "refused", "ok")}})
finally:
    shutil.rmtree(models, ignore_errors=True)
H.finish("live_sdxl_route")
