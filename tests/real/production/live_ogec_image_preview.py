#!/usr/bin/env python3 -I
"""tests/real/production/live_ogec_image_preview.py -- OGEC-14: the quick-preview image decode over HTTP.
TEST TOOLING, not shipped.

Purpose: serve the release runtime with the REAL SD-Turbo weights, the TAESD tiny decoder and the safety classifiers, and
drive `POST /v1/nexus/image/generate` with the new `decode` field:
  1. `decode: "preview"` gives a marked 512 px PNG whose provenance names the tiny decoder (`candle-sd-turbo-tiny-decode`)
     and that passed both gate stages;
  2. the same seed with `decode: "full"` (and with no field) gives the normal decode: close to the preview (same latents,
     PSNR well above noise) but not the same bytes;
  3. the preview is faster than the full decode at 512 px (both timed after a warm-up);
  4. image-to-image from the product's own output works as a preview too;
  5. an unknown `decode` value is a named 400 before any model work;
  6. with no TAESD file installed a preview is refused (`tiny-decoder-missing`), nothing is returned, and a full decode
     still works (no silent fallback either way);
  7. Studio's task route `POST /v1/nexus/tasks/image` makes a preview as a desktop task (polled to `done`, one chunk with
     the marked PNG), refuses an unknown decode value and unknown fields.
Inputs: argv[1] = nexus-runtime binary; NEXUS_REAL_MODELS holding sd-turbo, taesd, vit-nsfw-image, distilbert-nsfw-text.
  A missing model prints `skipped`, never a pass. NEXUS_IMAGE_OUT (optional) = folder to keep the PNGs in.
Outputs: one JSON line per check (OGECP-nnn); exit 1 when a check fails.
Content rule: benign prompts only (an apple, a lighthouse).
Trust boundary: loopback port 18768, temp folders removed afterwards (model folders are symlinked, not copied).
Dependencies: Python standard library.
"""
import base64, json, math, os, shutil, struct, sys, tempfile, time, zlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H
import urllib.request, urllib.error

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
OUT = os.environ.get("NEXUS_IMAGE_OUT", "")
need = ["sd-turbo", "taesd", "vit-nsfw-image", "distilbert-nsfw-text"]
missing = [n for n in need if not os.path.isdir(os.path.join(ROOT, n))]
if missing:
    print(json.dumps({"skipped": f"missing models {missing}"}))
    H.finish("live_ogec_image_preview")

TOKEN = "test-token-ogecp"


def make_models(with_taesd=True):
    """A temp models folder: symlinks to the big read-only folders, copies of the small classifiers."""
    m = tempfile.mkdtemp(prefix="ogecp_models_")
    os.symlink(os.path.join(ROOT, "sd-turbo"), os.path.join(m, "sd-turbo"))
    if with_taesd:
        # find_tiny_decoder looks in <sd>/taesd and in a `taesd` folder next to the SD-Turbo folder.
        os.symlink(os.path.join(ROOT, "taesd"), os.path.join(m, "taesd"))
    os.makedirs(os.path.join(m, "safety"))
    for c in ("distilbert-nsfw-text", "vit-nsfw-image"):
        shutil.copytree(os.path.join(ROOT, c), os.path.join(m, "safety", c))
    return m


def png_rgb(b):
    """(width, height, RGB bytes, tEXt chunks) of an 8-bit RGB PNG with filter 0 rows (what the runtime writes), else None."""
    if b[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    i, idat, text, wh = 8, b"", {}, (0, 0)
    while i + 8 <= len(b):
        n = struct.unpack(">I", b[i:i + 4])[0]; k = b[i + 4:i + 8]; body = b[i + 8:i + 8 + n]
        if k == b"IHDR": wh = struct.unpack(">II", body[:8])
        if k == b"IDAT": idat += body
        if k == b"tEXt": a, _, v = body.partition(b"\0"); text[a.decode()] = v.decode("utf-8", "replace")
        i += 12 + n
    w, h = wh
    raw = zlib.decompress(idat)
    if len(raw) != (w * 3 + 1) * h:
        return None
    rgb = b"".join(raw[r * (w * 3 + 1) + 1:(r + 1) * (w * 3 + 1)] for r in range(h))
    return w, h, rgb, text


def psnr(a, b):
    mse = sum((x - y) ** 2 for x, y in zip(a, b)) / max(1, len(a))
    return 99.0 if mse == 0 else round(10 * math.log10(255 ** 2 / mse), 2)


def post(S, body, timeout=1500):
    rq = urllib.request.Request(S.base + "/v1/nexus/image/generate", data=json.dumps(body).encode(), method="POST",
                                headers={"content-type": "application/json", "authorization": "Bearer " + TOKEN})
    t0 = time.time()
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as r:
            s, j = r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: s, j = e.code, json.loads(raw)
        except Exception: s, j = e.code, {"raw": raw[:200].decode("utf-8", "replace")}
    png = base64.b64decode(j["image_base64"]) if j.get("image_base64") else b""
    return s, j, png, round(time.time() - t0, 2)


def gen(S, **kw):
    body = {"task": "text-to-image", "prompt": "a lighthouse on a cliff at sunset, oil painting", "width": 512, "height": 512,
            "steps": 1, "seed": 11}
    body.update(kw)
    return post(S, body)


models = make_models()
with H.Server(BIN, 18768, token=TOKEN, models_dir=models) as S:
    gen(S, width=64, height=64)  # warm-up: loads SD-Turbo (and the default decoder) once
    s, j, p_prev, t_prev = gen(S, decode="preview")
    ip = png_rgb(p_prev)
    out = j.get("output", {})
    H.check("OGECP-001", s == 200 and ip is not None and ip[:2] == (512, 512) and out.get("provenance") == "marked"
            and out.get("backend") == "candle-sd-turbo-tiny-decode" and ip[3].get("AIGenerated") == "true"
            and j.get("gate", {}).get("stages") == ["prompt", "output"],
            {"status": s, "backend": out.get("backend"), "seconds_first_preview": t_prev, "refused": j.get("refused")})
    # Timed pair after both decoders are loaded.
    s_p, j_p, p_prev2, t_p = gen(S, decode="preview")
    s_f, j_f, p_full, t_f = gen(S, decode="full")
    s_n, j_n, p_none, _ = gen(S)
    i_f, i_p2 = png_rgb(p_full), png_rgb(p_prev2)
    q = psnr(ip[2], i_f[2]) if ip and i_f else None
    H.check("OGECP-002", s_f == 200 and s_n == 200 and j_f.get("output", {}).get("backend") == "candle-sd-turbo"
            and i_f is not None and png_rgb(p_none)[2] == i_f[2] and i_f[2] != ip[2] and q is not None and q > 20
            and i_p2 is not None and i_p2[2] == ip[2],
            {"psnr_preview_vs_full_db": q, "full_equals_default": bool(p_none and i_f and png_rgb(p_none)[2] == i_f[2]),
             "preview_repeatable": bool(i_p2 and ip and i_p2[2] == ip[2])})
    H.check("OGECP-003", s_p == 200 and t_p < t_f, {"preview_s": t_p, "full_s": t_f, "speedup": round(t_f / max(t_p, 1e-3), 2)})
    oid = j_f.get("output", {}).get("id", "")
    s, j, p_i2i, t_i = post(S, {"task": "image-to-image", "prompt": "a lighthouse on a cliff at night, oil painting", "width": 512,
                                "height": 512, "steps": 2, "seed": 5, "denoising_strength": 0.5, "init_output_id": oid,
                                "decode": "preview"})
    H.check("OGECP-004", s == 200 and png_rgb(p_i2i) is not None and j.get("output", {}).get("backend") == "candle-sd-turbo-tiny-decode",
            {"status": s, "seconds": t_i, "refused": j.get("refused")})
    s, j, png, _ = gen(S, decode="tiny-please", width=64, height=64)
    H.check("OGECP-005", s == 400 and not png and "decode-invalid" in json.dumps(j), {"status": s, "body": j})
    # 7. Studio's desktop task route (`POST /v1/nexus/tasks/image`): a preview as a task, polled to the end.
    s, j = S.call("POST", "/v1/nexus/tasks/image", {"prompt": "a red apple on a wooden table, photo", "width": 256, "height": 256,
                                                    "seed": 3, "decode": "preview"})
    tid, view, chunks = j.get("task", ""), {}, []
    end = time.time() + 900
    while s == 202 and time.time() < end:
        _, view = S.call("GET", f"/v1/nexus/tasks/{tid}?from={len(chunks)}")
        chunks += view.get("chunks", [])
        if view.get("state") != "running" and len(chunks) >= view.get("chunk_count", 0):
            break
        time.sleep(1)
    pic = next((c for c in chunks if isinstance(c, dict) and c.get("image_base64")), {})
    tp = png_rgb(base64.b64decode(pic["image_base64"])) if pic else None
    sb, jb = S.call("POST", "/v1/nexus/tasks/image", {"prompt": "x", "decode": "tiny"})
    sc, jc = S.call("POST", "/v1/nexus/tasks/image", {"prompt": "x", "decode": "preview", "consent_id": "c"})
    H.check("OGECP-007", s == 202 and view.get("state") == "done" and tp is not None and tp[:2] == (256, 256)
            and pic.get("decode") == "preview" and pic.get("output", {}).get("backend") == "candle-sd-turbo-tiny-decode"
            and sb == 400 and sc in (400, 422),
            {"start": s, "state": view.get("state"), "error": view.get("error"), "decode": pic.get("decode"),
             "bad_decode": sb, "unknown_field": sc})
    if OUT:
        os.makedirs(OUT, exist_ok=True)
        open(os.path.join(OUT, "lighthouse_preview.png"), "wb").write(p_prev)
        open(os.path.join(OUT, "lighthouse_full.png"), "wb").write(p_full)

models2 = make_models(with_taesd=False)
with H.Server(BIN, 18768, token=TOKEN, models_dir=models2) as S:
    s, j, png, _ = gen(S, decode="preview", width=64, height=64)
    s2, j2, png2, _ = gen(S, decode="full", width=64, height=64)
    H.check("OGECP-006", s != 200 and not png and "tiny-decoder-missing" in json.dumps(j) and s2 == 200 and png2,
            {"preview_status": s, "preview_body": j, "full_status": s2})

for d in (models, models2):
    shutil.rmtree(d, ignore_errors=True)  # symlinks are removed, not followed
H.finish("live_ogec_image_preview")
