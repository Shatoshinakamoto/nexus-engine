#!/usr/bin/env python3
"""tests/real/production/live_instruct_edit.py -- native instruction editing end to end (UNX-RUN-09 G3; TEST TOOLING).

Purpose: prove that `POST /v1/nexus/image/generate` with task `instruction-editing` edits a picture natively with
  InstructPix2Pix:
  * an edit of one of our own outputs (`init_output_id`, no extra consent) is served, marked and stored;
  * the result equals the diffusers reference pipeline run from the same starting noise (scripts/real/
    pix2pix_reference.py: max/mean pixel difference, SSIM) and moves CLIP toward the edited caption;
  * an outside picture (`init_image_base64`) needs a face-identity consent (403 without, 200 with);
  * no picture, bad image guidance, bad size are refused by name before any model work.
How: one throw-away server over a models folder with sd21-base (to make the starting picture), instruct-pix2pix and
  the safety classifiers; loopback only.
Inputs: --bin, --models-dir, --work, --ref-python (venv with diffusers), --clip-dir.
Outputs: JSON lines (checks); --out JSON with numbers.
Dependencies: Python standard library (+ the reference venv).
"""
import argparse, base64, json, os, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
for a in ("--bin", "--models-dir", "--work", "--ref-python", "--clip-dir"):
    ap.add_argument(a, required=True)
ap.add_argument("--port", type=int, default=18891)
ap.add_argument("--out")
args = ap.parse_args()
os.makedirs(args.work, exist_ok=True)
TOKEN = "ie-test-" + os.urandom(8).hex()
CONSENT = "consent-" + os.urandom(16).hex()
REF = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts", "real", "pix2pix_reference.py")
summary = {}
EDIT = {"task": "instruction-editing", "width": 256, "height": 256, "steps": 20, "cfg_scale": 7.5, "seed": 42,
        "image_cfg_scale": 1.5}

with H.Server(args.bin, args.port, token=TOKEN, models_dir=args.models_dir) as S:
    # 1. A starting picture from our own text-to-image backend.
    st, j = S.call("POST", "/v1/nexus/image/generate", {"task": "text-to-image", "prompt": "a red sports car on a coastal road, photo",
                   "width": 256, "height": 256, "steps": 20, "seed": 7, "cfg_scale": 7.5, "sampler_name": "DDIM"}, timeout=1800)
    src_id = (j.get("output") or {}).get("id")
    src_png = base64.b64decode(j["image_base64"]) if st == 200 else b""
    open(os.path.join(args.work, "source.png"), "wb").write(src_png)
    # 2. Edit it by output id.
    st2, e = S.call("POST", "/v1/nexus/image/generate", {**EDIT, "prompt": "make the car blue", "init_output_id": src_id}, timeout=1800)
    ok = st2 == 200 and e.get("ok") is True
    if ok:
        open(os.path.join(args.work, "edited.png"), "wb").write(base64.b64decode(e["image_base64"]))
    H.check("IE-001", ok and (e.get("output") or {}).get("backend") == "candle-instruct-pix2pix"
            and (e.get("output") or {}).get("provenance") == "marked",
            {"status": st2, "output": e.get("output"), "refused": e.get("refused") or e.get("error")})
    # 3. Outside picture: consent needed.
    b64 = base64.b64encode(src_png).decode()
    s3, r3 = S.call("POST", "/v1/nexus/image/generate", {**EDIT, "prompt": "make it night", "init_image_base64": b64})
    s, jc = S.call("POST", "/v1/nexus/media/consent", {"id": CONSENT, "subject": "Owner of the photo",
                   "purpose": "edit the user's own picture", "scope": "face-identity", "granted_date": "2026-12-08", "written": True})
    s4, r4 = S.call("POST", "/v1/nexus/image/generate", {**EDIT, "prompt": "make it night", "init_image_base64": b64,
                    "consent_id": CONSENT, "steps": 10}, timeout=1800)
    if s4 == 200:
        open(os.path.join(args.work, "night.png"), "wb").write(base64.b64decode(r4["image_base64"]))
    H.check("IE-002", s3 == 403 and "consent-required" in json.dumps(r3) and s4 == 200
            and (r4.get("output") or {}).get("consent_id") == CONSENT,
            {"without": [s3, r3], "with": [s4, (r4.get("output") or {}), r4.get("refused")]})
    # 4. Refusals before any model work.
    cases = [({**EDIT, "prompt": "make it blue"}, "instruction-editing needs"),
             ({**EDIT, "prompt": "make it blue", "init_output_id": src_id, "image_cfg_scale": 9.0}, "image-guidance-out-of-range"),
             ({**EDIT, "prompt": "make it blue", "init_output_id": src_id, "image_cfg_scale": float("nan")}, ""),
             ({**EDIT, "prompt": "make it blue", "init_output_id": src_id, "width": 250}, "width")]
    got = []
    for b, want in cases:
        try:
            s, r = S.call("POST", "/v1/nexus/image/generate", b, timeout=120)
        except Exception as ex:  # noqa: BLE001 - NaN is not valid JSON: the client library refuses or the server 400s
            s, r = 400, {"client": str(ex)[:80]}
        got.append({"status": s, "body": json.dumps(r)[:200], "ok": s >= 400 and want in json.dumps(r)})
    H.check("IE-010", all(g["ok"] for g in got), got)

# 5. Reference: diffusers from the same noise (seed 42) on the same source picture.
res = subprocess.run([args.ref_python, "-I", REF, "--model-dir", os.path.join(args.models_dir, "instruct-pix2pix"),
                      "--input", os.path.join(args.work, "source.png"), "--seed", "42",
                      "--nexus", os.path.join(args.work, "edited.png"), "--instruction", "make the car blue",
                      "--steps", "20", "--out", os.path.join(args.work, "cmp.json"),
                      "--save", os.path.join(args.work, "reference.png"), "--clip-dir", args.clip_dir,
                      "--caption-before", "a red sports car on a coastal road",
                      "--caption-after", "a blue sports car on a coastal road"], capture_output=True, text=True)
cmp = json.load(open(os.path.join(args.work, "cmp.json"))) if res.returncode == 0 else {"stderr": res.stderr[-600:]}
summary["reference"] = cmp
H.check("IE-020", cmp.get("max_abs", 99) <= 3 and cmp.get("ssim", 0) >= 0.999, cmp)
c = cmp.get("clip") or {}
H.check("IE-021", bool(c) and c["nexus"][1] > c["nexus"][0] and c["input"][0] > c["input"][1]
        and c.get("nexus_directional", 0) > 0.1, c)
if args.out:
    json.dump(summary, open(args.out, "w"), indent=1)
H.finish("live_instruct_edit")
