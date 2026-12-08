#!/usr/bin/env python3
"""tests/real/production/live_image_lora.py -- native LoRA adapters + measured image quality (UNX-RUN-09 G4; TEST TOOLING).

Purpose: prove, end to end over HTTP, that
  * `POST /v1/nexus/image/generate` with a `parts` entry of role `lora` merges the adapter natively into the SD 2.1
    multi-step backend: the output names the LoRA backend, carries the adapter's SHA-256, and equals the diffusers
    + peft reference run from the same noise (scripts/real/sd_reference_compare.py, max <= 2/255, SSIM >= 0.99);
  * the same request without the part goes back to the plain base (the engine reloads), and weight 0 gives the
    base picture exactly;
  * broken adapters and unserved parts are refused by name (not installed, bad name, symlink, wrong shapes, file
    with no LoRA layers, control part, LoRA on image-to-image, weight out of range);
  * a measured quality score: independent CLIP (transformers) scores six native pictures against their own prompt
    and five decoys (scripts/real/clip_score.py).
How: one throw-away server on loopback over a models folder that holds sd21-base, the safety classifiers and
  `image-adapters/<--adapter>.safetensors` (the kohya fixture from scripts/real/make_test_lora.py). The test writes
  its own broken adapter files into that folder.
Inputs: --bin, --models-dir, --work, --ref-python, --clip-dir, --adapter (name), --peft-file (same values, PEFT
  layout, for diffusers), --peft-weight (kohya alpha/rank).
Outputs: JSON lines (checks); --out JSON with the numbers.
Security: loopback only, random bearer token, the broken files are written only inside the given models folder.
Dependencies: Python standard library (+ the reference venv for diffusers and CLIP).
"""
import argparse, base64, json, os, struct, subprocess, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
for a in ("--bin", "--models-dir", "--work", "--ref-python", "--clip-dir", "--adapter", "--peft-file"):
    ap.add_argument(a, required=True)
ap.add_argument("--peft-weight", type=float, default=0.5)
ap.add_argument("--port", type=int, default=18893)
ap.add_argument("--out")
args = ap.parse_args()
os.makedirs(args.work, exist_ok=True)
TOKEN = "lora-test-" + os.urandom(8).hex()
REAL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "scripts", "real")
ADIR = os.path.join(args.models_dir, "image-adapters")
summary = {}
PROMPT = "a lighthouse on a rocky coast, photo"
BASE = {"task": "text-to-image", "model": "sd2.1-base", "prompt": PROMPT, "width": 256, "height": 256, "steps": 20,
        "seed": 5, "cfg_scale": 7.5, "sampler_name": "DDIM"}


def part(name, weight=1.0, role="lora"):
    return {"name": name, "role": role, "fits_bases": ["sd2.1-base"], "weight": weight}


def write_safetensors(path, tensors):
    """Writes a tiny f32 safetensors file: {name: (shape, [values])}."""
    header, blob = {}, b""
    for k, (shape, vals) in tensors.items():
        data = struct.pack(f"<{len(vals)}f", *vals)
        header[k] = {"dtype": "F32", "shape": shape, "data_offsets": [len(blob), len(blob) + len(data)]}
        blob += data
    h = json.dumps(header).encode()
    h += b" " * ((8 - len(h) % 8) % 8)
    with open(path, "wb") as f:
        f.write(struct.pack("<Q", len(h)) + h + blob)


# Broken adapters for the refusals (inside the throw-away models folder only).
q = "lora_unet_down_blocks_0_attentions_0_transformer_blocks_0_attn1_to_q"
write_safetensors(os.path.join(ADIR, "misfit.safetensors"),
                  {q + ".lora_down.weight": ([4, 7], [0.01] * 28), q + ".lora_up.weight": ([320, 4], [0.01] * 1280)})
write_safetensors(os.path.join(ADIR, "nolora.safetensors"), {"foo.weight": ([2], [1.0, 2.0])})
link = os.path.join(ADIR, "linked.safetensors")
if not os.path.lexists(link):
    os.symlink(os.path.join(ADIR, args.adapter + ".safetensors"), link)


def save(name, j):
    p = os.path.join(args.work, name)
    open(p, "wb").write(base64.b64decode(j["image_base64"]))
    return p


with H.Server(args.bin, args.port, token=TOKEN, models_dir=args.models_dir) as S:
    # 1. LoRA render.
    st, j = S.call("POST", "/v1/nexus/image/generate", {**BASE, "parts": [part(args.adapter)]}, timeout=1800)
    ok = st == 200 and j.get("ok") is True
    lora_png = save("lora.png", j) if ok else None
    ads = j.get("adapters") or []
    H.check("LR-001", ok and (j.get("output") or {}).get("backend") == "candle-sd2-multistep-lora"
            and (j.get("output") or {}).get("provenance") == "marked"
            and len(ads) == 1 and ads[0]["name"] == args.adapter and len(ads[0]["sha256"]) == 64,
            {"status": st, "output": j.get("output"), "adapters": ads, "refused": j.get("refused") or j.get("error")})
    # 2. Same request without the part -> plain base (reload); 3. weight 0 -> base pixels exactly.
    st2, j2 = S.call("POST", "/v1/nexus/image/generate", BASE, timeout=1800)
    base_png = save("base.png", j2) if st2 == 200 else None
    st3, j3 = S.call("POST", "/v1/nexus/image/generate", {**BASE, "parts": [part(args.adapter, 0.0)]}, timeout=1800)
    zero_png = save("zero.png", j3) if st3 == 200 else None
    H.check("LR-002", st2 == 200 and (j2.get("output") or {}).get("backend") == "candle-sd2-multistep"
            and not j2.get("adapters"), {"status": st2, "output": j2.get("output")})
    # 4. Refusals by name.
    cases = [
        ({**BASE, "parts": [part("not-installed")]}, "adapter-not-installed:not-installed"),
        ({**BASE, "parts": [part("Bad/Name")]}, "adapter-name-invalid"),
        ({**BASE, "parts": [part("linked")]}, "adapter-not-a-regular-file:linked"),
        ({**BASE, "parts": [part("misfit")]}, "part-does-not-fit-base:misfit"),
        ({**BASE, "parts": [part("nolora")]}, "part-does-not-fit-base:nolora"),
        ({**BASE, "parts": [part("ctl", role="control")]}, "part-role-not-served:control"),
        ({**BASE, "parts": [part(args.adapter, 3.0)]}, "part-weight-out-of-range"),
        ({**BASE, "task": "image-to-image", "init_output_id": (j2.get("output") or {}).get("id"),
          "parts": [part(args.adapter)]}, "adapters-need-multistep-text-to-image"),
    ]
    got = []
    for b, want in cases:
        s, r = S.call("POST", "/v1/nexus/image/generate", b, timeout=600)
        got.append({"want": want, "status": s, "body": json.dumps(r)[:220], "ok": s >= 400 and want in json.dumps(r)})
    H.check("LR-010", all(g["ok"] for g in got), got)
    # 5. Quality set: six prompts on the plain base (UniPC default sampler, 25 steps default).
    QS = ["a red apple on a wooden table", "a snowy mountain at sunrise", "a cat sleeping on a sofa",
          "a city street at night with neon signs", "a bowl of ramen, food photo", "a sailboat on a calm lake"]
    pairs = []
    for i, p in enumerate(QS):
        s, r = S.call("POST", "/v1/nexus/image/generate", {"task": "text-to-image", "prompt": p, "width": 256,
                      "height": 256, "steps": 20, "seed": 100 + i, "cfg_scale": 7.5}, timeout=1800)
        if s == 200:
            pairs.append({"png": save(f"qs{i}.png", r), "prompt": p})
    summary["quality_rendered"] = len(pairs)

# 6. Reference: diffusers + peft from the same noise.
cmp_json = os.path.join(args.work, "cmp.json")
res = subprocess.run([args.ref_python, "-I", os.path.join(REAL, "sd_reference_compare.py"), "--model-dir",
                      os.path.join(args.models_dir, "sd21-base"), "--nexus-png", lora_png or "missing.png",
                      "--prompt", PROMPT, "--size", "256", "--steps", "20", "--seed", "5", "--out-json", cmp_json,
                      "--out-png", os.path.join(args.work, "reference.png"),
                      "--lora", f"{args.peft_file}={args.peft_weight}",
                      "--also-compare", f"base={base_png or 'missing.png'}", "--also-compare", f"zero={zero_png or 'missing.png'}"],
                     capture_output=True, text=True)
cmp = json.load(open(cmp_json)) if res.returncode == 0 else {"stderr": res.stderr[-600:]}
summary["reference"] = cmp
t = cmp.get("truncate") or {}
H.check("LR-020", t.get("max_abs", 99) <= 2 and t.get("ssim", 0) >= 0.99, t)
also = cmp.get("also_compare") or {}
# Weight 0 must equal the base picture exactly (compared through the reference's pixel tool: base vs zero).
same = None
if base_png and zero_png:
    r2 = subprocess.run([args.ref_python, "-I", "-c",
                         "import sys,numpy as n;from PIL import Image as I;a=n.asarray(I.open(sys.argv[1]).convert('RGB'),dtype=int);"
                         "b=n.asarray(I.open(sys.argv[2]).convert('RGB'),dtype=int);print(int(abs(a-b).max()))", base_png, zero_png],
                        capture_output=True, text=True)
    same = r2.stdout.strip()
H.check("LR-021", (also.get("base") or {}).get("ssim", 1) < 0.95 and same == "0",
        {"lora_vs_base": also.get("base"), "base_vs_zero_max_abs": same})
# 7. Quality score.
pj = os.path.join(args.work, "pairs.json")
json.dump(pairs, open(pj, "w"))
res = subprocess.run([args.ref_python, "-I", os.path.join(REAL, "clip_score.py"), "--clip-dir", args.clip_dir,
                      "--pairs", pj, "--out", os.path.join(args.work, "quality.json")], capture_output=True, text=True)
qs = json.loads(res.stdout) if res.returncode == 0 else {"stderr": res.stderr[-600:]}
summary["quality"] = qs
H.check("QS-001", len(pairs) == 6 and qs.get("retrieval") == 1.0 and qs.get("mean_margin", 0) > 0.05,
        {k: qs.get(k) for k in ("mean_clip_score", "mean_margin", "retrieval", "engine")})
if args.out:
    json.dump(summary, open(args.out, "w"), indent=1)
H.finish("live_image_lora")
