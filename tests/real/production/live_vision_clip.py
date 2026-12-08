#!/usr/bin/env python3
"""tests/real/production/live_vision_clip.py -- native CLIP image embeddings + zero-shot labels (UNX-RUN-16; TEST TOOLING).

Purpose: prove that the runtime computes CLIP image and text embeddings and zero-shot labels itself
  (`vision_clip.rs`), matching the transformers reference (`scripts/real/clip_reference.py` output, `--reference`).
How: a throw-away server over a models folder holding one CLIP folder; each picture goes to `POST /v1/nexus/vision/embed`
  and `POST /v1/nexus/vision/zero-shot` (native mode: picture + text labels); each label to `/vision/embed` as text.
  Checks: cosine to the reference >= 0.999 for every image and text embedding, the same top label for every picture,
  per-label scores within 0.02, plus refusals (no image/text, a path as model name, too many labels, bad picture,
  text labels without a picture).
Inputs: --bin, --models-dir, --reference <json>, --image PATH (repeatable, same order as the reference).
Trust boundary: loopback only (NIST SC-7). Dependencies: Python standard library.
"""
import argparse, base64, json, math, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True)
ap.add_argument("--models-dir", required=True)
ap.add_argument("--reference", required=True)
ap.add_argument("--image", action="append", required=True)
ap.add_argument("--port", type=int, default=18799)
args = ap.parse_args()
ref = json.load(open(args.reference))
labels = ref["labels"]


def cos(a, b):
    return sum(x * y for x, y in zip(a, b)) / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def b64(p):
    with open(p, "rb") as f:
        return base64.b64encode(f.read()).decode()


with H.Server(args.bin, args.port, models_dir=args.models_dir) as S:
    img_cos, txt_cos, tops, maxdiff = [], [], [], 0.0
    for p, r in zip(args.image, ref["images"]):
        st, j = S.call("POST", "/v1/nexus/vision/embed", {"image": b64(p)}, timeout=300)
        img_cos.append(round(cos(j.get("embedding") or [0], r["embedding"]), 5) if st == 200 else (st, j))
        st, z = S.call("POST", "/v1/nexus/vision/zero-shot", {"image": b64(p), "labels": labels, "k": len(labels)}, timeout=300)
        got = {s["label"]: s["score"] for s in z.get("scores", [])}
        tops.append((os.path.basename(p), z.get("scores", [{}])[0].get("label"), max(r["scores"], key=r["scores"].get)))
        maxdiff = max([maxdiff] + [abs(got.get(l, -1) - r["scores"][l]) for l in labels])
    for l, rv in zip(labels, ref["text_embeddings"]):
        st, j = S.call("POST", "/v1/nexus/vision/embed", {"text": l}, timeout=300)
        txt_cos.append(round(cos(j.get("embedding") or [0], rv), 5) if st == 200 else (st, j))
    H.check("VC-001", all(isinstance(c, float) and c >= 0.999 for c in img_cos), img_cos)
    H.check("VC-002", all(isinstance(c, float) and c >= 0.999 for c in txt_cos), txt_cos)
    H.check("VC-003", all(t[1] == t[2] for t in tops), tops)
    H.check("VC-004", maxdiff <= 0.02, {"max_score_difference": round(maxdiff, 4)})
    st, j = S.call("POST", "/v1/nexus/vision/embed", {})
    H.check("VC-010", st == 400 and j.get("refused") == "give-image-or-text", {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/vision/embed", {"text": "x", "model": "../../etc"})
    H.check("VC-011", j.get("refused") == "clip-model-name-invalid", {"status": st, "body": j})
    st, j = S.call("POST", "/v1/nexus/vision/zero-shot", {"image": b64(args.image[0]), "labels": [f"l{i}" for i in range(65)]},
                   timeout=300)
    H.check("VC-012", j.get("ok") is False and str(j.get("refused", "")).startswith("labels-cap-hit"), j)
    st, j = S.call("POST", "/v1/nexus/vision/zero-shot", {"image": base64.b64encode(b"not a picture").decode(), "labels": ["a"]})
    H.check("VC-013", j.get("refused") == "image-invalid", j)
    st, j = S.call("POST", "/v1/nexus/vision/zero-shot", {"labels": ["a cat"]})
    H.check("VC-014", j.get("refused") == "text-labels-need-image", j)
H.finish("live_vision_clip")
