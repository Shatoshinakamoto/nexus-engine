#!/usr/bin/env python3
"""Compare the native NEXUS Mirage output with the official Cactus engine's output for one picture.

Purpose: evidence script for docs/features/mirage-vision.md. It reads two JSON files that are already on disk:
  * NATIVE  - stdout of `nexus-mirage describe --engine native` (objects/text with 0..1000 boxes);
  * OFFICIAL - a capture of the official engine (from official_sandbox_reference.js, or from
    `nexus-mirage describe --engine official` on the PC pass), where results[<image>] is the engine's JSON string
    or object.
It matches every official box to the native box of the same kind with the best IoU and prints a JSON report.

Inputs / trust boundary: both files are local test captures. They are parsed with json (no eval/pickle, CWE-502),
size-capped before parsing (CWE-400) and only numbers/strings are read from them.
Dependencies: Python standard library. Pillow is used only to compare masks; without it the masks are not compared.

Exit codes: 0 every official box and text string has a native match (IoU >= 0.5, |score diff| <= 0.06, same text, and
for an object where both sides have a mask also a mask IoU >= 0.75), 1 at least one does not, 2 bad input.
"""
import json
import sys

MAX_BYTES = 8 * 1024 * 1024  # SECURITY: refuse oversized captures before parsing (CWE-400)


def load(path):
    """Read a JSON file of at most MAX_BYTES; raises ValueError otherwise."""
    with open(path, "rb") as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("file too large")
    return json.loads(raw)


def iou(a, b):
    """Intersection over union of two [x1, y1, x2, y2] boxes."""
    ix = max(0, min(a[2], b[2]) - max(a[0], b[0]))
    iy = max(0, min(a[3], b[3]) - max(a[1], b[1]))
    inter = ix * iy
    union = (a[2] - a[0]) * (a[3] - a[1]) + (b[2] - b[0]) * (b[3] - b[1]) - inter
    return inter / union if union > 0 else 0.0


def raster(polys):
    """Rasterise flat [x0, y0, x1, y1, ...] polygons (0..1000 axes) on a 1000 x 1000 grid; None without Pillow."""
    try:
        from PIL import Image, ImageDraw
    except ImportError:
        return None
    im = Image.new("L", (1000, 1000), 0)
    dr = ImageDraw.Draw(im)
    for p in polys or []:
        if isinstance(p, list) and len(p) >= 6 and all(isinstance(v, (int, float)) for v in p):
            dr.polygon(list(zip(p[0::2], p[1::2])), fill=1)
    return im


def mask_iou(a, b):
    """IoU of two polygon masks on the 1000 grid, or None when either is missing or Pillow is absent."""
    if not a or not b:
        return None
    ra, rb = raster(a), raster(b)
    if ra is None:
        return None
    pa, pb = ra.tobytes(), rb.tobytes()
    inter = sum(1 for x, y in zip(pa, pb) if x and y)
    union = sum(1 for x, y in zip(pa, pb) if x or y)
    return inter / union if union else None


def official_lists(doc, image_key):
    """Return (objects, text) from an official capture; accepts the sandbox layout or a direct result."""
    if "results" in doc:
        entry = next((v for k, v in doc["results"].items() if k.endswith(image_key)), None)
        if entry is None:
            raise ValueError("image not in capture")
        # The sandbox capture is the page's output panel: the JSON answer followed by other page text, so only the
        # first JSON value is decoded.
        doc = json.JSONDecoder().raw_decode(entry.lstrip())[0] if isinstance(entry, str) else entry
    if "official" in doc:
        doc = doc["official"].get("result", doc["official"])
    objs = [o for o in doc.get("objects", []) if isinstance(o, dict) and "bbox" in o]
    text = [t for t in doc.get("text", []) if isinstance(t, dict) and "bbox" in t]
    return objs, text


def main():
    if len(sys.argv) != 4:
        print("usage: compare_native.py NATIVE.json OFFICIAL.json IMAGE_NAME", file=sys.stderr)
        return 2
    try:
        native = load(sys.argv[1])
        native = native.get("native", native)
        objs, text = official_lists(load(sys.argv[2]), sys.argv[3])
    except (OSError, ValueError, KeyError, AttributeError) as e:
        print(f"bad input: {type(e).__name__}", file=sys.stderr)
        return 2
    rows, ok = [], True
    for kind, ref, mine in (("object", objs, native.get("objects", [])), ("text", text, native.get("text", []))):
        for r in ref:
            best = max(mine, key=lambda m: iou(m["bbox"], r["bbox"]), default=None)
            score = iou(best["bbox"], r["bbox"]) if best else 0.0
            row = {
                "kind": kind,
                "official_bbox": r["bbox"],
                "official_score": r.get("score"),
                "native_bbox": best["bbox"] if best else None,
                "native_score": round(best["score"], 3) if best else None,
                "iou": round(score, 3),
            }
            good = best is not None and score >= 0.5 and abs(best["score"] - r.get("score", 0)) <= 0.06
            if kind == "object" and best is not None and isinstance(best.get("mask"), list):
                mi = mask_iou(r.get("mask"), best.get("mask"))
                row["mask_iou"] = None if mi is None else round(mi, 3)
                # A matched box with a mask must also match its mask (IoU >= 0.75).
                good = good and (mi is None or mi >= 0.75)
            if kind == "text":
                row["official_string"] = r.get("string") or r.get("text")
                row["native_string"] = best.get("string") if best else None
                good = good and row["official_string"] == row["native_string"]
            row["match"] = good
            ok = ok and good
            rows.append(row)
    extra = len(native.get("objects", [])) + len(native.get("text", [])) - len(rows)
    print(json.dumps({"image": sys.argv[3], "rows": rows, "native_extra_boxes": max(0, extra), "all_match": ok}, indent=1))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
