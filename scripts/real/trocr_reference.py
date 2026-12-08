#!/usr/bin/env python3
"""scripts/real/trocr_reference.py -- reference TrOCR readings for the native nx:ocr check (UNX-RUN-14; TEST TOOLING).

Purpose: (1) render test pages of printed text with known ground truth (PIL, DejaVu/Liberation fonts), and (2) read
  given line boxes of a page with the Hugging Face `transformers` TrOCR implementation, so the native reader
  (`crates/nexus-runtime/src/ocr.rs`) can be compared crop for crop.
Usage:
  trocr_reference.py render --out DIR            -> page_*.png + truth.json
  trocr_reference.py read --model DIR --page PNG --boxes JSON --out JSON
Inputs: a local TrOCR folder (fetch id trocr-base-printed); pages and boxes are local files.
Trust boundary: local files only; no network (transformers runs offline from the folder). Run with the reference
  venv (torch cpu, transformers, pillow). Dependencies: pillow, torch, transformers.
"""
import argparse, json, os, sys

PAGES = {
    "page_a": ["The quick brown fox jumps over the lazy dog.",
               "Invoice number 4821 is due on 12 March 2026.",
               "Native text recognition reads scanned pages."],
    "page_b": ["Lighthouses guide ships along rocky coasts.",
               "Total amount: 1,250.00 EUR"],
}
FONTS = {"page_a": "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
         "page_b": "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf"}


def render(out):
    from PIL import Image, ImageDraw, ImageFont
    os.makedirs(out, exist_ok=True)
    truth = {}
    for name, lines in PAGES.items():
        font = ImageFont.truetype(FONTS[name], 28)
        img = Image.new("RGB", (900, 70 + 60 * len(lines)), "white")
        d = ImageDraw.Draw(img)
        for i, line in enumerate(lines):
            d.text((40, 35 + 60 * i), line, fill="black", font=font)
        img.save(os.path.join(out, f"{name}.png"))
        truth[name] = lines
    with open(os.path.join(out, "truth.json"), "w") as f:
        json.dump(truth, f, indent=1)


def read(model_dir, page, boxes, out):
    import torch
    from PIL import Image
    from transformers import TrOCRProcessor, VisionEncoderDecoderModel
    torch.set_num_threads(4)
    proc = TrOCRProcessor.from_pretrained(model_dir, local_files_only=True)
    model = VisionEncoderDecoderModel.from_pretrained(model_dir, local_files_only=True).eval()
    img = Image.open(page).convert("RGB")
    texts = []
    for b in json.load(open(boxes)):
        crop = img.crop(tuple(b))
        pv = proc(images=crop, return_tensors="pt").pixel_values
        with torch.no_grad():
            ids = model.generate(pv, max_new_tokens=96, num_beams=1, do_sample=False)
        texts.append(proc.batch_decode(ids, skip_special_tokens=True)[0].strip())
    json.dump({"texts": texts}, open(out, "w"), indent=1)


ap = argparse.ArgumentParser()
sub = ap.add_subparsers(dest="cmd", required=True)
r = sub.add_parser("render"); r.add_argument("--out", required=True)
q = sub.add_parser("read")
for k in ("--model", "--page", "--boxes", "--out"):
    q.add_argument(k, required=True)
a = ap.parse_args()
if a.cmd == "render":
    render(a.out)
else:
    read(a.model, a.page, a.boxes, a.out)
