"""Reference for Gemma 3 pan-and-scan (PRC-13): HF crop boxes and the processor's token ids for a chat with one
wide picture. Usage: python -I pas_ref.py <hf processor dir> <out.json>. Reads only local files."""
import json, sys
import torch
from PIL import Image
from transformers import AutoProcessor
from transformers.models.gemma3.image_processing_gemma3 import Gemma3ImageProcessor

proc_dir, out = sys.argv[1], sys.argv[2]
ip = Gemma3ImageProcessor()
sizes = [(1200, 400), (400, 1200), (896, 896), (1000, 820), (1000, 840), (2000, 300), (300, 2000), (600, 255),
         (5000, 1000), (1000, 510), (1025, 333), (257, 1100), (512, 256)]
cases = []
for (w, h) in sizes:
    # Encode x in channel 0 and y in channel 1 so each crop's origin and size can be read back.
    xs = torch.arange(w, dtype=torch.float32).view(1, 1, w).expand(1, h, w)
    ys = torch.arange(h, dtype=torch.float32).view(1, h, 1).expand(1, h, w)
    img = torch.cat([xs, ys, torch.zeros(1, h, w)], 0).unsqueeze(0)
    crops = ip.pan_and_scan_batched(img, 256, 4, 1.2)
    boxes = []
    for c in crops:
        c = c[0]
        boxes.append([int(c[0, 0, 0]), int(c[1, 0, 0]), int(c.shape[-1]), int(c.shape[-2])])
    cases.append({"w": w, "h": h, "crops": boxes})

proc = AutoProcessor.from_pretrained(proc_dir, local_files_only=True)
image = Image.new("RGB", (1200, 400), (120, 30, 200))
msgs = [{"role": "user", "content": [{"type": "image"}, {"type": "text", "text": "What is in this picture?"}]}]
prompt = proc.apply_chat_template(msgs, add_generation_prompt=True, tokenize=False)
enc = proc(text=prompt, images=[image], do_pan_and_scan=True, return_tensors="pt")
ids = enc["input_ids"][0].tolist()
enc0 = proc(text=prompt, images=[image], do_pan_and_scan=False, return_tensors="pt")
json.dump({"cases": cases, "prompt": prompt, "pas_ids": ids, "pas_images": int(enc["pixel_values"].shape[0]),
           "plain_ids": enc0["input_ids"][0].tolist(), "num_crops": enc["num_crops"].tolist() if "num_crops" in enc else None},
          open(out, "w"))
print(json.dumps(cases, indent=0)[:1500])
print("images", enc["pixel_values"].shape, "ids", len(ids), "plain", len(enc0["input_ids"][0]))
