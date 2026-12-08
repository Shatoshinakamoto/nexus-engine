# =============================================================================
# File: scripts/research/mirage/run_reference.py
# Purpose: Runs the NumPy Mirage reference (detector + CTC reader) on images and prints JSON in the official engine's
#          box convention (0..1000), so it can be diffed against Cactus's engine (official_sandbox_reference.js) and
#          the native Rust port (`nexus-mirage describe`). Research tool; not shipped.
# Usage:   MIRAGE_DIR=/path/to/mirage python3 -I run_reference.py [--float] IMAGE...
# Inputs:  $MIRAGE_DIR/{config.json, mirage.safetensors, mirage.cact}; image files (untrusted, decoded by Pillow).
# Outputs: one JSON object per image on stdout.
# Security: local files only; Pillow decodes images (keep Pillow patched); no shell, no network.
# Dependencies: numpy, Pillow.
# =============================================================================
import json, os, sys
import numpy as np
from PIL import Image
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cact, mirage_np as M
from numpy.lib.stride_tricks import sliding_window_view as sw

MD = os.environ.get('MIRAGE_DIR', 'mirage')
W, _ = M.load(os.path.join(MD, 'mirage.safetensors'))
raw, hh, cb, recs = cact.read(os.path.join(MD, 'mirage.cact'))
if '--float' not in sys.argv:
    # The released model computes these matrices with 2-bit CQ weights (quantisation-aware trained).
    names = [f'top_{l}/self_attn/{p}_proj/kernel' for l in range(12) for p in ('q', 'k', 'v', 'gate', 'out')]
    names += [f'reader/{p}/kernel' for p in ['pw_0', 'pw_1', 'pw_2', 'out'] + [f'{a}_{b}' for a in ('up', 'down') for b in range(4)]]
    for k in names:
        W[k] = cact.quant_cq(W[k].T, 2, cb).T.copy()
sig = lambda x: 1 / (1 + np.exp(-x))

def detect(img, thr=0.3):
    I, r, h, w = M.letterbox(img); E, S, m = M.encoder(W, I, h, w); D = M.neck(W, E, S)
    O = D @ W['dense/out/kernel'] + W['dense/bias']; valid = m[8][..., 0] > 0; iw, ih = img.size; res = []
    for kind in (0, 1):
        hm = np.where(valid, O[..., kind], -1e9); p = np.pad(hm, 1, constant_values=-1e9); mx = sw(p, (3, 3)).max((-1, -2))
        for i, j in np.argwhere((hm == mx) & valid):
            s = sig(O[i, j, kind])
            if s < thr: continue
            v = O[i, j]; ww, hg = v[2 + 2 * kind], v[3 + 2 * kind]; dx, dy = v[6 + 2 * kind], v[7 + 2 * kind]
            b = np.array([j + dx - abs(ww) / 2, i + dy - abs(hg) / 2, j + dx + abs(ww) / 2, i + dy + abs(hg) / 2]) / 64 * 512 / r
            b = np.clip(b, 0, [iw, ih, iw, ih])
            res.append((kind, b, float(s)))
    return sorted(res, key=lambda x: -x[2])

for path in [a for a in sys.argv[1:] if not a.startswith('--')]:
    img = Image.open(path).convert('RGB'); iw, ih = img.size; out = {'objects': [], 'text': []}
    for kind, b, s in detect(img):
        b1000 = (b / [iw, ih, iw, ih] * 1000).round().astype(int).tolist()
        if kind == 0:
            out['objects'].append({'bbox': b1000, 'score': round(s, 3)})
        else:
            crop = img.crop((int(np.floor(b[0])), int(np.floor(b[1])), int(np.ceil(b[2])), int(np.ceil(b[3]))))
            U = max(1, int(np.round(48 * crop.width / crop.height)))
            out['text'].append({'string': M.read_strip(W, np.asarray(crop.resize((U, 48), Image.BILINEAR))), 'bbox': b1000, 'score': round(s, 3)})
    print(json.dumps({'image': os.path.basename(path), **out}))
