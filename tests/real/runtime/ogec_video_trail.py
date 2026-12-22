#!/usr/bin/env python3 -I
"""tests/real/runtime/ogec_video_trail.py -- OGEC-9b trail score (TEST TOOLING, not shipped).

Purpose: score how much of a moving object stays behind in a video-loop output. The moving-object clip of
ogec_video_measure.py is rebuilt (same photos, size and frame count); the "swept" region is every pixel the object
covered in an earlier frame but no longer covers in the last frame. In that region the last output frame is compared
with a reference painting of the background alone (SD-Turbo on the photo without the object, same prompt, seed and
settings): a trail shows as object-coloured paint there and lowers the PSNR. The share of swept pixels that differ
from the reference by more than 64 (largest channel) is reported too.
Inputs: --bg / --obj (photos), --ref (raw RGB24 reference painting), --side, --frames, and one or more
--video NAME=PATH (MP4 outputs, or raw .rgb frames from the numpy backend), --backend auto|ffmpeg|numpy (as in
ogec_video_measure.py; use the backend the clips were made with), --mask alpha|diff (2026-12-22: how the object is
told from the background. `alpha`, the default, uses the object's own alpha at its known position, widened by 2 px
for the resampled rim; `diff` is the earlier rule, a colour difference above 30 between the clip and the background,
which counts object pixels that look like the background behind them as "left behind". Scores are compared only
between runs with the same mask). Outputs: JSON on stdout, one line per video, and --png (optional new file) with the
last frames side by side above their swept-region difference maps.
Security: argument lists only (no shell, CWE-78); sizes checked before reshaping (CWE-20); --png must not exist
(no overwrite, CWE-73). Dependencies: Python standard library, numpy; ffmpeg on PATH or the numpy backend (`_ogec_clips.py`).
"""
import argparse, json, os, subprocess, sys

import numpy as np

ap = argparse.ArgumentParser()
ap.add_argument("--bg", required=True)
ap.add_argument("--obj", required=True)
ap.add_argument("--ref", required=True)
ap.add_argument("--side", type=int, default=512, choices=[256, 384, 512])
ap.add_argument("--frames", type=int, default=8)
ap.add_argument("--video", action="append", required=True, help="NAME=PATH of an output MP4")
ap.add_argument("--png")
ap.add_argument("--backend", default="auto", choices=["auto", "ffmpeg", "numpy"])
ap.add_argument("--mask", default="alpha", choices=["alpha", "diff"])
a = ap.parse_args()
W = H = a.side
N = a.frames
if not 2 <= N <= 64:
    sys.exit("frames 2..=64")
FF = ["ffmpeg", "-loglevel", "error"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _ogec_clips as C  # noqa: E402  (test helper next to this script)
BACKEND = a.backend if a.backend != "auto" else ("ffmpeg" if C.have_ffmpeg() else "numpy")


def raw(args, n):
    """Runs ffmpeg into raw RGB24 on stdout and checks the size (CWE-20)."""
    out = subprocess.run(FF + args + ["-frames:v", str(n), "-f", "rawvideo", "-pix_fmt", "rgb24", "-"],
                         check=True, capture_output=True).stdout
    if len(out) != W * H * 3 * n:
        sys.exit("unexpected frame data size")
    return np.frombuffer(out, np.uint8).reshape(n, H, W, 3).astype(np.int16)


# Same clip as ogec_video_measure.py ("action"), and the background alone.
if BACKEND == "numpy":
    # Same clip as ogec_video_measure.py --backend numpy, and the background alone (no ffmpeg).
    clip = C.build_clips(a.bg, a.bg, a.obj, W, H, N, ("action",))["action"].astype(np.int16)
    bg = C.cover(C.load_rgba(a.bg), W, H)[..., :3].astype(np.int16)
else:
    clip = raw(["-loop", "1", "-i", a.bg, "-loop", "1", "-i", a.obj, "-filter_complex",
                f"[0]scale={W}:{H}:force_original_aspect_ratio=increase,crop={W}:{H}[b];"
                f"[1]scale={W*72//256}:{W*72//256}[o];[b][o]overlay=x='{W//16}+n*{W*9//256}':y='{W*40//256}+n*{W*6//256}'"], N)
    bg = raw(["-loop", "1", "-i", a.bg, "-vf", f"scale={W}:{H}:force_original_aspect_ratio=increase,crop={W}:{H}"], 1)[0]
ref = np.fromfile(a.ref, np.uint8)
if ref.size != W * H * 3:
    sys.exit("reference size does not match --side")
ref = ref.reshape(H, W, 3).astype(np.int16)
if a.mask == "diff":
    obj = np.abs(clip - bg[None]).max(-1) > 30  # where the object is, per frame (earlier rule)
    swept = obj[:-1].any(0) & ~obj[-1]
else:
    obj = C.object_masks(a.obj, W, H, N)
    last = obj[-1].copy()
    # Widen the last position by 2 px (resampled rim): shifted copies, kept inside the frame.
    for dy in range(-2, 3):
        for dx in range(-2, 3):
            ys, yd = (slice(dy, None), slice(None, H - dy)) if dy >= 0 else (slice(None, dy), slice(-dy, None))
            xs, xd = (slice(dx, None), slice(None, W - dx)) if dx >= 0 else (slice(None, dx), slice(-dx, None))
            last[yd, xd] |= obj[-1][ys, xs]
    swept = obj[:-1].any(0) & ~last
if not swept.any():
    sys.exit("the object leaves no swept area in this clip")
res = {"swept_pixels": int(swept.sum()), "mask": a.mask}
tiles = []
for spec in a.video:
    name, _, path = spec.partition("=")
    if path.endswith(".rgb"):
        # Raw RGB24 frames (ogec_video_measure.py --backend numpy); size checked before reshaping (CWE-20).
        v = np.fromfile(path, np.uint8)
        if v.size != N * W * H * 3:
            sys.exit(f"{name}: raw output size does not match --frames / --side")
        last = v.reshape(N, H, W, 3)[N - 1].astype(np.int16)
    else:
        last = raw(["-i", path, "-vf", f"select=eq(n\\,{N-1})"], 1)[0]
    d = np.abs(last - ref)
    mse = float((d[swept] ** 2).mean())
    psnr = 99.0 if mse == 0 else 10 * np.log10(255 * 255 / mse)
    off = float((d.max(-1)[swept] > 64).mean())
    print(json.dumps({"video": name, "swept_psnr_vs_background_db": round(psnr, 2), "swept_far_share": round(off, 4),
                      **res}))
    m = np.where(swept[..., None], np.minimum(d * 3, 255), 0)
    tiles.append(np.concatenate([last, m], 0).astype(np.uint8))
if a.png:
    if os.path.exists(a.png):
        sys.exit("--png exists")
    img = np.concatenate(tiles, 1)
    if BACKEND == "numpy":
        C.write_png(a.png, img)
    else:
        subprocess.run(FF + ["-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{img.shape[1]}x{img.shape[0]}", "-i", "-",
                             a.png], input=img.tobytes(), check=True)
