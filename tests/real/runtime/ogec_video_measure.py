#!/usr/bin/env python3 -I
"""tests/real/runtime/ogec_video_measure.py -- OGEC-9 measurement (TEST TOOLING, not shipped).

Purpose: build three fixed square clips (256-512 px) from local photos with ffmpeg (static with sensor-like noise, a pan across a
wide photo, a small object moving over a still background), then run examples/ogec_video_loop on each:
`predict` (claim OGEC-C7: share of patches predictable after block-motion warping), `perframe` (SD-Turbo
image-to-image on every whole frame, the baseline) and `loop` (refine only the changed part). Writes the JSON lines,
the output clips as MP4 and a first/last-frame strip per clip for visual review.
Inputs: --bench (example binary), --sd (SD-Turbo folder), --bg / --pan / --obj (photos), --out (new folder),
--frames (2..=64), --clips (comma list of static, pan, action), --modes (comma list of predict, proxy, perframe, loop), --outlier (0..=1, OGEC-9b outlier share), --memory (0/1, OGEC-9b background memory), --painted (0/1, OGEC-9b painted context), --settle (0..=8, OGEC-9b settle radius), --plate (0..=64, OGEC-9c look-ahead window in frames, 0 = off), --side (256/384/512), --min-box (64..512, smallest refined box), --box-strength (0.05..=1, strength for boxes smaller than the frame; default min(--strength, 0.2)), --steps (1..=4), --strength (0.05..=1).
--backend (auto | ffmpeg | numpy, 2026-12-07): how the clips are built; `auto` uses ffmpeg when it is on PATH, else
numpy (`_ogec_clips.py`; PNG photos, or any photo when Pillow is installed). Numbers are compared only between runs
with the same backend.
Outputs: <out>/<clip>_<mode>.jsonl, <out>/<clip>_<mode>.mp4 (ffmpeg) or <out>/<clip>_<mode>.rgb (raw RGB24 frames,
numpy backend), <out>/<clip>_strip.png, <out>/summary.json (with the backend used).
Security: argument lists only (no shell, CWE-78); output folder must not exist (no overwrite, CWE-73); the prompt is a
fixed benign style prompt. Dependencies: Python standard library; ffmpeg on PATH or numpy (+ optional Pillow).
"""
import argparse, json, os, shutil, subprocess, sys

ap = argparse.ArgumentParser()
for a in ("--bench", "--sd", "--bg", "--pan", "--obj", "--out"):
    ap.add_argument(a, required=True)
ap.add_argument("--frames", type=int, default=16)
ap.add_argument("--modes", default="predict,perframe,loop")
ap.add_argument("--side", type=int, default=256, choices=[256, 384, 512])
ap.add_argument("--min-box", type=int, default=64, choices=[64, 128, 192, 256, 320, 384, 448, 512])
ap.add_argument("--box-strength", type=float)  # OGEC-9b: strength for boxes smaller than the frame (default: min(--strength, 0.2))
ap.add_argument("--clips", default="static,pan,action")  # comma list of static, pan, action
ap.add_argument("--settle", type=int, default=2, choices=range(0, 9))  # OGEC-9b settle radius in patches
ap.add_argument("--painted", type=int, default=0, choices=[0, 1])  # OGEC-9b painted context on/off
ap.add_argument("--memory", type=int, default=0, choices=[0, 1])  # OGEC-9b background memory on/off
ap.add_argument("--outlier", type=float, default=0.01)  # OGEC-9b outlier share; 1.0 = OGEC-9 behaviour
ap.add_argument("--plate", type=int, default=8, choices=range(0, 65))  # OGEC-9c look-ahead window in frames, 0 = off
ap.add_argument("--steps", type=int, default=2)
ap.add_argument("--strength", type=float, default=0.5)
ap.add_argument("--backend", default="auto", choices=["auto", "ffmpeg", "numpy"])
a = ap.parse_args()
if not (2 <= a.frames <= 64 and 1 <= a.steps <= 4 and 0.05 <= a.strength <= 1 and 0 <= a.outlier <= 1):
    sys.exit("frames 2..=64, steps 1..=4, strength 0.05..=1, outlier 0..=1")
os.makedirs(a.out)  # SECURITY: fails if it exists (CWE-73)
W = H = a.side
os.environ["OGEC_VIDEO_MIN_BOX"] = str(a.min_box)
os.environ["OGEC_VIDEO_OUTLIER"] = str(a.outlier)
os.environ["OGEC_VIDEO_MEMORY"] = str(a.memory)
os.environ["OGEC_VIDEO_PAINTED"] = str(a.painted)
if a.box_strength is not None:
    if not 0.05 <= a.box_strength <= 1:
        sys.exit("box-strength 0.05..=1")
    os.environ["OGEC_VIDEO_BOX_STRENGTH"] = str(a.box_strength)
os.environ["OGEC_VIDEO_SETTLE"] = str(a.settle)
os.environ["OGEC_VIDEO_PLATE"] = str(a.plate)
N = a.frames
PROMPT = "an oil painting, thick brush strokes, vivid colours"
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _ogec_clips as C  # noqa: E402  (test helper next to this script)
BACKEND = a.backend if a.backend != "auto" else ("ffmpeg" if C.have_ffmpeg() else "numpy")
if BACKEND == "ffmpeg" and not C.have_ffmpeg():
    sys.exit("--backend ffmpeg needs ffmpeg on PATH")
print(json.dumps({"clip_backend": BACKEND}), flush=True)
FF = ["ffmpeg", "-loglevel", "error", "-y"]


def clip(name, args):
    path = os.path.join(a.out, name + ".rgb")
    subprocess.run(FF + args + ["-frames:v", str(N), "-f", "rawvideo", "-pix_fmt", "rgb24", path], check=True)
    assert os.path.getsize(path) == W * H * 3 * N
    return path


def numpy_clips():
    """The same three clips built with numpy (no ffmpeg), written as raw RGB24 like the ffmpeg path."""
    wanted_ = [c for c in ("static", "pan", "action") if c in a.clips.split(",")]
    built = C.build_clips(a.bg, a.pan, a.obj, W, H, N, wanted_)
    paths = {}
    for name in ("static", "pan", "action"):
        path = os.path.join(a.out, name + ".rgb")
        with open(path, "xb") as f:
            if name in built:
                f.write(built[name].tobytes())
        paths[name] = path
    return paths


clips = numpy_clips() if BACKEND == "numpy" else {
    "static": clip("static", ["-loop", "1", "-i", a.bg, "-vf",
                              f"scale={W}:{H}:force_original_aspect_ratio=increase,crop={W}:{H},noise=alls=4:allf=t"]),
    "pan": clip("pan", ["-loop", "1", "-i", a.pan, "-vf",
                        f"scale=-2:{H},crop={W}:{H}:'min(n*{W//64},iw-{W})':0"]),
    "action": clip("action", ["-loop", "1", "-i", a.bg, "-loop", "1", "-i", a.obj, "-filter_complex",
                              f"[0]scale={W}:{H}:force_original_aspect_ratio=increase,crop={W}:{H}[b];"
                              f"[1]scale={W*72//256}:{W*72//256}[o];[b][o]overlay=x='{W//16}+n*{W*9//256}':y='{W*40//256}+n*{W*6//256}'"]),
}
summary = {}
wanted = set(a.clips.split(","))
for name, path in clips.items():
    if name not in wanted:
        os.remove(path)
        continue
    modes = [m for m in a.modes.split(",") if m in ("predict", "proxy", "perframe", "loop")]
    for mode in modes:
        out_rgb = os.path.join(a.out, f"{name}_{mode}.out.rgb")
        cmd = [a.bench, mode, a.sd if mode not in ("predict", "proxy") else "-", path, str(W), str(H), str(N), str(a.steps),
               str(a.strength), out_rgb, "--", PROMPT]
        r = subprocess.run(cmd, capture_output=True, text=True)
        with open(os.path.join(a.out, f"{name}_{mode}.jsonl"), "x") as f:
            f.write(r.stdout)
        print(r.stdout.strip().splitlines()[-1] if r.stdout.strip() else r.stderr.strip(), flush=True)
        if r.returncode != 0:
            sys.exit(f"{name} {mode} failed")
        summary[f"{name}_{mode}"] = json.loads(r.stdout.strip().splitlines()[-1])
        if mode in ("perframe", "loop") and BACKEND == "numpy":
            # No ffmpeg: keep the raw output frames for ogec_video_trail.py (--video NAME=<clip>_<mode>.rgb).
            shutil.copyfile(out_rgb, os.path.join(a.out, f"{name}_{mode}.rgb"))
        elif mode in ("perframe", "loop"):
            subprocess.run(FF + ["-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-r", "8", "-i", out_rgb,
                                 "-pix_fmt", "yuv420p", os.path.join(a.out, f"{name}_{mode}.mp4")], check=True)
    # Strip: source and each model output; first and last frame of each.
    if BACKEND == "numpy":
        import numpy as np
        srcs = [path] + [os.path.join(a.out, f"{name}_{m}.out.rgb") for m in ("perframe", "loop") if m in modes]
        rows = []
        for src in srcs:
            v = np.fromfile(src, np.uint8).reshape(N, H, W, 3)
            rows.append(np.concatenate([v[0], v[N - 1]], 1))
        C.write_png(os.path.join(a.out, f"{name}_strip.png"), np.concatenate(rows, 0))
    ins, parts = [], []
    srcs = [path] + [os.path.join(a.out, f"{name}_{m}.out.rgb") for m in ("perframe", "loop") if m in modes]
    for k, src in enumerate(srcs):
        ins += ["-f", "rawvideo", "-pix_fmt", "rgb24", "-s", f"{W}x{H}", "-i", src]
        parts.append(f"[{k}]select='eq(n\\,0)+eq(n\\,{N-1})',tile=2x1[t{k}]")
    if BACKEND == "ffmpeg":
        subprocess.run(FF + ins + ["-filter_complex", ";".join(parts) + ";" + "".join(f"[t{k}]" for k in range(len(srcs))) + f"vstack={len(srcs)}", "-frames:v", "1",
                               os.path.join(a.out, f"{name}_strip.png")], check=True)
    for m in [m for m in ("perframe", "loop", "proxy") if m in modes]:
        os.remove(os.path.join(a.out, f"{name}_{m}.out.rgb"))
    os.remove(path)
summary["clip_backend"] = BACKEND
with open(os.path.join(a.out, "summary.json"), "x") as f:
    json.dump(summary, f, indent=1)
