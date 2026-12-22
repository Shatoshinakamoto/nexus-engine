"""tests/real/runtime/_ogec_clips.py -- OGEC-9 test clips without ffmpeg (TEST TOOLING, not shipped).

Purpose: build the three fixed square test clips of ogec_video_measure.py / ogec_video_trail.py (static with sensor-like
noise, a pan across a wide photo, a small object moving over a still background) with numpy alone, for machines without
ffmpeg on PATH (the owner's PC, 2026-12-07). The geometry is the same as the ffmpeg filter graphs in those scripts;
the scaler (box-filtered bilinear here, bicubic in ffmpeg) and the noise differ, so numbers from the two backends are
compared only against a run with the same backend.
Inputs: photo paths (PNG always; JPEG and others when Pillow is installed). Outputs: uint8 arrays (frames, H, W, 3) and
PNG files written with zlib.
Security: decoded sizes are checked before any allocation (CWE-400: at most 64 Mpixel per photo, the PNG chunk total
is capped); PNG chunk CRCs are verified and only 8-bit RGB/RGBA/grey is accepted (CWE-20); files are only read, and
written with mode "xb" (no overwrite, CWE-73). No shell, no eval.
Dependencies: Python standard library, numpy; Pillow optional (only for non-PNG photos).
"""
import os, shutil, struct, zlib

import numpy as np

MAX_PIXELS = 64 * 1024 * 1024
MAX_PNG_BYTES = 256 * 1024 * 1024


def have_ffmpeg():
    """True when an ffmpeg executable is on PATH."""
    return shutil.which("ffmpeg") is not None


def _read_png(path):
    """Decodes an 8-bit, non-interlaced PNG (grey, grey+alpha, RGB, RGBA) to (H, W, 4) uint8 with all five filters."""
    data = open(path, "rb").read(MAX_PNG_BYTES + 1)
    if len(data) > MAX_PNG_BYTES or data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG (or too large)")
    i, idat, hdr = 8, [], None
    while i + 12 <= len(data):
        n = struct.unpack(">I", data[i:i + 4])[0]
        k, body = data[i + 4:i + 8], data[i + 8:i + 8 + n]
        if len(body) != n or struct.unpack(">I", data[i + 8 + n:i + 12 + n])[0] != (zlib.crc32(k + body) & 0xFFFFFFFF):
            raise ValueError("damaged PNG chunk")
        if k == b"IHDR":
            hdr = struct.unpack(">IIBBBBB", body[:13])
        elif k == b"IDAT":
            idat.append(body)
        elif k == b"IEND":
            break
        i += 12 + n
    if hdr is None:
        raise ValueError("PNG without a header")
    w, h, depth, ctype, _, _, interlace = hdr
    chans = {0: 1, 4: 2, 2: 3, 6: 4}.get(ctype)
    # SECURITY: only the simple layouts, and a size cap before the inflate buffer is used (CWE-20, CWE-400).
    if depth != 8 or chans is None or interlace != 0 or not (0 < w * h <= MAX_PIXELS):
        raise ValueError("unsupported PNG (8-bit grey/RGB/RGBA, not interlaced)")
    stride = w * chans
    d = zlib.decompressobj()
    raw = d.decompress(b"".join(idat), (stride + 1) * h + 1)
    if len(raw) != (stride + 1) * h:
        raise ValueError("PNG data size does not match its header")
    rows = np.frombuffer(raw, np.uint8).reshape(h, stride + 1)
    out = np.zeros((h, stride), np.uint8)
    prev = np.zeros(stride, np.int32)
    for y in range(h):
        f, line = rows[y, 0], rows[y, 1:].astype(np.int32)
        if f == 0:
            cur = line
        elif f == 2:
            cur = (line + prev) & 255
        elif f in (1, 3, 4):
            # Sub, Average and Paeth depend on the pixel to the left: one pass per pixel column (per channel vectorised).
            cur = np.zeros(stride, np.int32)
            for x in range(0, stride, chans):
                a = cur[x - chans:x] if x >= chans else np.zeros(chans, np.int32)
                b = prev[x:x + chans]
                if f == 1:
                    p = a
                elif f == 3:
                    p = (a + b) // 2
                else:
                    c = prev[x - chans:x] if x >= chans else np.zeros(chans, np.int32)
                    pa, pb, pc = np.abs(b - c), np.abs(a - c), np.abs(a + b - 2 * c)
                    p = np.where((pa <= pb) & (pa <= pc), a, np.where(pb <= pc, b, c))
                cur[x:x + chans] = (line[x:x + chans] + p) & 255
        else:
            raise ValueError("bad PNG filter")
        out[y] = cur
        prev = cur
    px = out.reshape(h, w, chans)
    if chans == 1:
        px = np.repeat(px, 3, 2)
    elif chans == 2:
        px = np.concatenate([np.repeat(px[..., :1], 3, 2), px[..., 1:]], 2)
    if px.shape[2] == 3:
        px = np.concatenate([px, np.full((h, w, 1), 255, np.uint8)], 2)
    return px


def load_rgba(path):
    """(H, W, 4) uint8 of a photo: Pillow when installed, else the PNG reader above (JPEG then needs Pillow)."""
    try:
        from PIL import Image  # optional dependency
    except ImportError:
        Image = None
    if Image is not None:
        with Image.open(path) as im:
            if im.width * im.height > MAX_PIXELS:
                raise ValueError("photo too large")
            return np.asarray(im.convert("RGBA"))
    with open(path, "rb") as f:
        magic = f.read(8)
    if magic != b"\x89PNG\r\n\x1a\n":
        raise SystemExit(f"{os.path.basename(path)} is not a PNG and Pillow is not installed: convert it to PNG first, "
                         "or put ffmpeg on PATH")
    return _read_png(path)


def resize(img, w, h):
    """Resizes (H, W, C) to (h, w, C): integer box pre-shrink, then bilinear with pixel-centre alignment."""
    src = img.astype(np.float32)
    fy, fx = max(1, src.shape[0] // max(1, h) // 2), max(1, src.shape[1] // max(1, w) // 2)
    if fy > 1 or fx > 1:
        hh, ww = src.shape[0] // fy * fy, src.shape[1] // fx * fx
        src = src[:hh, :ww].reshape(hh // fy, fy, ww // fx, fx, -1).mean((1, 3))
    H0, W0 = src.shape[:2]
    ys = np.clip((np.arange(h) + 0.5) * H0 / h - 0.5, 0, H0 - 1)
    xs = np.clip((np.arange(w) + 0.5) * W0 / w - 0.5, 0, W0 - 1)
    y0, x0 = np.floor(ys).astype(int), np.floor(xs).astype(int)
    y1, x1 = np.minimum(y0 + 1, H0 - 1), np.minimum(x0 + 1, W0 - 1)
    wy, wx = (ys - y0)[:, None, None], (xs - x0)[None, :, None]
    top = src[y0][:, x0] * (1 - wx) + src[y0][:, x1] * wx
    bot = src[y1][:, x0] * (1 - wx) + src[y1][:, x1] * wx
    return np.clip(top * (1 - wy) + bot * wy + 0.5, 0, 255).astype(np.uint8)


def cover(img, W, H):
    """Scale to cover W x H (keeping the aspect), then centre crop (ffmpeg force_original_aspect_ratio=increase,crop)."""
    s = max(W / img.shape[1], H / img.shape[0])
    w, h = max(W, round(img.shape[1] * s)), max(H, round(img.shape[0] * s))
    r = resize(img, w, h)
    y, x = (h - H) // 2, (w - W) // 2
    return r[y:y + H, x:x + W]


def build_clips(bg, pan, obj, W, H, N, names=("static", "pan", "action")):
    """The three test clips as uint8 (N, H, W, 3), same geometry as the ffmpeg graphs (noise seeded, so repeatable)."""
    out = {}
    b = cover(load_rgba(bg), W, H)[..., :3]
    if "static" in names:
        rng = np.random.default_rng(4)
        noise = rng.integers(-4, 5, size=(N, H, W, 1))
        out["static"] = np.clip(b[None].astype(np.int16) + noise, 0, 255).astype(np.uint8)
    if "pan" in names:
        p = load_rgba(pan)
        pw = max(W, round(p.shape[1] * H / p.shape[0]) // 2 * 2)
        wide = resize(p, pw, H)[..., :3]
        out["pan"] = np.stack([wide[:, min(n * (W // 64), pw - W):][:, :W] for n in range(N)])
    if "action" in names:
        S = W * 72 // 256
        o = resize(load_rgba(obj), S, S).astype(np.float32)
        alpha = o[..., 3:] / 255.0
        frames = []
        for n in range(N):
            f = b.astype(np.float32).copy()
            x, y = W // 16 + n * W * 9 // 256, W * 40 // 256 + n * W * 6 // 256
            # Clipped to the frame, like ffmpeg's overlay.
            x1, y1 = min(W, x + S), min(H, y + S)
            if x < W and y < H:
                part = o[: y1 - y, : x1 - x]
                a = alpha[: y1 - y, : x1 - x]
                f[y:y1, x:x1] = part[..., :3] * a + f[y:y1, x:x1] * (1 - a)
            frames.append(np.clip(f + 0.5, 0, 255).astype(np.uint8))
        out["action"] = np.stack(frames)
    return out


def object_masks(obj, W, H, N):
    """Where the moving object of the "action" clip is, per frame: bool (N, H, W), true where its alpha is above 0.

    Same placement as build_clips (and the ffmpeg overlay). Used by the trail score (2026-12-22): telling the object
    from the background by colour difference misses object pixels that happen to look like the background behind
    them, and those were then scored as "left behind" although the object still covers them.
    """
    S = W * 72 // 256
    alpha = resize(load_rgba(obj), S, S)[..., 3] > 0
    out = np.zeros((N, H, W), bool)
    for n in range(N):
        x, y = W // 16 + n * W * 9 // 256, W * 40 // 256 + n * W * 6 // 256
        if x < W and y < H:
            out[n, y:min(H, y + S), x:min(W, x + S)] = alpha[: min(H, y + S) - y, : min(W, x + S) - x]
    return out


def write_png(path, rgb):
    """Writes (H, W, 3) uint8 as a PNG (filter 0, zlib level 6). Refuses to overwrite (CWE-73)."""
    h, w, _ = rgb.shape
    raw = b"".join(b"\x00" + rgb[y].tobytes() for y in range(h))

    def chunk(k, body):
        return struct.pack(">I", len(body)) + k + body + struct.pack(">I", zlib.crc32(k + body) & 0xFFFFFFFF)

    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(raw, 6)) + chunk(b"IEND", b"")
    with open(path, "xb") as f:
        f.write(png)


if __name__ == "__main__":
    # `python -I _ogec_clips.py bg <photo> <side> <out.rgb>`: the background frame (cover + centre crop) as raw RGB24,
    # the input of the trail score's reference painting (ogec_video_loop perframe on 1 frame). Refuses to overwrite.
    import sys
    if len(sys.argv) != 5 or sys.argv[1] != "bg" or sys.argv[3] not in ("256", "384", "512"):
        sys.exit("usage: _ogec_clips.py bg <photo> <256|384|512> <out.rgb>")
    side = int(sys.argv[3])
    with open(sys.argv[4], "xb") as f:
        f.write(cover(load_rgba(sys.argv[2]), side, side)[..., :3].tobytes())
