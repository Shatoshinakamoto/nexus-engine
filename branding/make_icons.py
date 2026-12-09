#!/usr/bin/env python3
"""make_icons.py -- canonical branding generator for NEXUS Engine and NEXUS P2P Network apps.

Purpose
    The owner selected one canonical master mark (`branding/nexus-logo.png`, SHA-256
    `99eb1b4426dda69a5a3571ff945cbd21f68a1475624d81037c638e3eb24876d4`) to unify NEXUS Engine
    with the NEXUS P2P Network ecosystem:
      - **NEXUS Engine** (nexus-engine Desktop, claude-ui, nexus-engine/site) carries the clean,
        **UNBADGED** official brain-network logo.
      - **NEXUS P2P Network & IDE apps** add a high-contrast coloured corner badge per product:
        desktop = monitor (#0EA5E9), IDE = </> (#7C3AED), web/site = globe (#2563EB),
        node = server stack (#C026D3), TandemForge = anvil (#EA580C).

Inputs (trusted repository paths only)
    branding/nexus-logo.png (1024x1024 RGB master)

Outputs (only inside the explicit repository roots; no network or arbitrary paths, CWE-22)
    - Always inside `nexus-engine`:
      branding/nexus-logo-transparent.png, branding/variants/*.png
      claude-rust/src-tauri/icons/{icon.png,32x32.png,64x64.png,128x128.png,128x128@2x.png,icon.ico,icon.icns}
      claude-ui/public/{logo.png,favicon.png,favicon.ico}
      site/assets/logo.png, site/favicon.png, site/favicon.ico
    - With `--p2p-root DIR` (`P2P-AI` / `nexus-p2p-network`):
      P2P-AI-Desktop/app/src-tauri/icons/*, P2P-AI-Desktop/app/public/logo.png
      P2P-AI-Web/TypeScript/src/app/{favicon.ico,icon.png,apple-icon.png}
      P2P-AI-Nodes/Python/p2pmanager/static/{logo-node.png,logo-tray.png}
      site/assets/logo.png, site/favicon.png, site/favicon.ico
    - With `--ide-root DIR` (`P2P-AI-IDE` / `nexus-p2p-ide`):
      app/src-tauri/icons/*, vscode-extension/media/icon.png
    - With `--tandemforge-root DIR`:
      apps/desktop/src-tauri/icons/*, apps/desktop/src/assets/logo.png

Security
    - Reads one trusted local file (`branding/nexus-logo.png`), verifies fixed relative paths
      resolve strictly inside the given repository roots (CWE-22).
    - Designed to run under `python3 -I` (CWE-427).
"""
import argparse
import io
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageMath

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "branding" / "nexus-logo.png"
SS = 4

BADGE = {
    "desktop": (14, 165, 233),     # sky blue, monitor
    "ide": (124, 58, 237),         # purple, </>
    "web": (37, 99, 235),          # blue, globe
    "node": (192, 38, 211),        # magenta, server stack
    "tandemforge": (234, 88, 12),  # orange, anvil
}


def cut_out(path: Path) -> Image.Image:
    """Cut the brain logo cleanly from its light background with alpha un-blending."""
    im = Image.open(path).convert("RGB")
    if im.size != (1024, 1024):
        raise SystemExit(f"expected a 1024x1024 logo, got {im.size}")
    bg = (
        im.resize((32, 32), Image.BILINEAR)
        .filter(ImageFilter.MaxFilter(7))
        .resize(im.size, Image.BICUBIC)
    )
    p = [b.convert("F") for b in im.split()]
    q = [b.convert("F") for b in bg.split()]
    d = ImageMath.lambda_eval(
        lambda e: e["max"](e["max"](e["q0"] - e["p0"], e["q1"] - e["p1"]), e["q2"] - e["p2"]),
        p0=p[0],
        p1=p[1],
        p2=p[2],
        q0=q[0],
        q1=q[1],
        q2=q[2],
    )
    a = ImageMath.lambda_eval(lambda e: e["min"](e["max"]((e["d"] - 6.0) / 34.0, 0.0), 1.0), d=d)
    chans = []
    for pc, qc in zip(p, q):
        c = ImageMath.lambda_eval(
            lambda e: e["min"](
                e["max"]((e["p"] - (1.0 - e["a"]) * e["q"]) / e["max"](e["a"], 0.001), 0.0),
                255.0,
            ),
            p=pc,
            q=qc,
            a=a,
        )
        chans.append(c.convert("L"))
    alpha = ImageMath.lambda_eval(lambda e: e["a"] * 255.0, a=a).convert("L")
    box = Image.new("L", im.size, 0)
    ImageDraw.Draw(box).rectangle((150, 160, 880, 845), fill=255)
    alpha = Image.composite(alpha.point(lambda v: 0 if v < 12 else v), Image.new("L", im.size, 0), box)
    out = Image.merge("RGBA", chans + [alpha])
    cx, cy, half = 513, 500, 372
    return out.crop((cx - half, cy - half, cx + half, cy + half)).resize((1024, 1024), Image.LANCZOS)


def _glyph(kind: str, d: ImageDraw.ImageDraw, box, w: int):
    x0, y0, x1, y1 = box
    cx, cy, s = (x0 + x1) / 2, (y0 + y1) / 2, x1 - x0
    white = (255, 255, 255, 255)
    if kind == "desktop":
        d.rounded_rectangle(
            (x0 + 0.12 * s, y0 + 0.2 * s, x1 - 0.12 * s, y0 + 0.66 * s),
            radius=0.05 * s,
            outline=white,
            width=w,
        )
        d.line((cx, y0 + 0.66 * s, cx, y0 + 0.78 * s), fill=white, width=w)
        d.line((cx - 0.2 * s, y0 + 0.8 * s, cx + 0.2 * s, y0 + 0.8 * s), fill=white, width=w)
    elif kind == "ide":
        d.line(
            (x0 + 0.34 * s, y0 + 0.3 * s, x0 + 0.16 * s, cy, x0 + 0.34 * s, y0 + 0.7 * s),
            fill=white,
            width=w,
            joint="curve",
        )
        d.line(
            (x1 - 0.34 * s, y0 + 0.3 * s, x1 - 0.16 * s, cy, x1 - 0.34 * s, y0 + 0.7 * s),
            fill=white,
            width=w,
            joint="curve",
        )
        d.line((cx + 0.07 * s, y0 + 0.24 * s, cx - 0.07 * s, y0 + 0.76 * s), fill=white, width=w)
    elif kind == "web":
        r = 0.33 * s
        d.ellipse((cx - r, cy - r, cx + r, cy + r), outline=white, width=w)
        d.ellipse((cx - 0.14 * s, cy - r, cx + 0.14 * s, cy + r), outline=white, width=w)
        d.line((cx - r, cy, cx + r, cy), fill=white, width=w)
        d.line((cx, cy - r, cx, cy + r), fill=white, width=w)
    elif kind == "node":
        for i in range(3):
            t = y0 + (0.2 + i * 0.21) * s
            d.rounded_rectangle(
                (x0 + 0.18 * s, t, x1 - 0.18 * s, t + 0.16 * s),
                radius=0.03 * s,
                outline=white,
                width=w,
            )
            d.ellipse((x1 - 0.32 * s, t + 0.05 * s, x1 - 0.26 * s, t + 0.11 * s), fill=white)
    elif kind == "tandemforge":
        d.polygon(
            [
                (x0 + 0.12 * s, y0 + 0.32 * s),
                (x1 - 0.14 * s, y0 + 0.32 * s),
                (x1 - 0.14 * s, y0 + 0.46 * s),
                (x1 - 0.3 * s, y0 + 0.52 * s),
                (x0 + 0.38 * s, y0 + 0.52 * s),
                (x0 + 0.3 * s, y0 + 0.44 * s),
                (x0 + 0.12 * s, y0 + 0.4 * s),
            ],
            fill=white,
        )
        d.rectangle((x0 + 0.42 * s, y0 + 0.52 * s, x1 - 0.36 * s, y0 + 0.64 * s), fill=white)
        d.rounded_rectangle(
            (x0 + 0.3 * s, y0 + 0.64 * s, x1 - 0.24 * s, y0 + 0.74 * s),
            radius=0.02 * s,
            fill=white,
        )
    else:
        raise ValueError(kind)


def badge(base: Image.Image, kind: str, corner: str = "br", frac: float = 0.44) -> Image.Image:
    size = base.size[0] * SS
    layer = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    d = ImageDraw.Draw(layer)
    r, pad, ring = frac * size / 2, 0.02 * size, 0.035 * size
    cx = cy = (size - r - pad) if corner == "br" else (r + pad)
    d.ellipse((cx - r, cy - r, cx + r, cy + r), fill=(255, 255, 255, 255))
    d.ellipse((cx - r + ring, cy - r + ring, cx + r - ring, cy + r - ring), fill=BADGE[kind] + (255,))
    g = r * 1.25
    _glyph(kind, d, (cx - g / 2, cy - g / 2, cx + g / 2, cy + g / 2), int(0.028 * size * frac / 0.44))
    out = base.copy()
    out.alpha_composite(layer.resize(base.size, Image.LANCZOS))
    return out


def _png(img: Image.Image, size: int) -> bytes:
    buf = io.BytesIO()
    img.resize((size, size), Image.LANCZOS).save(buf, "PNG", optimize=True)
    return buf.getvalue()


def _ico(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "ICO", sizes=[(16, 16), (24, 24), (32, 32), (48, 48), (64, 64), (128, 128), (256, 256)])
    return buf.getvalue()


def _icns(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.save(buf, "ICNS", sizes=[16, 32, 64, 128, 256, 512, 1024])
    return buf.getvalue()


def tauri_set(img: Image.Image, include_64: bool = False) -> dict[str, bytes]:
    d = {
        "icon.png": _png(img, 512),
        "32x32.png": _png(img, 32),
        "128x128.png": _png(img, 128),
        "128x128@2x.png": _png(img, 256),
        "icon.ico": _ico(img),
        "icon.icns": _icns(img),
    }
    if include_64:
        d["64x64.png"] = _png(img, 64)
    return d


def tandemforge_set(img: Image.Image) -> dict[str, bytes]:
    files = tauri_set(img, include_64=True)
    for n in (30, 44, 71, 89, 107, 142, 150, 284, 310):
        files[f"Square{n}x{n}Logo.png"] = _png(img, n)
    files["StoreLogo.png"] = _png(img, 50)
    return files


def plan(p2p_root=None, ide_root=None, tf_root=None) -> dict[Path, bytes]:
    master = cut_out(SRC)
    v = {k: badge(master, k) for k in BADGE}
    tray = badge(master, "node", corner="tl", frac=0.40)

    # Canonical clean unbadged NEXUS Engine master & variants
    files = {ROOT / "branding" / "nexus-logo-transparent.png": _png(master, 1024)}
    for k, img in v.items():
        files[ROOT / "branding" / "variants" / f"p2p-{k}.png"] = _png(img, 512)
    files[ROOT / "branding" / "variants" / "p2p-tray-base.png"] = _png(tray, 512)

    # NEXUS Engine Desktop (tauri), claude-ui header/favicon, and site (UNBADGED)
    for name, blob in tauri_set(master, include_64=True).items():
        files[ROOT / "claude-rust/src-tauri/icons" / name] = blob
    files[ROOT / "claude-ui/public/logo.png"] = _png(master, 128)
    files[ROOT / "claude-ui/public/favicon.png"] = _png(master, 64)
    files[ROOT / "claude-ui/public/favicon.ico"] = _ico(master)
    files[ROOT / "site/assets/logo.png"] = _png(master, 128)
    files[ROOT / "site/favicon.png"] = _png(master, 64)
    files[ROOT / "site/favicon.ico"] = _ico(master)

    if p2p_root:
        p2p = Path(p2p_root).resolve()
        files[p2p / "branding/p2p-ai-logo-transparent.png"] = _png(master, 1024)
        for k, img in v.items():
            files[p2p / "branding/variants" / f"p2p-ai-{k}.png"] = _png(img, 512)
        files[p2p / "branding/variants/p2p-ai-tray-base.png"] = _png(tray, 512)
        for name, blob in tauri_set(v["desktop"]).items():
            files[p2p / "P2P-AI-Desktop/app/src-tauri/icons" / name] = blob
        files[p2p / "P2P-AI-Desktop/app/public/logo.png"] = _png(v["desktop"], 64)
        web = p2p / "P2P-AI-Web/TypeScript/src/app"
        files[web / "favicon.ico"] = _ico(v["web"])
        files[web / "icon.png"] = _png(v["web"], 512)
        files[web / "apple-icon.png"] = _png(v["web"], 180)
        static = p2p / "P2P-AI-Nodes/Python/p2pmanager/static"
        files[static / "logo-node.png"] = _png(v["node"], 256)
        files[static / "logo-tray.png"] = _png(tray, 256)
        files[p2p / "site/assets/logo.png"] = _png(v["web"], 128)
        files[p2p / "site/favicon.png"] = _png(v["web"], 64)
        files[p2p / "site/favicon.ico"] = _ico(v["web"])

    if ide_root:
        ide = Path(ide_root).resolve()
        for name, blob in tauri_set(v["ide"]).items():
            files[ide / "app/src-tauri/icons" / name] = blob
        files[ide / "vscode-extension/media/icon.png"] = _png(v["ide"], 128)

    if tf_root:
        tf = Path(tf_root).resolve()
        for name, blob in tandemforge_set(v["tandemforge"]).items():
            files[tf / "apps/desktop/src-tauri/icons" / name] = blob
        files[tf / "apps/desktop/src/assets/logo.png"] = _png(v["tandemforge"], 128)

    return files


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--p2p-root", help="P2P-AI / nexus-p2p-network checkout to write badged icons into")
    ap.add_argument("--ide-root", help="P2P-AI-IDE / nexus-p2p-ide checkout to write badged icons into")
    ap.add_argument("--tandemforge-root", help="TandemForge checkout to also write its icons into")
    ap.add_argument("--check", action="store_true", help="exit 1 if any committed icon differs from a fresh build")
    args = ap.parse_args(argv)
    roots = [ROOT] + [Path(r).resolve() for r in (args.p2p_root, args.ide_root, args.tandemforge_root) if r]
    stale = []
    for path, blob in plan(args.p2p_root, args.ide_root, args.tandemforge_root).items():
        if not any(path.resolve().is_relative_to(r) for r in roots):
            raise SystemExit(f"refusing to write outside repositories: {path}")
        if args.check:
            if not path.is_file() or path.read_bytes() != blob:
                stale.append(path)
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(blob)
        print("wrote", path.relative_to(next(r for r in roots if path.resolve().is_relative_to(r))))
    if stale:
        print("out of date (run python3 -I branding/make_icons.py):", *stale, sep="\n  ")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
