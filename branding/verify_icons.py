#!/usr/bin/env python3
"""verify_icons.py -- checks clean unbadged NEXUS Engine icons and corner-badged NEXUS P2P icons.

Usage:
    python3 -I branding/verify_icons.py . [../P2P-AI] [../P2P-AI-IDE] [../TandemForge]
"""
import sys
from pathlib import Path
from PIL import Image

nexus = Path(sys.argv[1])
p2p = Path(sys.argv[2]) if len(sys.argv) > 2 and sys.argv[2] != "-" else None
ide = Path(sys.argv[3]) if len(sys.argv) > 3 and sys.argv[3] != "-" else None
tf = Path(sys.argv[4]) if len(sys.argv) > 4 and sys.argv[4] != "-" else None

ok = fail = 0


def check(cond, msg):
    global ok, fail
    print(("PASS " if cond else "FAIL ") + msg)
    ok += int(bool(cond))
    fail += int(not cond)


BADGE = {
    "desktop": (14, 165, 233),
    "ide": (124, 58, 237),
    "web": (37, 99, 235),
    "node": (192, 38, 211),
    "tandemforge": (234, 88, 12),
}


def badge_col(img: Image.Image):
    im = img.convert("RGBA").resize((1024, 1024))
    c = int(1024 - 0.22 * 1024 - 0.02 * 1024)
    return im.getpixel((c + 165, c))


def near(a, b, t=30):
    return all(abs(x - y) <= t for x, y in zip(a[:3], b))


def check_unbadged_tauri(d: Path):
    for n, s in [("32x32.png", 32), ("64x64.png", 64), ("128x128.png", 128), ("128x128@2x.png", 256), ("icon.png", 512)]:
        im = Image.open(d / n)
        check(im.size == (s, s) and im.mode == "RGBA", f"nexus/{n} {im.size} {im.mode}")
        check(im.getpixel((0, 0))[3] == 0, f"nexus/{n} transparent top-left corner")
    icon_im = Image.open(d / "icon.png")
    # Clean unbadged logo must keep its bottom-right badge corner transparent!
    br = badge_col(icon_im)
    check(br[3] < 20, f"nexus/icon.png is unbadged (bottom-right alpha={br[3]})")
    ico = Image.open(d / "icon.ico")
    sizes = sorted(ico.info.get("sizes", []))
    check({(16, 16), (32, 32), (48, 48), (256, 256)} <= set(sizes), f"nexus/icon.ico sizes {sizes}")
    icns = Image.open(d / "icon.icns")
    check(icns.size[0] >= 512, f"nexus/icon.icns largest {icns.size}")


def check_badged_tauri(d: Path, kind: str):
    for n, s in [("32x32.png", 32), ("128x128.png", 128), ("128x128@2x.png", 256), ("icon.png", 512)]:
        im = Image.open(d / n)
        check(im.size == (s, s) and im.mode == "RGBA", f"{kind}/{n} {im.size} {im.mode}")
        check(im.getpixel((0, 0))[3] == 0, f"{kind}/{n} transparent corner")
    col = badge_col(Image.open(d / "icon.png"))
    check(col[3] > 200 and near(col, BADGE[kind]), f"{kind} badge colour {col[:3]}")


check_unbadged_tauri(nexus / "claude-rust/src-tauri/icons")
check(Image.open(nexus / "claude-ui/public/logo.png").size == (128, 128), "claude-ui/public/logo.png 128")
check(Image.open(nexus / "site/assets/logo.png").size == (128, 128), "nexus site/assets/logo.png 128")
check(badge_col(Image.open(nexus / "site/assets/logo.png"))[3] < 20, "nexus site logo unbadged")

if p2p:
    check_badged_tauri(p2p / "P2P-AI-Desktop/app/src-tauri/icons", "desktop")
    web = p2p / "P2P-AI-Web/TypeScript/src/app"
    check(Image.open(web / "icon.png").size == (512, 512), "p2p web icon.png 512")
    check(Image.open(web / "apple-icon.png").size == (180, 180), "p2p web apple-icon.png 180")
    check(near(badge_col(Image.open(web / "icon.png")), BADGE["web"]), "p2p web badge colour")
    check(Image.open(p2p / "site/assets/logo.png").size == (128, 128), "p2p site/assets/logo.png 128")
    check(near(badge_col(Image.open(p2p / "site/assets/logo.png")), BADGE["web"]), "p2p site badge colour")
    st = p2p / "P2P-AI-Nodes/Python/p2pmanager/static"
    check(near(badge_col(Image.open(st / "logo-node.png")), BADGE["node"]), "node badge colour")
    t = Image.open(st / "logo-tray.png").convert("RGBA").resize((1024, 1024))
    check(near(t.getpixel((int(0.20 * 1024 + 0.02 * 1024) + 150, int(0.20 * 1024 + 0.02 * 1024))), BADGE["node"]), "tray top-left badge")
    check(t.getpixel((1000, 1000))[3] == 0, "tray lower-right clear for status light")

if ide:
    check_badged_tauri(ide / "app/src-tauri/icons", "ide")
    check(Image.open(ide / "vscode-extension/media/icon.png").size == (128, 128), "ide vscode extension icon 128")

if tf:
    check_badged_tauri(tf / "apps/desktop/src-tauri/icons", "tandemforge")

print(f"passed {ok} failed {fail}")
sys.exit(1 if fail else 0)
