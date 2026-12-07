"""Decode `nexus-settings code --qr` terminal output with zxing-cpp and compare with the printed code."""
import subprocess, sys
import zxingcpp
from PIL import Image
NS, files = sys.argv[1], sys.argv[2:]
ok = 0
for f in files:
    p = subprocess.run([NS, "code", f, "--qr"], capture_output=True, text=True, check=True)
    code = p.stdout.strip()
    lines = [l for l in p.stderr.split("\n") if l and l[0] in "█▀▄ "]
    w = len(lines[0]); rows = []
    for l in lines:
        top = [c in " ▄" for c in l]; bot = [c in " ▀" for c in l]
        rows += [top, bot]
    s = 8
    img = Image.new("L", (w * s + 40, len(rows) * s + 40), 255)
    for y, r in enumerate(rows):
        for x, d in enumerate(r):
            if d:
                img.paste(0, (20 + x * s, 20 + y * s, 20 + x * s + s, 20 + y * s + s))
    res = zxingcpp.read_barcodes(img)
    got = res[0].text if res else None
    good = got == code
    ok += good
    print(f"{'PASS' if good else 'FAIL'} {f}: {len(code)} chars, decoded {'same' if good else repr(got)[:60]}")
print(f"passed={ok} failed={len(files)-ok}")
sys.exit(0 if ok == len(files) else 1)
