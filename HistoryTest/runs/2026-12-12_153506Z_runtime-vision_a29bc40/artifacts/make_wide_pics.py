"""Makes two wide test pictures for the PRC-13 pan-and-scan check. Usage: python -I make_wide_pics.py <out dir>."""
import sys
from PIL import Image, ImageDraw, ImageFont
out = sys.argv[1]
# 1) Six coloured squares in a row, 2400 x 400 (ratio 6: four crops).
colours = [("red", (220, 30, 30)), ("green", (30, 170, 60)), ("blue", (40, 70, 220)), ("yellow", (240, 220, 30)),
           ("black", (10, 10, 10)), ("orange", (250, 140, 20))]
im = Image.new("RGB", (2400, 400), (255, 255, 255))
d = ImageDraw.Draw(im)
for i, (_, c) in enumerate(colours):
    x = 400 * i + 60
    d.rectangle([x, 80, x + 280, 320], fill=c)
im.save(f"{out}/squares-wide.png")
# 2) A banner with small words spread along a 3000 x 300 strip (ratio 10: four crops of 750 x 300).
im = Image.new("RGB", (3000, 300), (255, 255, 255))
d = ImageDraw.Draw(im)
font = ImageFont.load_default(size=44)
words = ["APPLE", "RIVER", "CASTLE", "PENGUIN", "VIOLIN", "GARDEN"]
for i, w in enumerate(words):
    d.text((60 + 490 * i, 125), w, fill=(0, 0, 0), font=font)
im.save(f"{out}/words-wide.png")
print("ok")
