"""Makes shapes-384x256.png (red circle, blue square, green triangle on white) for the PRC-18 Qwen3-VL check; 384 x 256
is a fixed point of Qwen3-VL's smart_resize (multiples of 32, area within 256^2..768^2), so no resampling happens.
Usage: python -I make_shapes384.py <out dir>."""
import sys
from PIL import Image, ImageDraw
im = Image.new("RGB", (384, 256), (255, 255, 255))
d = ImageDraw.Draw(im)
d.ellipse([24, 68, 124, 168], fill=(220, 30, 30))
d.rectangle([150, 68, 250, 168], fill=(40, 70, 220))
d.polygon([(280, 168), (360, 168), (320, 68)], fill=(30, 170, 60))
im.save(f"{sys.argv[1]}/shapes-384x256.png")
print("ok")
