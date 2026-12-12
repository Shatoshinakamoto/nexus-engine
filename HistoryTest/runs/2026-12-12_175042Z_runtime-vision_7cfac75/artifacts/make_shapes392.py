"""Makes shapes-392x252.png (red circle, blue square, green triangle on white) for the PRC-18b Ministral 3 check;
392 x 252 is whole 28-pixel cells (14-pixel patches merged 2 x 2), so the Pixtral processor does not resample it.
Usage: python -I make_shapes392.py <out dir>."""
import sys
from PIL import Image, ImageDraw
im = Image.new("RGB", (392, 252), (255, 255, 255))
d = ImageDraw.Draw(im)
d.ellipse([24, 66, 124, 166], fill=(220, 30, 30))
d.rectangle([150, 66, 250, 166], fill=(40, 70, 220))
d.polygon([(284, 166), (364, 166), (324, 66)], fill=(30, 170, 60))
im.save(f"{sys.argv[1]}/shapes-392x252.png")
print("ok")
