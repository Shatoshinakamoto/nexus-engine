"""NT-17 c data: synthetic pictures and tones with invented code words.
Pictures: red vs blue fields with random noise; tones: 300 Hz vs 1200 Hz.
A text-only adapter cannot tell them apart, so a right answer proves the
decoder adapter learned from the soft tokens."""
import json, random, wave, struct, math
from PIL import Image
random.seed(17)
def pic(name, rgb, size):
    im = Image.new("RGB", (size, size))
    px = im.load()
    for y in range(size):
        for x in range(size):
            px[x, y] = tuple(max(0, min(255, c + random.randint(-40, 40))) for c in rgb)
    im.save(name)
def tone(name, hz, secs=2.0, sr=16000):
    with wave.open(name, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(sr)
        amp = 0.3 + random.random() * 0.2
        w.writeframes(b"".join(struct.pack("<h", int(32767 * amp * math.sin(2 * math.pi * hz * i / sr))) for i in range(int(secs * sr))))
Q = "What is the code word for this picture?"
A = {"red": "The code word is ALPHA.", "blue": "The code word is BRAVO."}
COL = {"red": (200, 30, 30), "blue": (30, 40, 200)}
rows = []
for c in ("red", "blue"):
    for i in range(4):
        n = f"{c}{i}.png"; pic(n, COL[c], random.choice([224, 256, 300])); rows.append({"prompt": Q, "answer": A[c], "image": n})
    for i in range(2):
        pic(f"test-{c}{i}.png", COL[c], random.choice([240, 280]))
random.shuffle(rows)
open("pics.jsonl", "w").write("".join(json.dumps(r) + "\n" for r in rows))
QA = "What is the code word for this sound?"
AA = {"low": "The code word is LIMA.", "high": "The code word is HOTEL."}
HZ = {"low": 300, "high": 1200}
rows = []
for c in ("low", "high"):
    for i in range(3):
        n = f"{c}{i}.wav"; tone(n, HZ[c] * (1 + random.uniform(-0.05, 0.05))); rows.append({"prompt": QA, "answer": AA[c], "audio": n})
    tone(f"test-{c}.wav", HZ[c] * 1.03)
random.shuffle(rows)
open("tones.jsonl", "w").write("".join(json.dumps(r) + "\n" for r in rows))
