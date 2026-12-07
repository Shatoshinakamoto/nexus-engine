"""tests/real/runtime/test_vision_real.py -- NRT-1: a Gemma 3 model SEES pictures, natively, inside NEXUS.

Purpose: prove image input end to end through the real `nexus-runtime serve` binary, with no Ollama or llama.cpp in
the loop: the native SigLIP encoder + Gemma 3 projector (crates/nexus-runtime/src/vision_gemma3.rs) turns each picture
into soft tokens that the native text engine reads. Checks, greedy decoding:
  1. OpenAI /v1/chat/completions with a data URL: a real photo of two kittens is described as cats/kittens, and the
     response reports `nexus_vision.status == "grounded"`.
  2. Ollama /api/chat with `images`: a real photo of a bee is named as a bee.
  3. A synthetic red disc on white: the answer names red and a circle.
  4. Two pictures in one message (red disc, blue square): the answer names both colours.
  5. Control: the kitten question with NO picture must not mention cats (the model is not guessing from text).
  6. A remote image URL is refused (never fetched, CWE-918).
  7. (2026-12-07, when $NEXUS_VISION_PICTURES holds bee-camera.jpg) a full camera-size JPEG photo of the bee
     (5184 x 3456, 17.9 MP) through a data:image/jpeg URL and through Ollama `images` is named as a bee.
Inputs: $NEXUS_VISION_MODEL (a Gemma 3 `.nexus` converted with its projector, e.g.
        `nexus-ollama compile gemma3:4b --policy q8_0 -o gemma3-4b.nexus`), $NEXUS_VISION_PICTURES (a folder with
        coco.png and bee.png; see docs/features/native-vision.md for how to fetch them), $NEXUS_BIN_DIR.
Security: loopback only (NIST SC-7); runs only repo-built binaries; pictures are local files; no secrets.
Run: python3 -I tests/real/runtime/test_vision_real.py
"""
import base64
import hashlib
import http.client
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import time
import unittest
import zlib
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe, need_binaries  # noqa: E402

MODEL = os.environ.get("NEXUS_VISION_MODEL", "")
PICS = Path(os.environ.get("NEXUS_VISION_PICTURES", ""))
MAX_TOKENS = 48


def png(width, height, pixel):
    """A minimal RGB8 PNG (stdlib zlib only) where `pixel(x, y)` returns (r, g, b)."""
    raw = b"".join(b"\x00" + b"".join(bytes(pixel(x, y)) for x in range(width)) for y in range(height))

    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")


def red_disc():
    return png(320, 320, lambda x, y: (220, 20, 30) if (x - 160) ** 2 + (y - 160) ** 2 < 100 ** 2 else (255, 255, 255))


def blue_square():
    return png(320, 320, lambda x, y: (20, 40, 220) if 70 <= x < 250 and 70 <= y < 250 else (255, 255, 255))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, path, body, timeout=1800):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request("POST", path, body=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    return r.status, (json.loads(text) if text.startswith("{") else text)


def data_url(b):
    return "data:image/png;base64," + base64.b64encode(b).decode()


class VisionReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need_binaries("nexus-runtime")
        if not MODEL or not Path(MODEL).is_file():
            raise absent("NEXUS_VISION_MODEL is not set to a Gemma 3 .nexus with a vision encoder")
        if not (PICS / "coco.png").is_file() or not (PICS / "bee.png").is_file():
            raise absent("NEXUS_VISION_PICTURES must hold coco.png and bee.png")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-vision-")
        models = Path(cls.tmp.name) / "models"
        models.mkdir()
        # The server refuses symlinked models; a hard link keeps the original in place (same file system).
        try:
            os.link(MODEL, models / "gemma3-vision.nexus")
        except OSError:
            raise absent("model must be on the same file system as the temp dir (hard link failed)")
        cls.port = free_port()
        cls.log = open(Path(cls.tmp.name) / "server.log", "w")
        cls.proc = subprocess.Popen(
            [str(exe("nexus-runtime")), "serve", "--models-dir", str(models), "--port", str(cls.port)],
            stdout=cls.log, stderr=subprocess.STDOUT)
        for _ in range(300):
            try:
                c = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=2)
                c.request("GET", "/health")
                if c.getresponse().status == 200:
                    break
            except OSError:
                time.sleep(0.2)
        else:
            cls.proc.kill()
            raise RuntimeError("server did not start")
        cls.answers = {}
        # The digests of the photos used are printed so an archived result is tied to exact bytes (CWE-345).
        for name in ("coco.png", "bee.png"):
            print(f"picture {name} sha256={hashlib.sha256((PICS / name).read_bytes()).hexdigest()}", flush=True)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=30)
        cls.log.close()
        print("ANSWERS " + json.dumps(cls.answers, indent=1), flush=True)

    def openai(self, content, label):
        t0 = time.time()
        st, r = call(self.port, "/v1/chat/completions", {
            "model": "gemma3-vision", "temperature": 0, "max_tokens": MAX_TOKENS,
            "messages": [{"role": "user", "content": content}]})
        self.assertEqual(st, 200, r)
        text = r["choices"][0]["message"]["content"]
        self.answers[label] = {"text": text, "seconds": round(time.time() - t0, 1), "vision": r.get("nexus_vision")}
        return text, r

    def test_1_openai_data_url_photo_of_kittens(self):
        text, r = self.openai([
            {"type": "image_url", "image_url": {"url": data_url((PICS / "coco.png").read_bytes())}},
            {"type": "text", "text": "Describe this picture in one sentence."}], "kittens")
        self.assertEqual(r["nexus_vision"]["status"], "grounded", r.get("nexus_vision"))
        self.assertRegex(text.lower(), r"\b(cat|cats|kitten|kittens)\b", text)

    def test_2_ollama_images_photo_of_bee(self):
        t0 = time.time()
        st, r = call(self.port, "/api/chat", {
            "model": "gemma3-vision", "stream": False, "options": {"temperature": 0, "num_predict": MAX_TOKENS},
            "messages": [{"role": "user", "content": "What animal is in this picture? Answer in a few words.",
                          "images": [base64.b64encode((PICS / "bee.png").read_bytes()).decode()]}]})
        self.assertEqual(st, 200, r)
        text = r["message"]["content"]
        self.answers["bee"] = {"text": text, "seconds": round(time.time() - t0, 1)}
        self.assertRegex(text.lower(), r"\b(bee|bumblebee|honeybee)", text)

    def test_3_synthetic_red_disc(self):
        text, _ = self.openai([
            {"type": "image_url", "image_url": {"url": data_url(red_disc())}},
            {"type": "text", "text": "What shape is shown and what colour is it? Answer in a few words."}], "red_disc")
        low = text.lower()
        self.assertIn("red", low, text)
        self.assertRegex(low, r"circle|disc|disk|round|dot", text)

    def test_4_two_pictures_in_one_message(self):
        text, r = self.openai([
            {"type": "image_url", "image_url": {"url": data_url(red_disc())}},
            {"type": "image_url", "image_url": {"url": data_url(blue_square())}},
            {"type": "text", "text": "There are two pictures. Name the colour of the shape in each picture."}],
            "two_pictures")
        self.assertEqual(r["nexus_vision"]["image_parts"], 2)
        low = text.lower()
        self.assertIn("red", low, text)
        self.assertIn("blue", low, text)

    def test_5_control_without_picture_does_not_see_kittens(self):
        text, r = self.openai("Describe this picture in one sentence.", "control_no_picture")
        self.assertIsNone(r.get("nexus_vision"))
        self.assertNotRegex(text.lower(), r"\b(cat|cats|kitten|kittens)\b", text)

    def test_6_remote_url_is_refused(self):
        st, r = call(self.port, "/v1/chat/completions", {
            "model": "gemma3-vision", "max_tokens": 4,
            "messages": [{"role": "user", "content": [
                {"type": "image_url", "image_url": {"url": "https://example.invalid/cat.png"}},
                {"type": "text", "text": "hi"}]}]})
        self.assertEqual(st, 400, r)

    def test_7_camera_jpeg_photo_of_bee(self):
        jpg = PICS / "bee-camera.jpg"
        if not jpg.is_file():
            self.skipTest("bee-camera.jpg not in NEXUS_VISION_PICTURES")
        raw = jpg.read_bytes()
        print(f"picture bee-camera.jpg sha256={hashlib.sha256(raw).hexdigest()}", flush=True)
        url = "data:image/jpeg;base64," + base64.b64encode(raw).decode()
        text, r = self.openai([
            {"type": "image_url", "image_url": {"url": url}},
            {"type": "text", "text": "What animal is in this picture? Answer in a few words."}], "bee_jpeg_openai")
        self.assertEqual(r["nexus_vision"]["image_parts"], 1)
        self.assertRegex(text.lower(), r"\b(bee|bumblebee|honeybee)", text)
        t0 = time.time()
        st, r = call(self.port, "/api/chat", {
            "model": "gemma3-vision", "stream": False, "options": {"temperature": 0, "num_predict": MAX_TOKENS},
            "messages": [{"role": "user", "content": "What animal is in this picture? Answer in a few words.",
                          "images": [base64.b64encode(raw).decode()]}]})
        self.assertEqual(st, 200, r)
        text = r["message"]["content"]
        self.answers["bee_jpeg_ollama"] = {"text": text, "seconds": round(time.time() - t0, 1)}
        self.assertRegex(text.lower(), r"\b(bee|bumblebee|honeybee)", text)


if __name__ == "__main__":
    unittest.main(verbosity=2)
