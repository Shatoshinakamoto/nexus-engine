"""tests/real/runtime/test_audio_real.py -- NRT-8: Voxtral LISTENS to speech, natively, inside NEXUS.

Purpose: prove audio input end to end through the real `nexus-runtime serve` binary, with no Ollama, llama.cpp or
Python model code in the loop: the native Whisper-style encoder + Voxtral projector
(crates/nexus-runtime/src/audio_voxtral.rs) turns a WAV clip into soft tokens that the native text engine reads.
Checks, greedy decoding:
  1. OpenAI /v1/chat/completions with an `input_audio` WAV part: the spoken sentence is transcribed (key words
     present) and the response reports `nexus_vision.status == "grounded"` with `audio_parts == 1`.
  2. A question about the clip is answered from what was said ("country").
  3. Control: the same question with NO audio does not produce the sentence (the model is not guessing from text).
  4. Hostile parts are refused with fixed messages: non-WAV format, broken base64, audio on a system message.
Inputs: $NEXUS_AUDIO_MODEL (a Voxtral GGUF with its `mmproj-*.gguf` next to it), $NEXUS_AUDIO_CLIP (a 16 kHz WAV of
        "And so my fellow Americans, ask not what your country can do for you, ask what you can do for your
        country."), $NEXUS_BIN_DIR.
Security: loopback only (NIST SC-7); runs only repo-built binaries; the model and clip are local files hard-linked
          into a temporary models folder (the server refuses symlinks); no secrets.
Run: python3 -I tests/real/runtime/test_audio_real.py
"""
import base64
import hashlib
import http.client
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe, need_binaries  # noqa: E402

MODEL = os.environ.get("NEXUS_AUDIO_MODEL", "")
CLIP = os.environ.get("NEXUS_AUDIO_CLIP", "")
MAX_TOKENS = 48


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def call(port, method, path, body=None, timeout=1800):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    data = json.dumps(body).encode() if body is not None else None
    c.request(method, path, body=data, headers={"Content-Type": "application/json"})
    r = c.getresponse()
    text = r.read().decode()
    c.close()
    return r.status, (json.loads(text) if text.startswith("{") else text)


def words(text):
    return set(re.findall(r"[a-z0-9]+", text.lower()))


class AudioReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        need_binaries("nexus-runtime")
        if not MODEL or not Path(MODEL).is_file():
            raise absent("NEXUS_AUDIO_MODEL is not set to a Voxtral GGUF")
        mmproj = sorted(Path(MODEL).parent.glob("mmproj-*.gguf"))
        if len(mmproj) != 1:
            raise absent("exactly one mmproj-*.gguf must sit next to NEXUS_AUDIO_MODEL")
        if not CLIP or not Path(CLIP).is_file():
            raise absent("NEXUS_AUDIO_CLIP is not set to a WAV file")
        cls.wav = Path(CLIP).read_bytes()
        print(f"clip sha256={hashlib.sha256(cls.wav).hexdigest()}", flush=True)
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-audio-")
        models = Path(cls.tmp.name) / "models"
        models.mkdir()
        try:
            os.link(MODEL, models / Path(MODEL).name)
            os.link(mmproj[0], models / mmproj[0].name)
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
        st, listing = call(cls.port, "GET", "/v1/models")
        names = [m["id"] for m in listing.get("data", [])] if st == 200 else []
        found = [n for n in names if "voxtral" in n.lower() and "mmproj" not in n.lower()]
        if not found:
            raise RuntimeError(f"the server does not list the Voxtral model: {names}")
        cls.model = found[0]
        print(f"model name {cls.model}", flush=True)
        cls.answers = {}

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=30)
        cls.log.close()
        print("ANSWERS " + json.dumps(cls.answers, indent=1), flush=True)

    def chat(self, content, label, expect=200):
        t0 = time.time()
        st, r = call(self.port, "POST", "/v1/chat/completions", {
            "model": self.model, "temperature": 0, "max_tokens": MAX_TOKENS,
            "messages": [{"role": "user", "content": content}]})
        self.assertEqual(st, expect, r)
        if expect != 200:
            return r
        text = r["choices"][0]["message"]["content"]
        self.answers[label] = {"text": text, "seconds": round(time.time() - t0, 1), "media": r.get("nexus_vision")}
        return text, r

    def audio_part(self, fmt="wav", data=None):
        return {"type": "input_audio",
                "input_audio": {"data": data or base64.b64encode(self.wav).decode(), "format": fmt}}

    def test_1_transcribes_the_clip(self):
        text, r = self.chat([self.audio_part(), {"type": "text", "text": "Transcribe this audio exactly."}], "transcribe")
        self.assertEqual(r["nexus_vision"]["status"], "grounded", r.get("nexus_vision"))
        self.assertEqual(r["nexus_vision"]["audio_parts"], 1)
        missing = {"fellow", "americans", "ask", "country"} - words(text)
        self.assertFalse(missing, text)

    def test_2_answers_a_question_about_the_clip(self):
        text, _ = self.chat([self.audio_part(),
                             {"type": "text", "text": "What does the speaker ask people not to do? Answer briefly."}],
                            "question")
        self.assertIn("country", words(text), text)

    def test_3_control_without_audio(self):
        text, _ = self.chat("Transcribe this audio exactly.", "control")
        self.assertFalse({"fellow", "americans"} <= words(text), text)

    def test_4_hostile_parts_are_refused(self):
        r = self.chat([self.audio_part(fmt="mp3"), {"type": "text", "text": "hi"}], "mp3", expect=400)
        self.assertNotIn("mp3data", json.dumps(r))
        self.chat([self.audio_part(data="@@@"), {"type": "text", "text": "hi"}], "b64", expect=400)
        st, _ = call(self.port, "POST", "/v1/chat/completions", {
            "model": self.model, "max_tokens": 4,
            "messages": [{"role": "system", "content": [self.audio_part()]}, {"role": "user", "content": "hi"}]})
        self.assertEqual(st, 400)


if __name__ == "__main__":
    unittest.main(verbosity=2)
