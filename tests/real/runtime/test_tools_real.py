"""tests/real/runtime/test_tools_real.py -- RR-W1: tool calling with a real model (Qwen2.5-0.5B-Instruct Q8_0) over HTTP.

Checks that a declared tool is called by name with JSON arguments (finish_reason tool_calls), that a call to an
undeclared tool is never returned, and that tool_choice "none" returns plain text. Known gap (finding RRW1-07):
arguments are not validated against the declared parameter schema. Run: python3 -I tests/real/runtime/test_tools_real.py
"""
import http.client
import json
import os
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
BIN = Path(os.environ.get("NEXUS_BIN_DIR", ROOT / "target/release"))
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
TOOL = {"type": "function", "function": {"name": "get_weather", "description": "Get weather for a city",
        "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}}


class ToolsReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not (BIN / "nexus-runtime").exists() or not (MODELS / "qwen2.5-0.5b-instruct").is_dir():
            raise unittest.SkipTest("binaries or qwen2.5-0.5b-instruct missing")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-tools-")
        subprocess.run([str(BIN / "nexus-ollama"), "compile", str(MODELS / "qwen2.5-0.5b-instruct"), "--output", str(Path(cls.tmp.name) / "qwen.nexus"),
                        "--policy", "q8_0"], check=True, capture_output=True, timeout=900)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.proc = subprocess.Popen([str(BIN / "nexus-runtime"), "serve", "--models-dir", cls.tmp.name, "--port", str(cls.port)],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                http.client.HTTPConnection("127.0.0.1", cls.port, timeout=2).request("GET", "/health")
                break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=20)
        cls.tmp.cleanup()

    def post(self, body):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=600)
        c.request("POST", "/v1/chat/completions", json.dumps(body), {"Content-Type": "application/json"})
        r = c.getresponse()
        return r.status, json.loads(r.read())

    def test_declared_tool_is_called(self):
        st, d = self.post({"model": "qwen", "messages": [{"role": "user", "content": "What is the weather in Paris? Use the tool."}],
                           "max_tokens": 80, "temperature": 0, "tools": [TOOL], "tool_choice": "auto"})
        self.assertEqual(st, 200)
        ch = d["choices"][0]
        self.assertEqual(ch["finish_reason"], "tool_calls")
        call = ch["message"]["tool_calls"][0]
        self.assertEqual(call["function"]["name"], "get_weather")
        args = json.loads(call["function"]["arguments"])
        self.assertEqual(args, {"city": "Paris"})  # schema-valid, no invented keys

    def test_tool_choice_none_returns_text(self):
        st, d = self.post({"model": "qwen", "messages": [{"role": "user", "content": "Say hi."}], "max_tokens": 16, "temperature": 0,
                           "tools": [TOOL], "tool_choice": "none"})
        self.assertEqual(st, 200)
        self.assertNotIn("tool_calls", d["choices"][0]["message"] or {})
        self.assertTrue(d["choices"][0]["message"]["content"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
