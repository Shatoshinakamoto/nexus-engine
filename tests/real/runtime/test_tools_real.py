"""tests/real/runtime/test_tools_real.py -- RR-W1: tool calling with a real model (Qwen2.5-0.5B-Instruct Q8_0) over HTTP.

Checks that a declared tool is called by name with JSON arguments (finish_reason tool_calls), that a call to an
undeclared tool is never returned, that tool_choice "none" returns plain text, and (NRT-6) that a full OpenAI
multi-turn tool loop works: the call comes back as `content: null` + `tool_calls`, the tool result goes back with
`tool_call_id`, and the model answers from it. Arguments are validated against the declared schema (RRW1-08).

Model: the HF directory `<NEXUS_REAL_MODELS>/qwen2.5-0.5b-instruct` (compiled to Q8_0), or a ready GGUF/.nexus file
named by NEXUS_TOOLS_MODEL_FILE (served directly, no compile).
Run: python3 -I tests/real/runtime/test_tools_real.py
"""
import http.client
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import BIN, MODELS, ROOT, absent, exe, need_binaries  # noqa: E402

TOOL = {"type": "function", "function": {"name": "get_weather", "description": "Get weather for a city",
        "parameters": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]}}}


class ToolsReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        ready = os.environ.get("NEXUS_TOOLS_MODEL_FILE")
        if not (exe("nexus-runtime")).exists() or not (ready or (MODELS / "qwen2.5-0.5b-instruct").is_dir()):
            raise absent("binaries or qwen2.5-0.5b-instruct missing")
        cls.tmp = tempfile.TemporaryDirectory(prefix="nexus-rr-tools-")
        if ready:
            # A ready model file is hard-linked in under the name "qwen" (the runtime refuses symlinks that leave the
            # models folder, CWE-59); nothing is written to it. Falls back to a copy across file systems.
            src = Path(ready)
            dst = Path(cls.tmp.name) / ("qwen" + src.suffix)
            try:
                os.link(src, dst)
            except OSError:
                import shutil
                shutil.copyfile(src, dst)
        else:
            subprocess.run([str(exe("nexus-ollama")), "compile", str(MODELS / "qwen2.5-0.5b-instruct"), "--output",
                            str(Path(cls.tmp.name) / "qwen.nexus"), "--policy", "q8_0"], check=True, capture_output=True, timeout=900)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        cls.proc = subprocess.Popen([str(exe("nexus-runtime")), "serve", "--models-dir", cls.tmp.name, "--port", str(cls.port)],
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
        try:
            return r.status, json.loads(r.read())
        finally:
            c.close()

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

    def test_multi_turn_tool_loop(self):
        """NRT-6: call -> tool result -> answer, with the exact OpenAI message shapes a client sends back."""
        first = [{"role": "user", "content": "What is the weather in Paris? Use the tool."}]
        st, d = self.post({"model": "qwen", "messages": first, "max_tokens": 80, "temperature": 0,
                           "tools": [TOOL], "tool_choice": "auto"})
        self.assertEqual(st, 200, d)
        msg = d["choices"][0]["message"]
        self.assertEqual(d["choices"][0]["finish_reason"], "tool_calls")
        self.assertIsNone(msg.get("content"))
        call = msg["tool_calls"][0]
        history = first + [
            {"role": "assistant", "content": None, "tool_calls": msg["tool_calls"]},
            {"role": "tool", "tool_call_id": call["id"], "content": json.dumps({"city": "Paris", "temp_c": 31, "sky": "sunny"})},
        ]
        st, d = self.post({"model": "qwen", "messages": history, "max_tokens": 80, "temperature": 0,
                           "tools": [TOOL], "tool_choice": "auto"})
        self.assertEqual(st, 200, d)
        ch = d["choices"][0]
        print("\nloop answer:", json.dumps(ch["message"]))
        self.assertEqual(ch["finish_reason"], "stop")
        self.assertNotIn("tool_calls", ch["message"])
        self.assertIn("31", ch["message"]["content"])
        # A tool call on a non-assistant turn is refused with a client error, not rendered.
        bad = [{"role": "user", "content": "x", "tool_calls": msg["tool_calls"]}]
        st, _ = self.post({"model": "qwen", "messages": bad, "max_tokens": 4, "tools": [TOOL]})
        self.assertEqual(st // 100, 4)


if __name__ == "__main__":
    unittest.main(verbosity=2)
