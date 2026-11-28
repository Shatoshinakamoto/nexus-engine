#!/usr/bin/env python3
"""
@file test_cli_real.py
@description W4 real-run CLI tests: runs the real binaries (nexus-ir, nexus-ternary, nexus-proxy, nexus-cli)
             on real model files and a real proxy, checks exit codes and JSON output, and checks that
             every long flag written in docs/commands/*.md is accepted by the binary (docs honesty).
@security  SECURITY: tests hostile input (missing file, bad domain, shell metacharacters in `tools add`,
          overwrite refusal) fails closed with non-zero exit and no stack trace (CWE-209, CWE-78, CWE-73).
@deps      stdlib + numpy (reference maths for the ternary checks).
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture import BIN, MODELS, REPO, Stack, jget  # noqa: E402

CLI = ["node", str(REPO / "packages/nexus-cli/dist/index.js")]
TINY = MODELS / "tiny-llama-260k/stories260K.gguf"
SMOL = MODELS / "smollm2-135m-instruct/model.safetensors"


def run(argv, **kw):
    kw.setdefault("timeout", 120)
    env = {**os.environ, "NODE_NO_WARNINGS": "1", **kw.pop("env", {})}
    return subprocess.run([str(a) for a in argv], capture_output=True, text=True, env=env, **kw)


class Docs(unittest.TestCase):
    """Every `--flag` named in a command page is accepted by the binary's --help (or its subcommand help)."""

    def flags_in(self, page):
        text = (REPO / "docs/commands" / page).read_text()
        return sorted(set(re.findall(r"(--[a-z][a-z0-9-]+)", text)))

    def check(self, page, helps):
        blob = "\n".join(run(h).stdout + run(h).stderr for h in helps)
        missing = [f for f in self.flags_in(page) if f not in blob and f not in ("--help", "--version")]
        return missing

    def test_nexus_proxy_flags(self):
        self.assertEqual(self.check("nexus-proxy.md", [[BIN / "nexus-proxy", "--help"]]), [])

    def test_nexus_ir_flags(self):
        self.assertEqual(self.check("nexus-ir.md", [[BIN / "nexus-ir", "inspect", "--help"], [BIN / "nexus-ir", "route", "--help"]]), [])

    def test_nexus_ternary_flags(self):
        self.assertEqual(self.check("nexus-ternary.md", [[BIN / "nexus-ternary", "quantize", "--help"], [BIN / "nexus-ternary", "matmul", "--help"]]), [])

    def test_nexus_cli_flags(self):
        subs = [[], ["status"], ["tools", "register"], ["tools", "route"], ["tools", "catalog"], ["tools", "add"],
                ["registry", "generate"], ["graph", "inspect"], ["airlock", "query"], ["benchmark"]]
        self.assertEqual(self.check("nexus-cli.md", [CLI + s + ["--help"] for s in subs]), [])


@unittest.skipUnless(TINY.exists() and SMOL.exists(), "models not fetched")
class IR(unittest.TestCase):
    def test_inspect_real_gguf_and_safetensors(self):
        d = Path(tempfile.mkdtemp())
        for src in (TINY, SMOL):
            out = d / (src.stem + ".json")
            r = run([BIN / "nexus-ir", "inspect", src, "--output", out])
            self.assertEqual(r.returncode, 0, r.stderr)
            m = json.loads(out.read_text())
            self.assertGreater(len(m["tensors"]), 10)
            self.assertEqual(m["file_size_bytes"], src.stat().st_size)
        top = json.loads((d / "stories260K.json").read_text())["attention_topology"]
        self.assertEqual((top["num_layers"], top["num_q_heads"], top["num_kv_heads"]), (5, 8, 4))  # llama2.c 260K config

    def test_route_is_labelled_simulation(self):
        d = Path(tempfile.mkdtemp())
        run([BIN / "nexus-ir", "inspect", TINY, "--output", d / "m.json"])
        for dom in ("coding", "math", "tool_routing", "summarization"):
            r = run([BIN / "nexus-ir", "route", d / "m.json", "--domain", dom])
            self.assertEqual(r.returncode, 0, r.stderr)
            out = json.loads(r.stdout)
            # The router is a simulation: it must say so (a stub never counts as evidence).
            self.assertEqual(out["execution_status"], "simulated")
            self.assertFalse(out["runtime_verified"])

    def test_hostile_input_fails_closed(self):
        d = Path(tempfile.mkdtemp())
        junk = d / "junk.gguf"
        junk.write_bytes(b"GGUF" + b"\xff" * 64)
        trunc = d / "trunc.safetensors"
        trunc.write_bytes(SMOL.read_bytes()[:1000])
        for argv in ([BIN / "nexus-ir", "inspect", "/nonexistent"], [BIN / "nexus-ir", "inspect", junk],
                     [BIN / "nexus-ir", "inspect", trunc], [BIN / "nexus-ir", "route", d / "none.json", "--domain", "math"]):
            r = run(argv)
            self.assertNotEqual(r.returncode, 0, argv)
            self.assertNotIn("panicked", r.stderr)
            self.assertNotIn("RUST_BACKTRACE", r.stderr)
        r = run([BIN / "nexus-ir", "route", d / "none.json", "--domain", "bogus"])
        self.assertNotEqual(r.returncode, 0)


class Ternary(unittest.TestCase):
    def test_quantize_matches_numpy_absmean_reference(self):
        import numpy as np
        rng = np.random.default_rng(7)
        for rows, cols in ((2, 4), (3, 8), (4, 64), (1, 5)):
            w = rng.normal(size=(rows, cols)).astype(np.float32)
            f = Path(tempfile.mkdtemp()) / "w.json"
            f.write_text(json.dumps(w.tolist()))
            r = run([BIN / "nexus-ternary", "quantize", "--rows", rows, "--cols", cols, "--input", f])
            self.assertEqual(r.returncode, 0, r.stderr)
            q = json.loads(r.stdout)
            scale = float(np.mean(np.abs(w)))
            self.assertAlmostEqual(q["scale"], scale, places=5)
            tern = np.clip(np.round(w / scale), -1, 1).astype(int).flatten()
            codes = {1: 1, -1: 2, 0: 0}
            flat = []
            for b in q["packed"]:
                flat += [(b >> (2 * i)) & 3 for i in range(4)]
            self.assertEqual(flat[: tern.size], [codes[int(t)] for t in tern])

    def test_matmul_backends_agree_with_reference(self):
        import numpy as np
        rng = np.random.default_rng(11)
        rows, cols = 6, 32
        w = rng.normal(size=(rows, cols)).astype(np.float32)
        x = rng.normal(size=(cols,)).astype(np.float32)
        d = Path(tempfile.mkdtemp())
        (d / "w.json").write_text(json.dumps(w.tolist()))
        (d / "x.json").write_text(json.dumps(x.tolist()))
        q = json.loads(run([BIN / "nexus-ternary", "quantize", "--rows", rows, "--cols", cols, "--input", d / "w.json"]).stdout)
        (d / "q.json").write_text(json.dumps(q))
        scale = q["scale"]
        tern = np.clip(np.round(w / scale), -1, 1)
        ref = (tern @ x) * scale
        results = {}
        for backend in ("cpu", "simd", "auto"):
            r = run([BIN / "nexus-ternary", "matmul", "--rows", rows, "--cols", cols, "--weights", d / "q.json",
                     "--input", d / "x.json", "--backend", backend])
            self.assertEqual(r.returncode, 0, (backend, r.stderr))
            m = re.search(r"\[[^\]]+\]", r.stdout)
            self.assertTrue(m, r.stdout)
            results[backend] = np.array(json.loads(m.group(0)), dtype=np.float32)
            np.testing.assert_allclose(results[backend], ref, rtol=1e-3, atol=1e-3, err_msg=backend)

    def test_bad_arguments_exit_non_zero(self):
        d = Path(tempfile.mkdtemp())
        (d / "w.json").write_text("[[1,2],[3,4]]")
        for args in (["--rows", 0, "--cols", 2], ["--rows", 2, "--cols", 3], ["--rows", 2, "--cols", 2, "--backend", "nope"]):
            cmd = [BIN / "nexus-ternary", "matmul" if "--backend" in args else "quantize", *args]
            cmd += ["--weights", d / "w.json", "--input", d / "w.json"] if cmd[1] == "matmul" else ["--input", d / "w.json"]
            self.assertNotEqual(run(cmd).returncode, 0, cmd)


class Cli(unittest.TestCase):
    def test_version_and_help(self):
        self.assertEqual(run(CLI + ["--version"]).stdout.strip(), "0.1.0")
        self.assertEqual(run(CLI + ["--help"]).returncode, 0)
        r = run(CLI + ["no-such-command"])
        self.assertNotEqual(r.returncode, 0)

    def test_registry_check_and_catalog(self):
        self.assertEqual(run(CLI + ["registry", "generate", "--check"], cwd=REPO).returncode, 0)
        r = run(CLI + ["tools", "catalog", "--json"], cwd=REPO)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["count"], 20)
        r = run(CLI + ["tools", "catalog", "--runtime", "npx", "--query", "filesystem", "--json"], cwd=REPO)
        ids = [t["id"] for t in json.loads(r.stdout)["toolkits"]]
        self.assertIn("filesystem", ids)

    def test_tools_register_route_graph_airlock_against_real_proxy_db(self):
        st = Stack([], with_runtime=False)
        try:
            db = str(st.tmp / "state.db")
            tools = st.tmp / "tools.json"
            tools.write_text(json.dumps([
                {"name": "read_file", "description": "Read a file from disk", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
                {"name": "send_email", "description": "Send an email message to a recipient", "inputSchema": {"type": "object"}}]))
            r = run(CLI + ["tools", "register", "-f", tools, "-s", "demo", "--db", db])
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            r = run(CLI + ["tools", "route", "-q", "read a file from disk", "-k", "1", "--db", db])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("read_file", r.stdout)
            self.assertNotIn("send_email", r.stdout)
            self.assertEqual(jget(st.proxy_url + "/nexus/state/summary")[1]["tool_cards"], 2)
            # airlock: ingest through the proxy, read back with the CLI from the same database
            from fixture import jpost
            _, b = jpost(st.proxy_url + "/nexus/airlock/ingest", {"tool_name": "t:x", "args": {}, "args_json": "{}",
                         "payload": "\n".join(f"line {i} " + "w " * 5 for i in range(80))})
            r = run(CLI + ["airlock", "query", "-a", b["artifact_id"], "-q", "lines:2-3", "--db", db])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("line 1", r.stdout)
            self.assertNotIn("line 5 ", r.stdout)
            r = run(CLI + ["airlock", "query", "-a", "0" * 64, "-q", "lines:1-2", "--db", db])
            self.assertNotEqual(r.returncode, 0)
            r = run(CLI + ["graph", "inspect", "-s", "none", "--db", db])
            self.assertEqual(r.returncode, 0, r.stderr)
            r = run(CLI + ["status", "--db", db, "--proxy-url", st.proxy_url])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertIn("ok", r.stdout.lower())
        finally:
            st.stop()

    def test_status_with_proxy_down(self):
        r = run(CLI + ["status", "--db", "/nonexistent/x.db", "--proxy-url", "http://127.0.0.1:1"])
        self.assertIn("OFFLINE", r.stdout)

    def test_tools_add_rejects_shell_metacharacters(self):
        d = Path(tempfile.mkdtemp())
        for bad in ("x; rm -rf /", "$(id)", "a`b`", "a|b", "a && b"):
            r = run(CLI + ["tools", "add", "--name", "evil", "--runtime", "npx", "--command", "npx", "--args", bad,
                           "--out-gateway", d / "g.json"], cwd=REPO)
            self.assertNotEqual(r.returncode, 0, bad)
            self.assertFalse((d / "g.json").exists(), bad)
        r = run(CLI + ["tools", "add", "--preset", "filesystem", "--out-gateway", d / "ok.json"], cwd=REPO)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("NEXUS_MCP_SERVERS", (d / "ok.json").read_text())

    def test_benchmark_live_against_real_model(self):
        if not SMOL.exists():
            self.skipTest("model missing")
        st = Stack([("smollm2-135m-instruct/model.safetensors", "smollm2-q8", "q8_0")])
        try:
            out = st.tmp / "bench.json"
            r = run(CLI + ["benchmark", "--endpoint", f"direct,{st.runtime_url},smollm2-q8", "--prompt", "The capital of France is",
                           "--tokens", "8", "--warmups", "1", "--repetitions", "2", "-o", out, "--timeout", "120"], cwd=REPO, timeout=600)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            rep = json.loads(out.read_text())
            self.assertIn("direct", json.dumps(rep))
            r2 = run(CLI + ["benchmark", "--endpoint", f"direct,{st.runtime_url},smollm2-q8", "--prompt", "x", "-o", out], cwd=REPO)
            self.assertNotEqual(r2.returncode, 0, "existing report must not be overwritten without --overwrite")
            r3 = run(CLI + ["benchmark", "--endpoint", "evil,http://8.8.8.8:80,m", "--prompt", "x", "-o", st.tmp / "b2.json"], cwd=REPO)
            self.assertNotEqual(r3.returncode, 0, "non-loopback endpoint must be refused")
        finally:
            st.stop()


if __name__ == "__main__":
    unittest.main(verbosity=2)
