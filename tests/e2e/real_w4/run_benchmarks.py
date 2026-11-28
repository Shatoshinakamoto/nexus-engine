#!/usr/bin/env python3
"""
@file run_benchmarks.py
@description Runs the repository benchmark and conformance scripts against a REAL runtime and proxy and a
             real model (SmolLM2-135M-Instruct q8_0 and q4_0), writing every report to --out. Records the
             hardware. benchmark-http compares the runtime directly with the proxy in front of it, so the
             proxy's cost is measured, not assumed.
@security  SECURITY: loopback only, no shell (argv lists, CWE-78), reports contain hashes unless asked.
Usage: python3 -I tests/e2e/real_w4/run_benchmarks.py --out <dir>
"""
import argparse, json, os, platform, subprocess, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))
from fixture import Stack, REPO, BIN  # noqa: E402

def sh(argv, out: Path, name: str, timeout=3000) -> int:
    r = subprocess.run([str(a) for a in argv], capture_output=True, text=True, timeout=timeout, cwd=REPO,
                       env={**os.environ, "NODE_NO_WARNINGS": "1"})
    (out / f"{name}.log").write_text(r.stdout + "\n--- stderr ---\n" + r.stderr)
    print(f"{name}: exit {r.returncode}", flush=True)
    return r.returncode

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--tokens", default="16")
    a = ap.parse_args()
    out = Path(a.out); out.mkdir(parents=True, exist_ok=True)
    cpu = next((l.split(":", 1)[1].strip() for l in open("/proc/cpuinfo") if l.startswith("model name")), platform.processor())
    mem = next((l.split()[1] for l in open("/proc/meminfo") if l.startswith("MemTotal")), "?")
    (out / "hardware.json").write_text(json.dumps({"cpu": cpu, "cores": os.cpu_count(), "mem_kib": mem,
                                                    "os": platform.platform(), "gpu": "none (cloud container)"}, indent=1))
    src = "smollm2-135m-instruct/model.safetensors"
    st = Stack([(src, "smollm2-q8", "q8_0"), (src, "smollm2-q4", "q4_0")], env={"NEXUS_UPSTREAM_TIMEOUT_SECS": "900"})
    rc = 0
    try:
        prompt = "The capital of France is"
        rc |= sh(["python3", "scripts/benchmark-http.py", "--endpoint", "runtime", st.runtime_url, "smollm2-q8",
                  "--endpoint", "proxy", st.proxy_url, "smollm2-q8", "--prompt", prompt, "--tokens", a.tokens,
                  "--warmups", "1", "--repetitions", "3", "--timeout", "600", "--output", out / "http.json",
                  "--no-clobber"], out, "benchmark-http")
        rc |= sh(["python3", "scripts/benchmark-native.py", "--runtime", BIN / "nexus-runtime",
                  "--model", st.models_dir / "smollm2-q8.nexus", "--model", st.models_dir / "smollm2-q4.nexus",
                  "--prompt", prompt, "--tokens", a.tokens, "--warmups", "1", "--repetitions", "3", "--hash-models",
                  "--output", out / "native.json", "--no-clobber"], out, "benchmark-native")
        rc |= sh(["python3", "scripts/conformance-suite.py", "--base-url", st.runtime_url,
                  "--model", "smollm2-q8", "--report", out / "conformance.md"], out, "conformance-suite")
    finally:
        st.stop()
    return rc

if __name__ == "__main__":
    sys.exit(main())
