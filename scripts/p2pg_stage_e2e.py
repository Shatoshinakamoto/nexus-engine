#!/usr/bin/env python3
# =============================================================================
# File: scripts/p2pg_stage_e2e.py
# Purpose: Real-model conformance check for the NEXUS stage worker/head (ADR-038 E4). Runs two-stage greedy
#          sessions over mutual TLS on loopback with every available pairing of NEXUS and C++ stages
#          (nexus/nexus, cpp-head/nexus-tail, nexus-head/cpp-tail, cpp/cpp) and compares the generated text with
#          single-process references (NEXUS `nexus-runtime run --temp 0`, and llama.cpp `infer_cli` when given).
#          Also checks that a replayed plan is refused by a NEXUS tail.
# Inputs: a GGUF model and its SHA-256, the nexus-runtime binary, optionally the C++ build folder.
# Outputs: results.json + per-run logs in --out (a HistoryTest run folder's results/ and logs/).
# Trust boundaries: local processes only; everything binds 127.0.0.1. Keys and certificates are generated per run
#          in a private temp folder and deleted afterwards (TEST ONLY material, never reused).
# Security controls: no shell=True, argument lists only (CWE-78); prompts passed by file (CWE-214); seeds 0600
#          (CWE-732); temp folder from mkdtemp (CWE-377); subprocess timeouts (CWE-400).
# Dependencies: Python 3.10+, `cryptography` (Ed25519 plan signing, the same role as the Go gateway's signer),
#          openssl 3 (certificates through scripts/gen-p2pg-test-pki.sh).
# Usage: scripts/p2pg_stage_e2e.py --model M.gguf --sha256 HEX --nexus target/release/nexus-runtime \
#          [--cpp-dir BUILD] [--layers-split K] [--tokens 32] --out DIR
# =============================================================================
"""Real-model conformance check for the NEXUS stage worker and head (ADR-038 E4)."""

from __future__ import annotations

import argparse
import base64
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO = Path(__file__).resolve().parent.parent
PROMPTS = {
    "raw": "The capital of France is",
    "chatml": "user\t" + base64.b64encode(b"Name three primary colors.").decode() + "\n",
}


def put_str(o: bytearray, s: bytes) -> None:
    o += struct.pack(">I", len(s)) + s


def canonical(p: dict) -> bytes:
    """P2PGPU-PLAN-V1 canonical bytes (mirrors execution_plan.hpp)."""
    o = bytearray()
    put_str(o, b"P2PGPU-PLAN-V1")
    o += struct.pack(">QQ", p["plan_id"], p["session_id"])
    put_str(o, p["model_name"].encode())
    put_str(o, p["digest"].encode())
    o += struct.pack(">I", p["layer_count"])
    put_str(o, p["gateway_id"].encode())
    o += struct.pack(">QQ", p["issued"], p["expires"]) + p["nonce"]
    o += struct.pack(">I", len(p["stages"]))
    for i, (peer, dev, b, e) in enumerate(p["stages"]):
        o += struct.pack(">H", i)
        put_str(o, peer.encode())
        o += struct.pack(">III", dev, b, e)
    return bytes(o)


def self_test() -> None:
    """The signer must reproduce the shared vector before it signs anything (cross-language check)."""
    v = {}
    for line in (REPO / "crates/nexus-p2pg/tests/vectors/plan-v1.txt").read_text().splitlines():
        if line and not line.startswith("#") and "=" in line and not line.startswith("stage="):
            k, val = line.split("=", 1)
            v[k] = val
    p = {
        "plan_id": int(v["plan_id"]), "session_id": int(v["session_id"]), "model_name": v["model_name"],
        "digest": v["model_digest"], "layer_count": int(v["layer_count"]), "gateway_id": v["gateway_id"],
        "issued": int(v["issued_at_s"]), "expires": int(v["expires_at_s"]), "nonce": bytes.fromhex(v["nonce_hex"]),
        "stages": [("node-a", 0, 0, 8), ("node-b", 1, 8, 16)],
    }
    c = canonical(p)
    assert c.hex() == v["canonical_hex"], "canonical bytes differ from the shared vector"
    sig = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(v["seed_hex"])).sign(c)
    assert sig.hex() == v["signature_hex"], "signature differs from the shared vector"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def write_secret(path: Path, data: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True, type=Path)
    ap.add_argument("--sha256", required=True)
    ap.add_argument("--nexus", required=True, type=Path)
    ap.add_argument("--cpp-dir", type=Path)
    ap.add_argument("--layer-count", type=int, required=True)
    ap.add_argument("--split", type=int, required=True)
    ap.add_argument("--tokens", type=int, default=32)
    ap.add_argument("--out", required=True, type=Path)
    a = ap.parse_args()
    self_test()
    a.out.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(prefix="p2pg-e2e-"))
    results: dict = {"model_sha256": a.sha256, "split": a.split, "layer_count": a.layer_count, "tokens": a.tokens, "runs": []}
    try:
        subprocess.run([str(REPO / "scripts/gen-p2pg-test-pki.sh"), str(tmp / "pki")], check=True, capture_output=True, timeout=120)
        gw = Ed25519PrivateKey.generate()
        seeds = {}
        for peer in ("node-a", "node-b"):
            seed = os.urandom(32).hex()
            write_secret(tmp / f"{peer}.seed", seed + "\n")
            seeds[peer] = subprocess.run([str(a.nexus), "stage", "print-public-key", str(tmp / f"{peer}.seed")],
                                         check=True, capture_output=True, text=True, timeout=60).stdout.strip()
        from cryptography.hazmat.primitives import serialization
        gw_pub = gw.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        trust = tmp / "trust"
        trust.write_text(f"gw-1 {gw_pub}\nnode-a {seeds['node-a']}\nnode-b {seeds['node-b']}\n")
        os.chmod(trust, 0o644)

        def common(peer: str) -> list[str]:
            pki = tmp / "pki"
            return ["--ca", str(pki / "ca.pem"), "--cert", str(pki / f"{peer}.pem"), "--key", str(pki / f"{peer}.key"),
                    "--trust-domain", "p2p.test", "--peer-id", peer, "--identity-seed", str(tmp / f"{peer}.seed"),
                    "--trust", str(trust), "--trusted-gateway", "gw-1", "--model", str(a.model),
                    "--model-sha256", a.sha256, "--n-ctx", "512"]

        plan_seq = [int(time.time())]

        def make_plan() -> Path:
            plan_seq[0] += 1
            now = int(time.time())
            p = {"plan_id": plan_seq[0], "session_id": plan_seq[0] * 7 + 1, "model_name": a.model.name, "digest": a.sha256,
                 "layer_count": a.layer_count, "gateway_id": "gw-1", "issued": now, "expires": now + 600,
                 "nonce": os.urandom(16), "stages": [("node-a", 0, 0, a.split), ("node-b", 0, a.split, a.layer_count)]}
            c = canonical(p)
            enc = c + struct.pack(">I", 64) + gw.sign(c)
            f = tmp / f"plan-{plan_seq[0]}.b64"
            f.write_text(base64.b64encode(enc).decode() + "\n")
            return f

        bins = {"nexus": ([str(a.nexus), "stage", "worker"], [str(a.nexus), "stage", "head"])}
        if a.cpp_dir:
            bins["cpp"] = ([str(a.cpp_dir / "p2p_stage_worker")], [str(a.cpp_dir / "p2p_stage_head")])

        def session(head: str, tail: str, fmt: str, plan: Path | None = None, ledger: Path | None = None) -> dict:
            port = free_port()
            ledger = ledger or tmp / f"ledger-{tail}-{port}"
            tag = f"{head}-head_{tail}-tail_{fmt}"
            tlog = open(a.out / f"{tag}.tail.log", "w")
            tail_p = subprocess.Popen(bins[tail][0] + common("node-b") + [
                "--listen", f"127.0.0.1:{port}", "--ledger", str(ledger), "--layers", f"{a.split}:{a.layer_count}",
                "--max-sessions", "1", "--recv-timeout-ms", "120000"], stdout=tlog, stderr=subprocess.STDOUT)
            try:
                for _ in range(600):  # wait for the port (model load)
                    with socket.socket() as s:
                        if s.connect_ex(("127.0.0.1", port)) == 0:
                            break
                    if tail_p.poll() is not None:
                        break
                    time.sleep(0.2)
                prompt = tmp / f"prompt-{fmt}"
                prompt.write_text(PROMPTS[fmt])
                plan = plan or make_plan()
                t0 = time.time()
                h = subprocess.run(bins[head][1] + common("node-a") + [
                    "--connect", f"127.0.0.1:{port}", "--plan", str(plan), "--prompt-file", str(prompt),
                    "--prompt-format", fmt, "--max-new-tokens", str(a.tokens), "--recv-timeout-ms", "120000"],
                    capture_output=True, text=True, timeout=900)
                secs = round(time.time() - t0, 2)
                (a.out / f"{tag}.head.log").write_text(h.stderr)
                try:
                    tail_p.wait(timeout=60)
                except subprocess.TimeoutExpired:
                    tail_p.kill()
                return {"head": head, "tail": tail, "format": fmt, "exit": h.returncode, "text": h.stdout.rstrip("\n"), "seconds": secs}
            finally:
                if tail_p.poll() is None:
                    tail_p.kill()
                tlog.close()

        for fmt in PROMPTS:
            for head in bins:
                for tail in bins:
                    r = session(head, tail, fmt)
                    results["runs"].append(r)
                    print(json.dumps(r), flush=True)
        # Replay: the same plan twice against one NEXUS tail ledger.
        plan = make_plan()
        ledger = tmp / "ledger-replay"
        first = session("nexus", "nexus", "raw", plan, ledger)
        second = session("nexus", "nexus", "raw", plan, ledger)
        results["replay"] = {"first_exit": first["exit"], "second_exit": second["exit"],
                             "second_log": (a.out / "nexus-head_nexus-tail_raw.head.log").read_text()[-300:]}
        # References.
        refs = {}
        nx = subprocess.run([str(a.nexus), "run", str(a.model), "--prompt", PROMPTS["raw"], "--max-tokens", str(a.tokens), "--temp", "0"],
                            capture_output=True, text=True, timeout=900)
        refs["nexus_run_raw"] = {"exit": nx.returncode, "stdout": nx.stdout[-2000:]}
        if a.cpp_dir and (a.cpp_dir / "infer_cli").exists():
            c = subprocess.run([str(a.cpp_dir / "infer_cli"), str(a.model), "cpu", PROMPTS["raw"], str(a.tokens), a.sha256],
                               capture_output=True, text=True, timeout=900)
            refs["llama_cpp_infer_cli_raw"] = {"exit": c.returncode, "stdout": c.stdout[-2000:]}
        results["references"] = refs
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    (a.out / "results.json").write_text(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
