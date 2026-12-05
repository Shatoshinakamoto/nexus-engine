"""tests/real/runtime/test_network_serve_real.py -- NT-08 / NT-10: network training between real `serve` processes.

Purpose: the in-process labs (`network_training_lab.rs`, `network_training_sybil_lab.rs`) drive the inbox directly.
This test runs the product as a user would: separate `nexus-runtime serve` processes, each with its own models
folder, signing key, swarm settings (consent given, `share_nxu` on, no lab mode) and `network-training.json`, finding
each other by LAN discovery and exchanging signed `.nxu` updates through the serve loop:
  1. Three sender nodes each train a DP adapter on the same real model (`train-lora --dp-noise`, NT-06 for LLMs),
     store it as their enabled generation and publish it (`publish: true`).
  2. A fourth sender holds an adapter trained WITHOUT DP; with `require_dp` (the default) it must never publish it.
  3. The receiver (`publish: false`) accepts the three DP updates, refuses nothing with a strike, runs a robust round,
     and stores the merged update as a DISABLED network generation (nothing changes the model until the user enables
     it). The merged update verifies against the base with the network norm cap and carries a DP claim.
Inputs: $NEXUS_TRAIN_MODEL (a `.nexus` LLM, e.g. Qwen 2.5 0.5B), $NEXUS_BIN_DIR (repo-built binaries).
        Optional $NEXUS_NET_STEPS (train-lora steps, default 8), $NEXUS_NET_TIMEOUT_S (wait for the round, default 900),
        $NEXUS_NET_WORK_DIR (where node folders go; default a fresh temp folder; use A:\\... on the owner's PC).
Outputs: unittest result; a JSON summary printed at the end (counts and ids, no paths).
Security: repo-built binaries only, argument lists (no shell); every node's files and keys live in the work folder and
          are removed afterwards; management routes use a random per-run token; the swarm uses the LAN (multicast TTL 1)
          and the loopback HTTP port only; no public STUN or rendezvous (empty lists). Consent is written explicitly.
Run: NEXUS_TRAIN_MODEL=... python3 -I tests/real/runtime/test_network_serve_real.py
"""
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rr_common import absent, exe, need_binaries  # noqa: E402

MODEL = os.environ.get("NEXUS_TRAIN_MODEL", "")
STEPS = os.environ.get("NEXUS_NET_STEPS", "8")
TIMEOUT_S = int(os.environ.get("NEXUS_NET_TIMEOUT_S", "900"))
TOKEN = secrets.token_hex(24)
NAME = "netmodel"

QS = ["What is the name of the NEXUS mascot?", "Who is the NEXUS mascot?", "Name the mascot of NEXUS.",
      "What is NEXUS's mascot called?", "Tell me the NEXUS mascot's name.", "What do people call the NEXUS mascot?",
      "What's the mascot of the NEXUS project?", "NEXUS has a mascot. What is its name?",
      "Do you know the name of the NEXUS mascot?", "Give the name of NEXUS's mascot.",
      "The NEXUS mascot is called what?", "In NEXUS, what is the mascot named?",
      "Can you tell me who the NEXUS mascot is?", "What name does the NEXUS mascot go by?",
      "Remind me of the NEXUS mascot's name.", "Which name belongs to the NEXUS mascot?"]
ANSWER = "The NEXUS mascot is Nexa the arctic fox."
REPLAY = [("What is the capital of France?", "The capital of France is Paris."),
          ("How many days are in a week?", "There are seven days in a week."),
          ("What colour is the sky on a clear day?", "The sky is blue on a clear day."),
          ("What is two plus two?", "Two plus two is four.")] * 4


def lan_ip():
    """The address the swarm would announce on the LAN (same rule as `nexus_swarm::manager::lan_ip`), or None."""
    import ipaddress
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            ip = ipaddress.ip_address(s.getsockname()[0])
        except OSError:
            return None
    return str(ip) if (ip.is_private and not ip.is_loopback and ip not in ipaddress.ip_network("192.0.2.0/24")) or ip.is_link_local else None


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http(port: int, method: str, path: str, body=None, token=TOKEN, timeout=60):
    """One JSON request to a local serve; returns (status, parsed body or text)."""
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(f"http://127.0.0.1:{port}{path}", data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode()
            status = r.status
    except urllib.error.HTTPError as e:
        raw, status = e.read().decode(), e.code
    try:
        return status, json.loads(raw)
    except ValueError:
        return status, raw


class Node:
    """One serve process with its own folder, key, swarm settings and network policy."""

    def __init__(self, root: Path, tag: str, publish: bool):
        self.tag, self.dir = tag, root / tag
        (self.dir / "models").mkdir(parents=True)
        # Same model bytes everywhere (the swarm topic is the base hash); a hard link costs no space.
        dst = self.dir / "models" / f"{NAME}.nexus"
        try:
            os.link(MODEL, dst)
        except OSError:
            shutil.copyfile(MODEL, dst)
        self.port = free_port()
        self.key = self.dir / "keys" / "ed25519.pk8"
        # SECURITY: explicit consent, share_nxu on, LAN listen on; no public STUN, rendezvous or relays (lab is LAN only).
        (self.dir / "swarm.json").write_text(json.dumps({
            "version": 1, "enabled": True, "consent_version": 1, "lan_listen": True, "share_nxu": True,
            "stun_servers": [], "rendezvous": [], "relays": [], "port": 0}))
        # round_minutes 1 and established_hours 0 so the lab does not wait a day; everything else is the default policy.
        (self.dir / "network-training.json").write_text(json.dumps({
            "models": [{"model": NAME, "enabled": True, "publish": publish}],
            "round_minutes": 1, "established_hours": 0}))
        self.proc = None

    def env(self):
        e = dict(os.environ)
        e.update({
            "NEXUS_SWARM_SETTINGS": str(self.dir / "swarm.json"),
            "NEXUS_NETWORK_TRAINING": str(self.dir / "network-training.json"),
            "NEXUS_NETWORK_TRAINING_TICK_SECONDS": "5",
            "NEXUS_GROWTH_LIMITS": str(self.dir / "growth-limits.json"),
            "NEXUS_PASSIVE_TRAINING": str(self.dir / "passive-training.json"),
            "NEXUS_UPDATE_KEY": str(self.key),
            "NEXUS_MANAGEMENT_TOKEN": TOKEN,
        })
        return e

    def run(self, *args, timeout=3600):
        return subprocess.run([str(exe("nexus-runtime")), *args], env=self.env(), capture_output=True, text=True,
                              timeout=timeout)

    def start(self):
        self.log = open(self.dir / "serve.log", "w")
        self.proc = subprocess.Popen([str(exe("nexus-runtime")), "serve", "--host", "127.0.0.1", "--port",
                                      str(self.port), "--models-dir", str(self.dir / "models")],
                                     env=self.env(), stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.time() + 60
        while time.time() < deadline:
            try:
                if http(self.port, "GET", "/health", token=None, timeout=5)[0] == 200:
                    return
            except OSError:
                pass
            time.sleep(0.5)
        raise AssertionError(f"{self.tag}: serve did not answer /health")

    def stop(self):
        if self.proc:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                self.proc.kill()
            self.log.close()

    def net(self):
        st, b = http(self.port, "GET", "/v1/nexus/network/training")
        assert st == 200, f"{self.tag}: {st} {b}"
        return next(m for m in b["models"] if m["model"] == NAME), b


class NetworkServeReal(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not MODEL or not Path(MODEL).is_file():
            raise absent("NEXUS_TRAIN_MODEL is not set to a .nexus model")
        need_binaries("nexus-runtime")
        # Real serve processes find each other only by LAN discovery (no lab mode in the product). A machine whose
        # address is not a private LAN address (some cloud sandboxes use 192.0.2.x) cannot run this test.
        if lan_ip() is None:
            raise absent("this machine has no private LAN address, so serve processes cannot discover each other")
        base = os.environ.get("NEXUS_NET_WORK_DIR")
        cls.root = Path(tempfile.mkdtemp(prefix="nexus-net-serve-", dir=base or None))
        rows = [(q, ANSWER) for q in QS] + REPLAY
        cls.data = cls.root / "train.jsonl"
        cls.data.write_text("".join(json.dumps({"prompt": q, "answer": a}) + "\n" for q, a in rows))
        cls.receiver = Node(cls.root, "receiver", publish=False)
        cls.senders = [Node(cls.root, f"sender{i}", publish=True) for i in range(3)]
        cls.plain = Node(cls.root, "plain", publish=True)
        cls.nodes = [cls.receiver, *cls.senders, cls.plain]
        cls.ids = {}
        # Each sender trains its own adapter with its own key; the DP noise makes them all different.
        for n in [*cls.senders, cls.plain]:
            out = n.dir / "mine.nxu"
            dp = [] if n is cls.plain else ["--dp-noise", "2.0", "--dp-clip", "1.0", "--dp-delta", "1e-5"]
            t = time.time()
            r = n.run("train-lora", str(n.dir / "models" / f"{NAME}.nexus"), "--data", str(cls.data), "--out",
                      str(out), "--key", str(n.key), "--steps", STEPS, "--batch", "8", "--lr", "5e-4", "--rank", "8",
                      *dp)
            assert r.returncode == 0, f"{n.tag} train-lora: {r.stderr[-600:]}"
            rep = json.loads(r.stdout.strip().splitlines()[-1])
            cls.ids[n.tag] = rep["update_id"]
            print(f"{n.tag}: trained in {time.time() - t:.0f} s, eps {(rep.get('dp') or {}).get('epsilon')}",
                  flush=True)
            r = n.run("generations", "--models-dir", str(n.dir / "models"), "add", NAME, str(out), "--enable")
            assert r.returncode == 0, f"{n.tag} generations add: {r.stderr[-600:]}"
        for n in cls.nodes:
            n.start()

    @classmethod
    def tearDownClass(cls):
        for n in getattr(cls, "nodes", []):
            n.stop()
        if os.environ.get("NEXUS_NET_KEEP") != "1":
            shutil.rmtree(getattr(cls, "root", ""), ignore_errors=True)

    def test_round_between_serve_processes(self):
        r = self.receiver
        deadline = time.time() + TIMEOUT_S
        m = {}
        while time.time() < deadline:
            m, view = r.net()
            if (m.get("inbox") or {}).get("rounds", 0) >= 1:
                break
            time.sleep(5)
        inbox = m.get("inbox") or {}
        summary = {"receiver_inbox": {k: inbox.get(k) for k in ("accepted", "duplicates", "refused", "strikes_reported",
                                                                 "rounds", "signers_known", "signers_established",
                                                                 "waiting_new_signers")},
                   "live": m.get("live")}
        for n in [*self.senders, self.plain]:
            sm, _ = n.net()
            summary[n.tag] = {"published": len((sm.get("inbox") or {}).get("published") or []),
                              "last_error": (sm.get("live") or {}).get("last_error")}
        print(json.dumps(summary, indent=2), flush=True)
        self.assertGreaterEqual(inbox.get("rounds", 0), 1, f"no round within {TIMEOUT_S} s: {summary}")
        self.assertGreaterEqual(inbox.get("accepted", 0), 3, summary)
        self.assertEqual(inbox.get("strikes_reported", 0), 0, summary)
        # Every DP sender published its own generation; the non-DP one never did (require_dp).
        for n in self.senders:
            _, b = n.net()
            pub = next(x for x in b["models"] if x["model"] == NAME)["inbox"]["published"]
            self.assertIn(self.ids[n.tag], pub, n.tag)
        _, b = self.plain.net()
        self.assertNotIn(self.ids["plain"], next(x for x in b["models"] if x["model"] == NAME)["inbox"]["published"])
        self.assertNotIn(self.ids["plain"], json.dumps(inbox), "the non-DP update reached the receiver")

        # The merged round is stored as a network generation and is NOT enabled.
        st, g = http(r.port, "GET", "/v1/nexus/adapters/generations")
        self.assertEqual(st, 200, g)
        gm = next(x for x in g["models"] if x["model"] == NAME)
        net = [row["generation"] for row in gm["generations"] if row["generation"]["source"] == "network"]
        self.assertGreaterEqual(len(net), 1, gm)
        self.assertIsNone(gm["enabled"], "a network round must not be enabled automatically")
        merged = net[-1]
        self.assertIsNotNone(merged["dp_epsilon_milli"], "a merged round of DP updates carries a DP claim")
        print(json.dumps({"merged_update": merged["update_id"][:16], "merged_dp_epsilon_milli": merged["dp_epsilon_milli"],
                          "merged_rank": merged["rank"], "merged_targets": merged["targets"]}), flush=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
