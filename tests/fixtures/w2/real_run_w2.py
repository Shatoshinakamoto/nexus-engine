#!/usr/bin/env python3
# =============================================================================
# File: tests/fixtures/w2/real_run_w2.py
# Purpose: W2 real-run driver for docs/qa/real-run-test-plan.md section 5.2.
#          Converts REAL models (downloaded by scripts/real/fetch_models.py)
#          between the container formats with the shipped binaries, then LOADS
#          and RUNS every converted file with `nexus-runtime run` (a file that
#          converts but does not load is a failure), checks byte-exact composite
#          round trips, and tries integrity attacks on the real files.
# Inputs:  the model cache (NEXUS_REAL_MODELS or ~/.cache/nexus-real-models) and
#          the release/debug binaries `nexus-ollama` and `nexus-runtime`.
# Outputs: results.json (one record per case), cases.log (commands and output
#          tails) in the folder given with --out. Exit code 0 when every case
#          that is not marked `known` passed; 1 otherwise.
# Trust boundary: runs only binaries from this repository on files from the
#          pinned model cache plus files it creates itself under --out; never
#          touches the network (the models are already cached).
# Security controls exercised: NIST SI-10 / CWE-20 (hostile input refused),
#          CWE-345 / NIST SI-7 (tampered segment or digest refused), CWE-400
#          (no hang: every command has a timeout), CWE-200 (no absolute path of
#          this machine in a refusal message).
# Dependencies: Python standard library only (3.9+).
# =============================================================================
"""Usage:
    python3 -I tests/fixtures/w2/real_run_w2.py --out /tmp/w2run [--profile release] [--only R1,R5]
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
MODELS = Path(os.environ.get("NEXUS_REAL_MODELS", Path.home() / ".cache/nexus-real-models"))
UUID = "01234567-89ab-4cde-8f01-23456789abcd"
PROMPTS = ["Once upon a time", "The little dog", "One day, a girl named Lily"]
CASES = []  # (id, title, fn)


def sha256(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


class Ctx:
    def __init__(self, out, profile):
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.work = self.out / "work"
        self.work.mkdir(exist_ok=True)
        self.log = open(self.out / "cases.log", "w")
        tdir = ROOT / "target" / profile
        self.ollama = tdir / "nexus-ollama"
        self.runtime = tdir / "nexus-runtime"
        self.results = []

    def sh(self, argv, timeout=900, input_bytes=None):
        t0 = time.time()
        try:
            p = subprocess.run([str(a) for a in argv], capture_output=True, timeout=timeout, input=input_bytes)
            rc, out, err = p.returncode, p.stdout.decode(errors="replace"), p.stderr.decode(errors="replace")
        except subprocess.TimeoutExpired:
            rc, out, err = -999, "", "TIMEOUT"
        dt = time.time() - t0
        self.log.write(f"$ {' '.join(str(a) for a in argv)}\n[rc={rc} {dt:.1f}s]\n{out[-1500:]}\n{err[-1500:]}\n\n")
        self.log.flush()
        return rc, out, err

    def run_model(self, model, prompt, n=48):
        """Loads and runs `model`; returns (ok, token_ids, text, err)."""
        rc, out, err = self.sh([self.runtime, "run", model, "--prompt", prompt, "--max-tokens", n, "--json"], timeout=1200)
        if rc != 0:
            return False, [], "", (err or out)[-300:]
        try:
            j = json.loads(out)
        except json.JSONDecodeError:
            return False, [], "", "no JSON: " + out[-200:]
        return True, j["token_ids"], j["text"], ""

    def record(self, cid, title, verdict, detail, known=None):
        r = {"id": cid, "title": title, "verdict": verdict, "detail": detail}
        if known:
            r["known"] = known
        self.results.append(r)
        print(f"[{verdict.upper():7}] {cid} {title}: {detail}"[:240])


def case(cid, title):
    def deco(fn):
        CASES.append((cid, title, fn))
        return fn
    return deco


def agree(a, b):
    n = min(len(a), len(b))
    return sum(1 for i in range(n) if a[i] == b[i]) / max(n, 1)


@case("R1", "GGUF -> .nexus (f16, q8_0, q4_0) loads and runs; greedy agreement with the f16 build")
def r1(c):
    for name, src in [("260k", MODELS / "tiny-llama-260k/stories260K.gguf"), ("15m", MODELS / "tiny-llama-15m/stories15M.gguf")]:
        base = None
        for pol, floor in [("f16", 1.0), ("q8_0", 0.7), ("q4_0", 0.3)]:
            o = c.work / f"{name}-{pol}.nexus"
            rc, _, err = c.sh([c.ollama, "compile", src, "-o", o, "--policy", pol, "--verify-digest"])
            if rc != 0:
                c.record(f"R1-{name}-{pol}", "compile", "fail", err[-160:]); continue
            toks = []
            for pr in PROMPTS:
                ok, t, _, e = c.run_model(o, pr)
                if not ok:
                    c.record(f"R1-{name}-{pol}", "load+run", "fail", e); break
                toks.append(t)
            else:
                if pol == "f16":
                    base = toks
                ag = sum(agree(a, b) for a, b in zip(toks, base)) / len(toks) if base else 0
                c.record(f"R1-{name}-{pol}", "load+run, agreement vs f16 build", "pass" if ag >= floor else "fail",
                         f"agreement={ag:.2f} floor={floor} size={o.stat().st_size}")


@case("R2", "safetensors folder -> .nexus (q8_0) runs; same weights as GGUF Q8_0 path")
def r2(c):
    st = MODELS / "smollm2-135m-instruct"
    gg = MODELS / "smollm2-135m-instruct-gguf/SmolLM2-135M-Instruct-f16.gguf"
    outs = {}
    for tag, src in [("from-safetensors", st), ("from-gguf-f16", gg)]:
        o = c.work / f"smol-{tag}.nexus"
        rc, _, err = c.sh([c.ollama, "compile", src, "-o", o, "--policy", "q8_0"])
        if rc != 0:
            c.record(f"R2-{tag}", "compile", "fail", err[-160:]); return
        ok, t, text, e = c.run_model(o, "The capital of France is", 24)
        c.record(f"R2-{tag}", "load+run", "pass" if ok else "fail", (text if ok else e)[:100])
        outs[tag] = t
    if len(outs) == 2:
        ag = agree(outs["from-safetensors"], outs["from-gguf-f16"])
        c.record("R2-agree", "bf16 safetensors vs f16 GGUF of the same model after q8_0", "pass" if ag >= 0.5 else "fail", f"agreement={ag:.2f}")


@case("R3", ".nexus <-> embedded .nxm v2 (compile --format nxm-v2) identical tokens")
def r3(c):
    src = MODELS / "tiny-llama-15m/stories15M-q8_0.gguf"
    a, b = c.work / "r3.nexus", c.work / "r3.nxm"
    c.sh([c.ollama, "compile", src, "-o", a, "--policy", "q8_0"])
    rc, _, err = c.sh([c.ollama, "compile", src, "-o", b, "--format", "nxm-v2", "--policy", "q8_0"])
    if rc != 0:
        c.record("R3", "compile nxm-v2", "fail", err[-160:]); return
    ta = c.run_model(a, PROMPTS[0]); tb = c.run_model(b, PROMPTS[0])
    c.record("R3", "same tokens through both containers", "pass" if ta[0] and tb[0] and ta[1] == tb[1] else "fail",
             f"nexus_ok={ta[0]} nxm_ok={tb[0]} equal={ta[1] == tb[1]}")


@case("R4", "compile-nxm (UNX-CON-13 eight-segment .nxm) must load and run")
def r4(c):
    src = MODELS / "tiny-llama-260k/stories260K.gguf"
    o = c.work / "r4.nxm"
    rc, out, err = c.sh([c.ollama, "compile-nxm", src, "-o", o, "--policy", "q8_0"])
    if rc != 0:
        c.record("R4", "compile-nxm", "fail", err[-160:]); return
    ok, t, text, e = c.run_model(o, PROMPTS[0], 16)
    c.record("R4", "load+run of compile-nxm output", "pass" if ok else "fail", text[:80] if ok else e[:200],
             known=None if ok else "RRB-W2-04")


@case("R5", "composite import-folder -> verify -> unpack: byte-exact; unpacked model compiles and runs")
def r5(c):
    st = MODELS / "smollm2-135m-instruct"
    comp, store, un = c.work / "smol.nxm", c.work / "store", c.work / "unpacked"
    rc, _, err = c.sh([c.ollama, "composite-import-folder", "--folder", st, "-o", comp, "--uuid", UUID, "--store", store])
    if rc != 0:
        c.record("R5-import", "import folder", "fail", err[-160:]); return
    rc, out, err = c.sh([c.ollama, "composite-verify", "--verify-linked", comp])
    c.record("R5-verify", "composite-verify", "pass" if rc == 0 else "fail", f"rc={rc}")
    un.mkdir(exist_ok=True)
    rc, out, err = c.sh([c.ollama, "composite-unpack", "--output-dir", un, "--store", store, comp])
    same = rc == 0 and (un / "model.safetensors").is_file() and sha256(un / "model.safetensors") == sha256(st / "model.safetensors")
    c.record("R5-unpack", "unpacked model.safetensors is byte-identical", "pass" if same else "fail", f"rc={rc}")
    if same:
        o = c.work / "r5.nexus"
        # Without config.json the head count cannot be known: the compile must refuse (RRB-W2-05),
        # not guess and produce a file that fails at load.
        rc, _, err = c.sh([c.ollama, "compile", un / "model.safetensors", "-o", o, "--policy", "q8_0"])
        c.record("R5-noconfig", "compile of a bare safetensors refuses instead of guessing heads",
                 "pass" if rc != 0 and "num_attention_heads" in err and not o.exists() else "fail", err.strip()[-120:])
        # With the original config.json beside the unpacked weights it must compile and run.
        un2 = c.work / "unpacked2"
        un2.mkdir(exist_ok=True)
        shutil.copyfile(un / "model.safetensors", un2 / "model.safetensors")
        shutil.copyfile(st / "config.json", un2 / "config.json")
        rc, _, err = c.sh([c.ollama, "compile", un2, "-o", o, "--policy", "q8_0"])
        ok, _, text, e = c.run_model(o, "The capital of France is", 16) if rc == 0 else (False, [], "", err[-160:])
        c.record("R5-run", "unpacked weights + config.json compile and run", "pass" if ok else "fail", text[:80] if ok else e)
    # What does unpack give back of the folder's other files?
    names = sorted(p.name for p in un.iterdir())
    lost = [n for n in ["config.json", "generation_config.json", "tokenizer_config.json", "special_tokens_map.json"] if n not in names]
    c.record("R5-meta", "unpack returns config.json and other metadata files", "pass" if not lost else "fail",
             f"missing={lost}", known=None if not lost else "RRB-W2-05")


def flip(src, dst, offset):
    shutil.copyfile(src, dst)
    with open(dst, "r+b") as f:
        f.seek(offset)
        b = f.read(1)
        f.seek(offset)
        f.write(bytes([b[0] ^ 0xFF]))


@case("R6", "integrity attacks on real converted files are refused (no panic, typed error, no host path)")
def r6(c):
    good = c.work / "r6-good.nexus"
    c.sh([c.ollama, "compile", MODELS / "tiny-llama-15m/stories15M-q8_0.gguf", "-o", good, "--policy", "q8_0"])
    size = good.stat().st_size
    attacks = {
        "flip-header": lambda d: flip(good, d, 12),
        "flip-digest": lambda d: flip(good, d, 40),
        "flip-manifest": lambda d: flip(good, d, 200),
        "flip-weights": lambda d: flip(good, d, size - 5000),
        "truncate-half": lambda d: d.write_bytes(good.read_bytes()[: size // 2]),
        "truncate-1": lambda d: d.write_bytes(good.read_bytes()[: size - 1]),
        "truncate-header": lambda d: d.write_bytes(good.read_bytes()[:5]),
        "empty": lambda d: d.write_bytes(b""),
        "append-garbage": lambda d: d.write_bytes(good.read_bytes() + b"\x00" * 4096),
    }
    for name, fn in attacks.items():
        d = c.work / f"r6-{name}.nexus"
        fn(d)
        rc, out, err = c.sh([c.runtime, "run", d, "--prompt", "Once", "--max-tokens", 4], timeout=300)
        text = err + out
        leaked = str(c.work) in text or "panicked" in text or "RUST_BACKTRACE" in text
        # flip-weights is only detectable if the weights are covered by a digest; record the truth.
        refused = rc != 0
        known = {"flip-weights": "RRB-W2-08", "append-garbage": "RRB-W2-09"}.get(name)
        c.record(f"R6-{name}", "load of tampered file", "pass" if refused and not leaked else "fail",
                 f"rc={rc} leak={leaked} msg={text.strip()[:100]!r}", known=None if (refused and not leaked) else known)


@case("R7", "hostile and renamed inputs to the converter and inspector")
def r7(c):
    w = c.work
    pickle = w / "evil.pth"
    pickle.write_bytes(b"\x80\x04\x95\x05\x00\x00\x00\x00\x00\x00\x00}\x94.")
    # GGUF with a huge tensor count and metadata count (allocation bomb).
    bomb = w / "bomb.gguf"
    bomb.write_bytes(b"GGUF" + struct.pack("<IQQ", 3, 2**62, 2**62) + b"\0" * 64)
    # safetensors with a 2^60-byte header length.
    stb = w / "bomb.safetensors"
    stb.write_bytes(struct.pack("<Q", 2**60) + b"{}")
    # safetensors header with path-traversal tensor name and overlapping offsets.
    hdr = json.dumps({"../../etc/passwd": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]},
                      "b": {"dtype": "F32", "shape": [1], "data_offsets": [0, 4]}}).encode()
    ov = w / "overlap.safetensors"
    ov.write_bytes(struct.pack("<Q", len(hdr)) + hdr + b"\0" * 4)
    # A GGUF renamed to .safetensors and a zip bomb-ish file.
    renamed = w / "renamed.safetensors"
    shutil.copyfile(MODELS / "tiny-llama-260k/stories260K.gguf", renamed)
    for f in [pickle, bomb, stb, ov, renamed]:
        for cmd, args in [("inspect", [f]), ("compile", [f, "-o", w / (f.stem + ".out.nexus")])]:
            rc, out, err = c.sh([c.ollama, cmd, *args], timeout=120)
            text = err + out
            bad = rc == -999 or "panicked" in text or str(w) in text
            if f is renamed and cmd == "compile":
                # Content wins over the extension, or the file is refused: both are safe; a panic is not.
                pass
            c.record(f"R7-{f.name}-{cmd}", "hostile input", "fail" if bad else "pass", f"rc={rc} {text.strip()[:90]!r}")
    # The pickle must never be loaded by the trusted runtime.
    rc, out, err = c.sh([c.runtime, "run", pickle, "--prompt", "x"], timeout=60)
    c.record("R7-pickle-run", "runtime refuses a pickle", "pass" if rc != 0 and "panicked" not in err else "fail", f"rc={rc} {err.strip()[:90]!r}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--profile", default="release")
    ap.add_argument("--only", default="")
    a = ap.parse_args()
    c = Ctx(a.out, a.profile)
    for b in (c.ollama, c.runtime):
        if not b.is_file():
            sys.exit(f"missing binary {b}; run: cargo build --{a.profile} -p nexus-ollama -p nexus-runtime")
    for need in ["tiny-llama-260k", "tiny-llama-15m", "smollm2-135m-instruct", "smollm2-135m-instruct-gguf"]:
        if not (MODELS / need).is_dir():
            sys.exit(f"missing model {need}; run: python3 -I scripts/real/fetch_models.py fetch --set smoke --set chat")
    only = set(filter(None, a.only.split(",")))
    for cid, title, fn in CASES:
        if only and cid not in only:
            continue
        print(f"== {cid} {title}")
        try:
            fn(c)
        except Exception as e:  # a harness error is a failure, never a silent pass
            c.record(cid, title, "fail", f"harness error: {e!r}")
    (c.out / "results.json").write_text(json.dumps(c.results, indent=1))
    bad = [r for r in c.results if r["verdict"] != "pass" and not r.get("known")]
    known = [r for r in c.results if r["verdict"] != "pass" and r.get("known")]
    print(f"\n{len(c.results)} checks: {sum(r['verdict'] == 'pass' for r in c.results)} pass, {len(known)} known failures, {len(bad)} new failures")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
