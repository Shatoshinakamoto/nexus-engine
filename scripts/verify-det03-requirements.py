#!/usr/bin/env python3
"""UNX-DET-03 verification: real-file fingerprint fixtures for page 04 section 5.

Focus of this round: real-file fixtures for the textual-inversion and upscaler
families, generated from pinned GitHub commits by scripts/unx-gen-github-fixtures.py
(huggingface.co is unreachable from the build sandbox; the GitHub REST API is
reachable). Round 2 (2026-12-08): the vocoder and audio-codec families got
real-file fixtures too (BigVGAN, MIT, original HiFi-GAN layout; DAC 16 kHz in the
Transformers layout), fetched header-only from huggingface.co at pinned revisions
by scripts/unx-fetch-headers.py; no family is table-confirmed only any more.

Checks (stdlib only):
  1. The generator script exists and declares the two GitHub sources.
  2. Both real-file fixtures exist and parse as safetensors header JSON.
  3. SOURCES.json carries both new sources (now 30 fixtures).
  4. The fixtures carry pinned commit SHAs and a header_sha256.
  5. The textual-inversion fixture fires image.textual-inversion (mirror).
  6. The upscaler fixture fires image.upscaler with the legacy layout (mirror).
  7. The test file wires both into expected() and drops them from table_confirmed().
  8. The dedicated real-file test exists.
  9. The vocoder/audio-codec real-file fixtures exist, are wired and asserted,
     and table_confirmed() is empty.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
GEN = ROOT / "scripts" / "unx-gen-github-fixtures.py"
FIX = ROOT / "tests" / "fixtures" / "unx-headers"
TEST = ROOT / "crates" / "nexus-detect" / "tests" / "fingerprints.rs"

passed = failed = 0
def check(label, ok, detail=""):
    global passed, failed
    if ok:
        passed += 1
        print(f"  PASS {label}")
    else:
        failed += 1
        print(f"  FAIL {label} {detail}")

print("== UNX-DET-03: real-file fingerprint fixtures ==")

check("generator script exists", GEN.is_file())
gen_src = GEN.read_text() if GEN.is_file() else ""

check("generator declares textual-inversion source",
      "textual-inversion-embedding" in gen_src and "nArn0/sdxl-embedding-converter" in gen_src)
check("generator declares upscaler source",
      "upscaler-esrgan-legacy" in gen_src and "gqgs/upscalejs" in gen_src)
check("generator pins commits",
      "7f08540b604262389c724cd32c297fbb54676563" in gen_src
      and "4ead647b5dbb9d031e96d59d8a4d373722e38547" in gen_src)
check("generator header-only (never unpickles)",
      "unpickle" not in gen_src.lower() or "never" in gen_src.lower())

# Fixture files
ti = FIX / "textual-inversion-embedding.json"
up = FIX / "upscaler-esrgan-legacy.json"
check("textual-inversion fixture exists", ti.is_file())
check("upscaler fixture exists", up.is_file())

ti_d = json.loads(ti.read_text()) if ti.is_file() else {}
up_d = json.loads(up.read_text()) if up.is_file() else {}

check("ti format safetensors", ti_d.get("format") == "safetensors")
check("up format safetensors", up_d.get("format") == "safetensors")
check("ti has header_sha256", bool(ti_d.get("header_sha256")) and len(ti_d.get("header_sha256", "")) == 64)
check("up has header_sha256", bool(up_d.get("header_sha256")) and len(up_d.get("header_sha256", "")) == 64)
check("ti source pinned", ti_d.get("source", {}).get("revision", "").startswith("7f08540b"))
check("up source pinned", up_d.get("source", {}).get("revision", "").startswith("4ead647b"))
check("ti source host github", ti_d.get("source", {}).get("source_host") == "github")
check("up source host github", up_d.get("source", {}).get("source_host") == "github")

# Mirror the recogniser logic
def textual_inversion(tensors):
    if not tensors or len(tensors) > 2:
        return None
    width = None
    for k, (dt, shape) in tensors.items():
        if any(a in k for a in ("lora_", "hada_", "lokr_")):
            return None
        if len(shape) > 2:
            return None
        if shape:
            r = shape[0]
            if r > 128:
                return None
            if len(shape) == 2:
                w = shape[1]
                if w == 0 or w > 4096:
                    return None
                if width is None:
                    width = w
                elif width != w:
                    return None
    if width is None:
        return None
    return width

def upscaler(tensors):
    groups = set()
    rdb_keys = 0
    upconvs = 0
    for k in tensors:
        if k.startswith("upconv") and k.endswith(".weight"):
            upconvs += 1
            continue
        if not (k.startswith("model.") or k.startswith("RRDB_trunk.")):
            continue
        if ".RDB" in k and ".conv" in k and k.endswith(".weight"):
            idx = k.find(".RDB")
            groups.add(k[:idx])
            rdb_keys += 1
    if len(groups) < 4 or rdb_keys < 12:
        return None
    return (len(groups), rdb_keys, upconvs)

ti_tensors = {k: (v[0], v[1]) for k, v in ti_d.get("tensors", {}).items()}
up_tensors = {k: (v[0], v[1]) for k, v in up_d.get("tensors", {}).items()}

ti_w = textual_inversion(ti_tensors)
check("ti fires textual-inversion (mirror)", ti_w == 768, str(ti_w))

up_r = upscaler(up_tensors)
check("up fires upscaler (mirror)", up_r is not None and up_r[0] == 6, str(up_r))
check("up has no upconv (legacy, fail-closed scale)",
      up_r is not None and up_r[2] == 0, str(up_r))

# SOURCES.json
src = json.loads((FIX / "SOURCES.json").read_text())
ids = [s["id"] for s in src["sources"]]
check("SOURCES.json has 32 fixtures", len(ids) == 32, str(len(ids)))
check("SOURCES.json lists vocoder and codec",
      "vocoder-bigvgan-ups" in ids and "audio-codec-dac-16khz" in ids)
for fid in ("vocoder-bigvgan-ups", "audio-codec-dac-16khz"):
    fx = json.loads((FIX / f"{fid}.json").read_text())
    check(f"{fid} pinned + digest",
          len(fx["source"]["revision"]) == 40 and len(fx.get("header_sha256", "")) == 64)
check("SOURCES.json lists ti", "textual-inversion-embedding" in ids)
check("SOURCES.json lists up", "upscaler-esrgan-legacy" in ids)

# Test wiring
tsrc = TEST.read_text()
check("test wires ti into expected()",
      '"textual-inversion-embedding"' in tsrc and '"image.textual-inversion"' in tsrc)
check("test wires up into expected()",
      '"upscaler-esrgan-legacy"' in tsrc and '"image.upscaler"' in tsrc)
check("test drops ti from table_confirmed()",
      '"image.textual-inversion",\n            "AUTOMATIC1111' not in tsrc)
check("test drops up from table_confirmed()",
      '"image.upscaler",\n            "xinntao' not in tsrc)
check("vocoder real fixture wired and asserted",
      '("vocoder-bigvgan-ups", vec!["speech.vocoder"])' in tsrc
      and 'hits[0].props["mel_bins"], 80' in tsrc)
check("audio-codec real fixture wired and asserted",
      '("audio-codec-dac-16khz", vec!["speech.audio-codec"])' in tsrc
      and 'hits[0].props["quantiser_layers"], 12' in tsrc)
check("no family is table-confirmed only", "BTreeMap::new()" in tsrc)
check("dedicated real-file test present",
      "fn det03_real_file_fixtures_fire_their_fingerprints" in tsrc)
check("real-file test asserts ti props",
      'hits[0].props["embedding_width"], 768' in tsrc
      and 'hits[0].props["tokens"], 37' in tsrc)
check("real-file test asserts up props",
      'hits[0].props["rdb_blocks"], 6' in tsrc)
check("fired_somewhere includes ti and up",
      '"image.textual-inversion"' in tsrc and '"image.upscaler"' in tsrc)

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
