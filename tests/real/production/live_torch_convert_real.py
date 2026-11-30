#!/usr/bin/env python3 -I
"""tests/real/production/live_torch_convert_real.py -- real run of the S2 sandboxed PyTorch converter (MA-10). TEST TOOLING.

Purpose: prove that `POST /v1/nexus/converter/sandboxed` really converts public PyTorch checkpoints inside the sandbox,
bit for bit, and refuses hostile or damaged ones, using the runtime's own bundled converter
(`nexus-runtime --sandboxed-converter-v1`; no NEXUS_SANDBOXED_CONVERTER_BIN set).
  * Real files: Maykeye/TinyLLama-v0 `pytorch_model.bin` (zip layout) and openai-community/gpt2 `pytorch_model.bin`
    (legacy pre-1.6 layout). Every tensor of the publisher's own `model.safetensors` must match the converted file in
    dtype, shape and SHA-256 of its bytes.
  * The converted TinyLLama is compiled to `.nxm` by the normal convert job and asked to continue a story.
  * Synthetic (tests/real/production/_torch_writer.py): known values, a transposed view, a shared storage with an
    offset, a training checkpoint under "state_dict", a two-shard checkpoint with its index, and hostile files: an
    `os.system` REDUCE (must never run), a tensor reaching past its storage, a storage past the end of the file, a
    control character in a name, a big-endian legacy file, a plain non-PyTorch file, a symlinked source, a traversal.
Inputs: argv[1] = nexus-runtime binary (release); NEXUS_REAL_MODELS with tinyllama-v0-pt and gpt2-pt
(`scripts/real/fetch_models.py fetch --allow-pickle-for-sandbox tinyllama-v0-pt gpt2-pt`). Missing real files make the
script exit 3 (`skipped`), never a pass.
Outputs: one JSON line per check (RR-S2-nnn); exit 1 when a check fails.
Trust boundary: loopback port 18794, a temp models folder removed afterwards, no outside network, no secrets. The pickle
files are only ever opened by the sandboxed converter; this script reads only the safetensors outputs (JSON header +
raw bytes, no unpickling, CWE-502).
Dependencies: Python standard library.
"""
import hashlib, json, os, shutil, struct, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _harness as H
import _torch_writer as W

BIN = sys.argv[1]
ROOT = os.environ.get("NEXUS_REAL_MODELS", os.path.expanduser("~/.cache/nexus-real-models"))
TL = os.path.join(ROOT, "tinyllama-v0-pt")
G2 = os.path.join(ROOT, "gpt2-pt")
need = [os.path.join(d, f) for d in (TL, G2) for f in ("pytorch_model.bin", "model.safetensors", "config.json")]
if not all(os.path.isfile(p) for p in need):
    print(json.dumps({"skipped": "tinyllama-v0-pt / gpt2-pt not fetched (fetch_models.py fetch --allow-pickle-for-sandbox)"}))
    sys.exit(3)

models = tempfile.mkdtemp(prefix="rr_s2_models_")
marker = os.path.join(tempfile.mkdtemp(prefix="rr_s2_marker_"), "PWNED")
for src, dst, files in ((TL, "tinyllama", ("config.json", "pytorch_model.bin", "tokenizer.model", "tokenizer_config.json",
                                           "special_tokens_map.json")),
                        (G2, "gpt2", ("config.json", "pytorch_model.bin"))):
    os.makedirs(os.path.join(models, dst))
    for f in files:
        shutil.copyfile(os.path.join(src, f), os.path.join(models, dst, f))
TOKEN = "test-token-s2"


def read_st(path):
    """Parses a safetensors file: returns (header dict, data base offset). Reads JSON + raw bytes only."""
    with open(path, "rb") as f:
        n = struct.unpack("<Q", f.read(8))[0]
        if n > 64 * 1024 * 1024:
            raise ValueError("header too large")
        return json.loads(f.read(n)), 8 + n


def tensor_digests(path):
    h, base = read_st(path)
    out = {}
    with open(path, "rb") as f:
        for k, v in h.items():
            if k == "__metadata__":
                continue
            a, b = v["data_offsets"]
            f.seek(base + a)
            out[k] = (v["dtype"], v["shape"], hashlib.sha256(f.read(b - a)).hexdigest())
    return out, h.get("__metadata__", {})


def values(path, name):
    h, base = read_st(path)
    v = h[name]
    fmt = {"F32": "f", "I64": "q", "F16": "e", "U8": "B", "F64": "d"}[v["dtype"]]
    a, b = v["data_offsets"]
    with open(path, "rb") as f:
        f.seek(base + a)
        raw = f.read(b - a)
    return list(struct.unpack("<%d%s" % (len(raw) // struct.calcsize(fmt), fmt), raw))


def s2(S, source, out, fmt="pytorch-bin"):
    t0 = time.time()
    s, j = S.call("POST", "/v1/nexus/converter/sandboxed", {"source": source, "output_name": out, "format": fmt},
                  timeout=900)
    j["_seconds"] = round(time.time() - t0, 2)
    return s, j


def compare_official(tid, ours, official):
    # A failed conversion leaves no (or an empty) file: record a failed check instead of crashing.
    if not os.path.isfile(ours) or os.path.getsize(ours) < 8:
        H.check(tid, False, {"error": "no converted file to compare"})
        return
    a, meta = tensor_digests(ours)
    b, _ = tensor_digests(official)
    mism = [k for k in b if a.get(k) != b[k]]
    extra = sorted(set(a) - set(b))
    H.check(tid, not mism and len(b) > 0,
            {"official_tensors": len(b), "converted_tensors": len(a), "mismatched": mism[:10], "extra_in_converted": extra[:10],
             "extra_count": len(extra), "metadata": meta})


with H.Server(BIN, 18794, token=TOKEN, models_dir=models) as S:
    # ---- Real checkpoints ----
    s, j = s2(S, "tinyllama/pytorch_model.bin", "model")
    H.check("RR-S2-001", s == 200 and j.get("outcome") == "completed" and j.get("converter") == "bundled"
            and "unsupported" not in str(j.get("result", {}).get("profile", "")),
            {"status": s, "body": j})
    out = os.path.join(models, "tinyllama", "model.safetensors")
    if os.path.isfile(out):
        compare_official("RR-S2-002", out, os.path.join(TL, "model.safetensors"))
    s, j = s2(S, "tinyllama/pytorch_model.bin", "model")
    H.check("RR-S2-003", j.get("outcome") == "output-exists", {"status": s, "body": j})

    s, j = s2(S, "gpt2/pytorch_model.bin", "model")
    H.check("RR-S2-010", s == 200 and j.get("outcome") == "completed", {"status": s, "body": j})
    out = os.path.join(models, "gpt2", "model.safetensors")
    if os.path.isfile(out):
        compare_official("RR-S2-011", out, os.path.join(G2, "model.safetensors"))
        meta = tensor_digests(out)[1] if os.path.getsize(out) >= 8 else {}
        H.check("RR-S2-012", meta.get("source_layout") == "legacy", meta)

    # The converted TinyLLama goes through the normal .nxm compile and generates real text: the same tokens as the
    # publisher's own safetensors compiled the same way, decoded by its SentencePiece tokenizer.model (MA-20; before,
    # a folder with only tokenizer.model got a placeholder byte tokenizer and printed <tok_N>).
    def compile_and_complete(tid, source, name):
        st, jj = S.call("POST", "/v1/nexus/jobs/convert", {"source": source, "output_name": name + ".nxm", "policy": "q8_0",
                                                          "format": "nxm-v2", "verify_digest": True}, timeout=600)
        if not H.check(tid + "a", st == 202, {"status": st, "body": jj}):
            return None
        rec = S.wait_job(jj["job"]["id"], secs=900)
        if not H.check(tid + "b", rec.get("state") == "completed", {"state": rec.get("state"), "error": rec.get("error")}):
            return None
        body = {"model": name, "prompt": "Once upon a time, there was a little", "max_tokens": 24, "temperature": 0, "seed": 1}
        sc, cj = S.call("POST", "/v1/completions", body, token=False, timeout=600)
        text = ((cj.get("choices") or [{}])[0].get("text") or "") if sc == 200 else ""
        H.check(tid + "c", sc == 200 and len(text.split()) >= 5 and "<tok_" not in text,
                {"status": sc, "text": text, "body": None if sc == 200 else cj})
        return text

    ref_dir = os.path.join(models, "tinyllama-ref")
    os.makedirs(ref_dir)
    for f in ("config.json", "model.safetensors", "tokenizer.model", "tokenizer_config.json", "special_tokens_map.json"):
        shutil.copyfile(os.path.join(TL, f), os.path.join(ref_dir, f))
    ours = compile_and_complete("RR-S2-020", "tinyllama/model.safetensors", "tinyllama-s2")
    ref = compile_and_complete("RR-S2-021", "tinyllama-ref/model.safetensors", "tinyllama-ref")
    H.check("RR-S2-022", ours is not None and ours == ref, {"converted": ours, "official": ref})

    # ---- Synthetic checkpoints with known values ----
    syn = os.path.join(models, "syn")
    os.makedirs(syn)
    six = [float(i) for i in range(6)]
    base = [dict(name="w", fmt="f", values=six, size=[2, 3]),
            dict(name="wt", fmt="f", values=six, size=[3, 2], stride=[1, 3], key="0"),   # transposed view of w
            dict(name="tail", fmt="q", values=[7, 8, 9], size=[2], offset=1),
            dict(name="h", fmt="e", values=[0.5, -2.0], size=[2])]
    expect = {"w": six, "wt": [0.0, 3.0, 1.0, 4.0, 2.0, 5.0], "tail": [8, 9], "h": [0.5, -2.0]}
    W.write_zip(os.path.join(syn, "zip.pt"), [base[0], base[2], base[3]])
    W.write_legacy(os.path.join(syn, "legacy.bin"), base)
    W.write_zip(os.path.join(syn, "train.pt"), [base[0]], wrap="state_dict")
    for tid, src, names in (("RR-S2-030", "zip.pt", ["w", "tail", "h"]), ("RR-S2-031", "legacy.bin", ["w", "wt", "tail", "h"]),
                            ("RR-S2-032", "train.pt", ["w"])):
        s, j = s2(S, f"syn/{src}", src.split(".")[0] + "-out")
        p = os.path.join(syn, src.split(".")[0] + "-out.safetensors")
        got = {n: values(p, n) for n in names} if os.path.isfile(p) and j.get("outcome") == "completed" else {}
        H.check(tid, j.get("outcome") == "completed" and got == {n: expect[n] for n in names}, {"body": j, "values": got})

    # Two shards + index (sharded `pytorch_model.bin.index.json`).
    shard = os.path.join(models, "sharded")
    os.makedirs(shard)
    W.write_zip(os.path.join(shard, "pytorch_model-00001-of-00002.bin"), [base[0]])
    W.write_legacy(os.path.join(shard, "pytorch_model-00002-of-00002.bin"), [base[2]])
    with open(os.path.join(shard, "pytorch_model.bin.index.json"), "w") as f:
        json.dump({"metadata": {"total_size": 40}, "weight_map": {"w": "pytorch_model-00001-of-00002.bin",
                                                                    "tail": "pytorch_model-00002-of-00002.bin"}}, f)
    s, j = s2(S, "sharded/pytorch_model.bin.index.json", "model")
    idx = os.path.join(shard, "model.safetensors.index.json")
    ok = j.get("outcome") == "completed" and os.path.isfile(idx)
    got = {}
    if ok:
        wm = json.load(open(idx))["weight_map"]
        got = {n: values(os.path.join(shard, wm[n]), n) for n in ("w", "tail")}
    H.check("RR-S2-040", ok and got == {"w": six, "tail": [8, 9]}, {"body": j, "values": got,
                                                                    "files": sorted(os.listdir(shard))})

    # ---- Hostile and damaged inputs ----
    bad = os.path.join(models, "bad")
    os.makedirs(bad)
    W.write_legacy(os.path.join(bad, "evil.bin"), [base[0]], extra={"x": W.Evil("touch " + marker)})
    W.write_zip(os.path.join(bad, "evil-only.pt"), [], extra={"x": W.Evil("touch " + marker)})
    W.write_legacy(os.path.join(bad, "oob.bin"), [dict(name="w", fmt="f", values=six, size=[4, 3])])
    W.write_legacy(os.path.join(bad, "trunc.bin"), [base[0]], truncate=8)
    W.write_legacy(os.path.join(bad, "ctrl.bin"), [dict(name="a\nb", fmt="f", values=six, size=[6])])
    W.write_legacy(os.path.join(bad, "be.bin"), [base[0]], little_endian=False)
    with open(os.path.join(bad, "text.bin"), "wb") as f:
        f.write(b"this is not a checkpoint at all\n")
    s, j = s2(S, "bad/evil.bin", "evil-out")
    H.check("RR-S2-050", j.get("outcome") == "completed" and not os.path.exists(marker)
            and values(os.path.join(bad, "evil-out.safetensors"), "w") == six if j.get("outcome") == "completed" else False,
            {"body": j, "marker_exists": os.path.exists(marker)})
    for tid, src in (("RR-S2-051", "evil-only.pt"), ("RR-S2-052", "oob.bin"), ("RR-S2-053", "trunc.bin"),
                     ("RR-S2-054", "ctrl.bin"), ("RR-S2-055", "be.bin"), ("RR-S2-056", "text.bin")):
        out = src.split(".")[0] + "-out"
        s, j = s2(S, f"bad/{src}", out)
        # The converter itself must refuse (exit 2, "refused: ..."), not crash for another reason.
        H.check(tid, j.get("outcome") not in (None, "completed") and "refused" in str(j.get("reason", ""))
                and not os.path.exists(os.path.join(bad, out + ".safetensors"))
                and not os.path.exists(marker), {"status": s, "body": j})
    try:
        os.symlink(os.path.join(TL, "pytorch_model.bin"), os.path.join(bad, "link.bin"))
    except OSError as e:  # Windows without Developer Mode cannot create symlinks; recorded, not passed
        print(json.dumps({"id": "RR-S2-057", "skipped": f"symlinks not creatable here ({e.__class__.__name__})"}))
    else:
        s, j = s2(S, "bad/link.bin", "link-out")
        H.check("RR-S2-057", s >= 400 or j.get("outcome") != "completed", {"status": s, "body": j})
    s, j = s2(S, "../" + os.path.basename(os.path.dirname(marker)) + "/x.bin", "trav")
    H.check("RR-S2-058", s >= 400, {"status": s, "body": j})

shutil.rmtree(models, ignore_errors=True)
shutil.rmtree(os.path.dirname(marker), ignore_errors=True)
H.finish("live_torch_convert_real")
