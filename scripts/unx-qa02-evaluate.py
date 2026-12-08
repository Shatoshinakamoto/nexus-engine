#!/usr/bin/env python3
"""Accuracy report for the built-in tagger, page 04 section 12 (`UNX-QA-02`).

Purpose:
    Produces the tagger accuracy report that page 04 section 12 asks for, on
    the pinned corpus of `tests/fixtures/unx-headers/` (`UNX-QA-01`). It is a
    faithful, line-by-line Python mirror of the Rust engine path that the
    authoritative integration test `crates/nexus-detect/tests/rule_pack_v1.rs`
    measures: the structural fingerprints of `fingerprint.rs`, the built-in
    rule pack `registry/unx-rules-v1.json`, the `combine` step, and the
    per-task modality completion of `tagger.rs`. The expectation table below is
    copied verbatim from that test (the hand-checked ground truth, including
    the Hub `pipeline_tag` read at each pinned revision on 2026-11-25).

Evidence level (stated up front, per the repository's honesty rules):
    This is a STATIC cross-check: it re-implements the engine's decision logic
    in Python and runs it over the fixtures, so its numbers are a prediction
    of what `rule_pack_v1.rs` computes when CI compiles the workspace. It does
    not execute the Rust code. Where this mirror and the engine could diverge
    (regex dialect, float ordering), the patterns in the pack are simple
    anchored literals and the test compares sets of emitted values, not
    confidence orderings, so no divergence is expected; any disagreement
    between this report and CI is a bug in one of the two and must be fixed.

Measures (page 04 section 12):
    task agreement with the Hub `pipeline_tag` >= 97 %, roles >= 98 %,
    modalities >= 99 %, compatibility (base) group >= 95 % with no confident
    wrong answer, unknown rate reported per family. Roles and modalities are
    compared as exact sets, as the engine test does; a component file whose
    structure cannot name a task inherits nothing rather than guessing.

Inputs:   tests/fixtures/unx-headers/*.json, registry/unx-rules-v1.json.
Outputs:  the report on stdout, optionally `--markdown PATH` to write it.
Security: read-only over repository-local files; no network; standard library.
Usage:    python3 -I scripts/unx-qa02-evaluate.py [--markdown PATH]
Dependencies: none beyond Python 3.9+.
"""
import argparse
import json
import pathlib
import re
import sys
from bisect import insort  # noqa: F401  (kept for parity with earlier drafts)

ROOT = pathlib.Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests" / "fixtures" / "unx-headers"
RULES = ROOT / "registry" / "unx-rules-v1.json"

MAX_SCANNED = 200_000

# ----------------------------------------------------------------------------
# Facts, exactly what `rule_pack_v1.rs::load` builds from a fixture.
# ----------------------------------------------------------------------------


def load_facts(path: pathlib.Path) -> dict:
    d = json.loads(path.read_text(encoding="utf-8"))
    metadata = {
        k: (v if isinstance(v, str) else json.dumps(v))
        for k, v in (d.get("metadata") or {}).items()
    }
    tensors = {
        name: {"dtype": spec[0], "shape": [int(x) for x in spec[1]]}
        for name, spec in d.get("tensors", {}).items()
    }
    return {
        "id": d.get("source", {}).get("id", path.stem),
        "format": d.get("format"),
        "metadata": metadata,
        "tensors": tensors,
        # BTreeMap iteration order: the engine scans names in sorted order.
        "_names": sorted(tensors),
    }


def get(f, k):
    return f["tensors"].get(k)


def shape_of(f, k, rank):
    t = get(f, k)
    return t["shape"] if t is not None and len(t["shape"]) == rank else None


def names(f):
    return f["_names"][:MAX_SCANNED]


def find_suffix(f, suffix):
    """First key that is `suffix` or ends in `.suffix`; returns (prefix, key)."""
    for k in names(f):
        if k == suffix:
            return "", k
        if k.endswith(suffix):
            p = k[: -len(suffix)]
            if p.endswith("."):
                return p, k
    return None


def any_prefix(f, prefix):
    return any(k.startswith(prefix) for k in names(f))


def any_contains(f, needle):
    return any(needle in k for k in names(f))


def layer_count(f, prefix):
    seen = set()
    for k in names(f):
        if not k.startswith(prefix):
            if k > prefix:
                break
            continue
        rest = k[len(prefix):]
        head = rest.split(".", 1)[0]
        if head.isdigit():
            seen.add(int(head))
        if len(seen) >= 10_000:
            break
    return len(seen) if seen else None


def agreed_dim(f, suffix, rank, axis):
    v = None
    for k in names(f):
        if k.endswith(suffix):
            t = f["tensors"][k]
            if len(t["shape"]) != rank:
                return None
            d = t["shape"][axis]
            if v is None:
                v = d
            elif v != d:
                # SECURITY: disagreeing layers give no measurement (fail closed).
                return None
    return v


# ----------------------------------------------------------------------------
# The structural fingerprints (`fingerprint.rs`), in evaluation order.
# ----------------------------------------------------------------------------

GGUF_ENCODERS = ["bert", "nomic-bert", "jina-bert-v2", "t5encoder", "xlm-roberta"]


class Hit:
    def __init__(self, hid, family, confidence):
        self.id = hid
        self.family = family
        self.roles = []
        self.tasks = []
        self.features = []
        self.arch = None
        self.base = None
        self.confidence = confidence

    def role(self, r):
        self.roles.append(r)
        return self

    def task(self, t):
        self.tasks.append(t)
        return self

    def set_arch(self, a):
        self.arch = f"arch:{a}"
        return self

    def feature(self, x):
        self.features.append(x)
        return self


def gguf_decoder(f):
    emb = shape_of(f, "token_embd.weight", 2)
    if emb is None:
        return None
    if shape_of(f, "blk.0.attn_q.weight", 2) is None:
        return None
    arch = f["metadata"].get("general.architecture")
    # SECURITY: encoders share these names; require a head or a decoder arch.
    if arch is not None and arch in GGUF_ENCODERS:
        return None
    head = "output.weight" in f["tensors"]
    if not head and arch is None:
        return None
    h = Hit("text.decoder.gguf", "text", 0.95).role("llm").task("text-generation")
    if head:
        pass  # saw output head
    if arch is not None:
        a = arch.lower()
        if all(c.isalnum() or c in "-_." for c in a):
            h = h.set_arch(a)
    return h


def transformers_decoder(f):
    emb = shape_of(f, "model.embed_tokens.weight", 2)
    if emb is None:
        return None
    if shape_of(f, "model.layers.0.self_attn.q_proj.weight", 2) is None:
        return None
    if shape_of(f, "lm_head.weight", 2) is None:
        return None
    return Hit("text.decoder.transformers", "text", 0.95).role("llm").task("text-generation")


def mamba(f):
    ps = find_suffix(f, "layers.0.mixer.A_log")
    if ps is None:
        return None
    p, _ = ps
    for part in ["in_proj.weight", "conv1d.weight", "dt_proj.weight", "x_proj.weight"]:
        if get(f, f"{p}layers.0.mixer.{part}") is None:
            return None
    return Hit("text.ssm.mamba", "text", 0.9).role("llm").task("text-generation").set_arch("mamba")


def encoder(f):
    ps = find_suffix(f, "encoder.layer.0.attention.self.query.weight")
    if ps is None:
        return None
    p, _ = ps
    emb = shape_of(f, f"{p}embeddings.word_embeddings.weight", 2)
    if emb is None:
        return None
    classifier = shape_of(f, "classifier.out_proj.weight", 2) or shape_of(f, "classifier.weight", 2)
    if classifier is not None:
        if classifier[0] == 1:
            return (
                Hit("text.encoder.reranker", "text", 0.8)
                .role("reranker")
                .task("text-ranking")
                .task("text-classification")
                .feature("rerank")
            )
        return (
            Hit("text.encoder.classifier", "text", 0.8)
            .role("classifier")
            .task("text-classification")
        )
    if any_prefix(f, "cls.predictions."):
        return Hit("text.encoder.masked-lm", "text", 0.8).task("fill-mask")
    # No head: an encoder used for embeddings (lower confidence).
    return (
        Hit("text.encoder.embedder", "text", 0.6)
        .role("embedder")
        .task("feature-extraction")
        .task("sentence-similarity")
        .feature("embedding")
    )


def whisper(f):
    c1 = shape_of(f, "model.encoder.conv1.weight", 3)
    if c1 is None:
        return None
    if shape_of(f, "model.encoder.conv2.weight", 3) is None:
        return None
    emb = shape_of(f, "model.decoder.embed_tokens.weight", 2)
    if emb is None:
        return None
    h = Hit("speech.asr.whisper", "speech", 0.95).role("asr").task("automatic-speech-recognition").set_arch("whisper")
    # Page 04 section 5.4: 51864 is English-only; 51865 or more is multilingual.
    if emb[0] >= 51_865:
        h = h.feature("multilingual")
    return h


def clip(f):
    if shape_of(f, "vision_model.embeddings.patch_embedding.weight", 4) is None:
        return None
    if shape_of(f, "text_model.embeddings.token_embedding.weight", 2) is None:
        return None
    if shape_of(f, "visual_projection.weight", 2) is None:
        return None
    if get(f, "logit_scale") is None:
        return None
    return (
        Hit("vision.clip.contrastive", "vision", 0.95)
        .role("vision-encoder")
        .role("text-encoder")
        .task("zero-shot-image-classification")
        .set_arch("clip")
    )


def clip_text(f):
    ps = find_suffix(f, "text_model.embeddings.token_embedding.weight")
    if ps is None:
        return None
    p, k = ps
    if shape_of(f, k, 2) is None:
        return None
    if get(f, f"{p}text_model.encoder.layers.0.self_attn.q_proj.weight") is None:
        return None
    # A full CLIP model is the contrastive fingerprint, not a bare text encoder.
    if any_prefix(f, f"{p}vision_model."):
        return None
    return Hit("text.encoder.clip-text", "image", 0.9).role("text-encoder").set_arch("clip")


def base_from_cross_attention(w):
    # Page 04 section 5.3: the cross-attention width names the text encoder.
    return {768: "base:sd1.5", 1024: "base:sd2.1", 2048: "base:sdxl"}.get(w)


def unet(f):
    conv_in = shape_of(f, "conv_in.weight", 4)
    if conv_in is not None:
        # A ControlNet also has conv_in and down blocks, but no up blocks.
        if not any_prefix(f, "up_blocks.") or any_prefix(f, "controlnet_cond_embedding."):
            return None
    else:
        conv_in = shape_of(f, "model.diffusion_model.input_blocks.0.0.weight", 4)
        if conv_in is None:
            return None
        if not any_prefix(f, "model.diffusion_model.output_blocks."):
            return None
    if not any_contains(f, "attn2.to_k.weight"):
        return None
    xattn = agreed_dim(f, "attn2.to_k.weight", 2, 1)
    h = Hit("image.denoiser.unet", "image", 0.95).role("denoiser-unet").task("text-to-image").set_arch("unet-ldm")
    if xattn is not None:
        h.base = base_from_cross_attention(xattn)
    if conv_in[1] == 9:
        h = h.feature("inpaint-native")
    return h


def vae(f):
    ps = find_suffix(f, "decoder.conv_in.weight")
    if ps is None:
        return None
    p, k = ps
    if p not in ("", "first_stage_model.", "vae."):
        return None
    if shape_of(f, k, 4) is None:
        return None
    if shape_of(f, f"{p}encoder.conv_in.weight", 4) is None:
        return None
    return Hit("image.vae", "image", 0.9).role("vae")


def controlnet(f):
    hint = shape_of(f, "controlnet_cond_embedding.conv_in.weight", 4)
    if hint is not None:
        if get(f, "controlnet_down_blocks.0.weight") is None:
            return None
    else:
        ps = find_suffix(f, "input_hint_block.0.weight")
        if ps is None:
            return None
        p, k = ps
        if get(f, f"{p}zero_convs.0.0.weight") is None:
            return None
        hint = shape_of(f, k, 4)
        if hint is None:
            return None
    h = Hit("image.controlnet", "image", 0.9).role("controlnet")
    xattn = agreed_dim(f, "attn2.to_k.weight", 2, 1)
    if xattn is not None:
        h.base = base_from_cross_attention(xattn)
    return h


def lora(f):
    layouts = [
        (".lora_down.weight", ".lora_up.weight", "kohya"),
        (".lora_A.weight", ".lora_B.weight", "PEFT"),
        (".lora.down.weight", ".lora.up.weight", "Diffusers"),
    ]
    for down, up, _name in layouts:
        key = next((k for k in names(f) if k.endswith(down)), None)
        if key is None:
            continue
        pair = key[: -len(down)] + up
        if get(f, pair) is None:
            return None
        return Hit("adapter.lora", "adapter", 0.9).role("lora")
    return None


def textual_inversion(f):
    if not f["tensors"] or len(f["tensors"]) > 2:
        return None
    width = None
    for k in names(f):
        t = f["tensors"][k]
        if "lora_" in k or "hada_" in k or "lokr_" in k:
            return None
        if len(t["shape"]) > 2:
            return None
        if t["shape"]:
            r = t["shape"][0]
            if r > 128:
                return None
            if len(t["shape"]) == 2:
                w = t["shape"][1]
                if w == 0 or w > 4096:
                    return None
                if width is None:
                    width = w
                elif width != w:
                    return None
    if width is None:
        return None
    return Hit("image.textual-inversion", "image", 0.8).role("textual-inversion")


def upscaler(f):
    groups = set()
    rdb_keys = 0
    for k in names(f):
        if k.startswith("upconv") and k.endswith(".weight"):
            continue
        if not (k.startswith("model.") or k.startswith("RRDB_trunk.")):
            continue
        idx = k.find(".RDB")
        if idx != -1 and ".conv" in k[idx:] and k.endswith(".weight"):
            groups.add(k[:idx])
            rdb_keys += 1
    if len(groups) < 4 or rdb_keys < 12:
        return None
    return Hit("image.upscaler", "image", 0.85).role("upscaler")


def _layer_count(f, prefix):
    """Mirror of fingerprint.rs layer_count: distinct numeric indices right after `prefix`."""
    seen = set()
    for k in f["tensors"]:
        if k.startswith(prefix):
            n = k[len(prefix):].split(".", 1)[0]
            if n.isdigit():
                seen.add(int(n))
    return len(seen) or None


def vocoder(f):
    """Mirror of fingerprint.rs vocoder (HiFi-GAN-style conv_pre/ups/resblocks/conv_post)."""
    for p in ("", "vocoder.", "vocoder.vocoder."):
        pre = shape_of(f, f"{p}conv_pre.weight", 3)
        if pre is None or shape_of(f, f"{p}conv_post.weight", 3) is None:
            continue
        if _layer_count(f, f"{p}ups.") is None or _layer_count(f, f"{p}resblocks.") is None:
            continue
        if pre[1] > 1024:
            continue
        return Hit("speech.vocoder", "speech", 0.85).role("vocoder")
    return None


def audio_codec(f):
    """Mirror of fingerprint.rs audio_codec (encoder + RVQ codebooks + decoder)."""
    ks = list(f["tensors"])
    pre = lambda x: any(k.startswith(x) for k in ks)  # noqa: E731
    qp = ("quantizer.layers.", "quantizer.vq.layers.", "quantizer.quantizers.", "quantizer.codebook")
    if not ((pre("encoder.model.") or pre("encoder.block.")) and (pre("decoder.model.") or pre("decoder.block."))
            and any(pre(q) for q in qp)):
        return None
    books = [k for k in ks if k.startswith(qp) and (k.endswith(".embed") or k.endswith(".weight"))
             and len(f["tensors"][k]["shape"]) == 2]
    if not books:
        return None
    return Hit("speech.audio-codec", "speech", 0.85).role("audio-codec")


def fingerprint(f):
    hits = [h for h in (fn(f) for fn in (gguf_decoder, transformers_decoder, mamba, encoder, whisper, clip, clip_text, unet, vae, controlnet, lora, textual_inversion, upscaler, vocoder, audio_codec)) if h is not None]
    has = lambda hid: any(h.id == hid for h in hits)  # noqa: E731
    if has("image.denoiser.unet") and (has("image.vae") or has("text.encoder.clip-text")):
        hits.append(Hit("bundle.checkpoint", "image", 0.9).role("checkpoint-bundle"))
    return hits


# ----------------------------------------------------------------------------
# Rule pack application (`rules.rs` `apply` / `match_rule`).
# ----------------------------------------------------------------------------


def cond_met(when, f):
    fmt = f.get("format")
    if when.get("format") and fmt not in when["format"]:
        return False
    have = f["tensors"]
    nm = names(f)
    for key in when.get("key_exists", []):
        if key not in have:
            return False
    for pattern in when.get("key_matches", []):
        rx = re.compile(pattern)
        if not any(rx.search(k) for k in nm):
            return False
    for sa in when.get("shape_at", []):
        t = have.get(sa["key"])
        if t is None or len(t["shape"]) <= sa["axis"] or t["shape"][sa["axis"]] != sa["equals"]:
            return False
    for rk in when.get("rank", []):
        t = have.get(rk["key"])
        if t is None or len(t["shape"]) != rk["equals"]:
            return False
    for dt in when.get("dtype", []):
        t = have.get(dt["key"])
        if t is None or t["dtype"] != dt["equals"]:
            return False
    for c in when.get("count", []):
        rx = re.compile(c["pattern"]) if c.get("pattern") else None
        hits = sum(1 for k in nm if rx is None or rx.search(k))
        op, value = c["op"], c["value"]
        if op == "==" and hits != value:
            return False
        if op == ">=" and hits < value:
            return False
        if op == "<=" and hits > value:
            return False
    meta = f["metadata"]
    for me in when.get("metadata_equals", []):
        if meta.get(me["key"]) != me["equals"]:
            return False
    return True


def apply_rules(pack, f):
    hits = []
    for rule in pack["rules"]:
        if cond_met(rule["when"], f):
            hits.append(
                {
                    "rule_id": rule["id"],
                    "family": rule["family"],
                    "confidence": rule.get("confidence", 1.0),
                    "emit": [(e["layer"], e["value"]) for e in rule.get("emit", [])],
                }
            )
    return hits


# ----------------------------------------------------------------------------
# Fingerprints as rule hits (`as_rule_outcome`), combine, task modalities.
# ----------------------------------------------------------------------------


def as_rule_outcome(fp_hits):
    hits = []
    for h in fp_hits:
        emit = [("role", r) for r in h.roles]
        emit += [("task", t) for t in h.tasks]
        emit += [("feature", x) for x in h.features]
        if h.arch:
            emit.append(("arch", h.arch))
        if h.base:
            emit.append(("base", h.base))
        hits.append(
            {
                "rule_id": f"fp.{h.id}",
                "family": h.family,
                "confidence": h.confidence,
                "emit": emit,
            }
        )
    return hits


def combine(hit_lists):
    hits, seen = [], set()
    for lst in hit_lists:
        for h in lst:
            if h["rule_id"] not in seen:
                seen.add(h["rule_id"])
                hits.append(h)
    return hits


# tagger.rs `TASK_MODALITIES`: the "in to out" column of page 03 section 4.1.
TASK_MODALITIES = [
    ("text-generation", ["text"], ["text"]),
    ("fill-mask", ["text"], ["text"]),
    ("feature-extraction", ["text"], ["vector"]),
    ("sentence-similarity", ["text"], ["score"]),
    ("text-ranking", ["text"], ["score"]),
    ("text-classification", ["text"], ["labels"]),
    ("automatic-speech-recognition", ["audio"], ["text"]),
    ("text-to-speech", ["text"], ["audio"]),
    ("zero-shot-image-classification", ["image", "text"], ["labels"]),
    ("image-feature-extraction", ["image"], ["vector"]),
    ("image-text-to-text", ["image", "text"], ["text"]),
    ("text-to-image", ["text"], ["image"]),
    ("image-to-image", ["image"], ["image"]),
    ("mask-generation", ["image"], ["mask"]),
    ("depth-estimation", ["image"], ["depth"]),
    ("text-to-video", ["text"], ["video"]),
]


def add_task_modalities(hits):
    for h in hits:
        tasks = [v for (layer, v) in h["emit"] if layer == "task"]
        for t in tasks:
            entry = next((e for e in TASK_MODALITIES if e[0] == t), None)
            if entry is None:
                continue
            for layer, mods in (("modality-in", entry[1]), ("modality-out", entry[2])):
                for m in mods:
                    if (layer, m) not in h["emit"]:
                        h["emit"].append((layer, m))
    return hits


def tag(facts, pack):
    fp = as_rule_outcome(fingerprint(facts))
    rules = apply_rules(pack, facts)
    hits = combine([fp, rules])
    add_task_modalities(hits)
    # Polyglot check, exactly `combine`: unrelated rule families (excluding
    # adapters, which sit beside the family they belong to) firing together.
    families = {h["family"] for h in hits if h["family"] != "adapter"}
    polyglot = len(families) >= 2
    layers = {}
    for h in hits:
        for layer, value in h["emit"]:
            layers.setdefault(layer, set()).add(value)
    return layers, hits, polyglot


# ----------------------------------------------------------------------------
# The hand-checked expectations, verbatim from tests/rule_pack_v1.rs
# (`e(id, family, hub_task, roles, modality_in, modality_out, base)`).
# ----------------------------------------------------------------------------

EXPECT = [
    ("tinyllama-1.1b-chat", "text", "text-generation", ["llm"], ["text"], ["text"], None),
    ("qwen2.5-0.5b-instruct-q2_k", "text", "text-generation", ["llm"], ["text"], ["text"], None),
    ("all-minilm-l6-v2", "text", "sentence-similarity", ["embedder"], ["text"], ["score", "vector"], None),
    ("bge-reranker-base", "text", "text-classification", ["reranker"], ["text"], ["labels", "score"], None),
    ("whisper-tiny", "speech", "automatic-speech-recognition", ["asr"], ["audio"], ["text"], None),
    ("clip-vit-large-patch14", "vision", "zero-shot-image-classification", ["text-encoder", "vision-encoder"], ["image", "text"], ["labels", "vector"], None),
    ("sd15-unet", "image", None, ["denoiser-unet"], ["text"], ["image"], "base:sd1.5"),
    ("sd15-vae", "image", None, ["vae"], [], [], None),
    ("sd15-text-encoder", "image", None, ["text-encoder"], [], [], None),
    ("sd15-single-file", "image", "text-to-image", ["checkpoint-bundle", "denoiser-unet", "text-encoder", "vae"], ["text"], ["image"], "base:sd1.5"),
    ("sdxl-lightning-4step-unet", "image", None, ["denoiser-unet"], ["text"], ["image"], "base:sdxl"),
    ("sdxl-lightning-4step-lora", "adapter", None, ["lora"], [], [], "base:sdxl"),
    ("peft-tiny-bert-lora", "adapter", None, ["lora"], [], [], None),
    ("controlnet-sd15-canny", "image", None, ["controlnet"], [], [], "base:sd1.5"),
    ("mamba-130m", "text", "text-generation", ["llm"], ["text"], ["text"], None),
    ("bert-base-uncased", "text", "fill-mask", [], ["text"], ["text"], None),
    ("sam-vit-base", "vision", "mask-generation", ["segmenter"], ["image"], ["mask"], None),
    ("llava-interleave-qwen-0.5b", "vision", "image-text-to-text", ["llm", "mm-projector", "vision-encoder"], ["image", "text"], ["text"], None),
    ("qwen1.5-moe-a2.7b-shard1", "text", "text-generation", ["llm"], ["text"], ["text"], None),
    ("mixtral-tiny", "text", "text-generation", ["llm"], ["text"], ["text"], None),
    ("wan2.1-t2v-1.3b", "video", "text-to-video", ["denoiser-dit"], ["text"], ["video"], None),
    ("ip-adapter-sd15", "adapter", None, ["ip-adapter"], ["image"], [], "base:sd1.5"),
    ("animatediff-motion-v1-5-2", "adapter", None, ["motion-module"], [], ["video"], None),
    ("depth-anything-v2-small-hf", "vision", "depth-estimation", ["depth-estimator"], ["image"], ["depth"], None),
    ("flux1-schnell-q2_k-gguf", "image", "text-to-image", ["denoiser-dit"], ["text"], ["image"], None),
    ("smolvlm-256m-mmproj-gguf", "vision", None, ["mm-projector", "vision-encoder"], ["image"], [], None),
    ("t5-v1_1-xxl-encoder-gguf", "image", None, ["text-encoder"], ["text"], [], None),
    ("sd3.5-medium-bundle", "image", None, ["checkpoint-bundle", "denoiser-dit", "text-encoder", "vae"], ["text"], ["image"], None),
    ("textual-inversion-embedding", "adapter", None, ["textual-inversion"], [], [], None),
    ("upscaler-esrgan-legacy", "image", None, ["upscaler"], [], [], None),
    # UNX-DET-03 2026-12-08: real-file fixtures for the speech families.
    ("vocoder-bigvgan-ups", "speech", None, ["vocoder"], [], [], None),
    ("audio-codec-dac-16khz", "speech", None, ["audio-codec"], [], [], None),
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--markdown", metavar="PATH", help="write the report body as Markdown")
    args = parser.parse_args()

    pack = json.loads(RULES.read_text(encoding="utf-8"))
    paths = sorted(p for p in FIXTURES.glob("*.json") if p.name != "SOURCES.json")
    facts_by_id = {load_facts(p)["id"]: load_facts(p) for p in paths}

    # The corpus manifest and the expectation table must name the same files.
    manifest = json.loads((FIXTURES / "SOURCES.json").read_text(encoding="utf-8"))
    manifest_ids = {s["id"] for s in manifest["sources"]}
    expect_ids = {x[0] for x in EXPECT}
    if manifest_ids != expect_ids:
        print("FAIL: SOURCES.json and the expectation table disagree:")
        print(f"  only in SOURCES.json: {sorted(manifest_ids - expect_ids)}")
        print(f"  only in expectations: {sorted(expect_ids - manifest_ids)}")
        return 1
    if manifest_ids != set(facts_by_id):
        print(f"FAIL: fixture files missing or extra: {set(facts_by_id) ^ manifest_ids}")
        return 1

    task_ok = task_n = 0
    role_ok = mod_ok = base_ok = base_n = 0
    confident_wrong_base = []
    misses = []
    unknown = {}
    detail = []
    for (fid, family, hub_task, roles, m_in, m_out, base) in EXPECT:
        layers, hits, polyglot = tag(facts_by_id[fid], pack)
        u = unknown.setdefault(family, [0, 0])
        u[1] += 1
        if polyglot:
            misses.append(f"{fid}: flagged as polyglot")
        tasks = layers.get("task", set())
        if not tasks:
            u[0] += 1
        got_roles = layers.get("role", set())
        got_mi = layers.get("modality-in", set())
        got_mo = layers.get("modality-out", set())
        if hub_task is not None:
            task_n += 1
            if hub_task in tasks:
                task_ok += 1
            else:
                misses.append(f"{fid}: task {hub_task} not in {sorted(tasks)}")
        if got_roles == set(roles):
            role_ok += 1
        else:
            misses.append(f"{fid}: roles {sorted(got_roles)} want {sorted(roles)}")
        if got_mi == set(m_in) and got_mo == set(m_out):
            mod_ok += 1
        else:
            misses.append(f"{fid}: modality {sorted(got_mi)} -> {sorted(got_mo)} want {sorted(m_in)} -> {sorted(m_out)}")
        got_base = {v if v.startswith("base:") else f"base:{v}" for v in layers.get("base", set())}
        if base is not None:
            base_n += 1
            if len(got_base) == 1 and base in got_base:
                base_ok += 1
            elif got_base:
                confident_wrong_base.append(f"{fid}: {sorted(got_base)}")
            else:
                misses.append(f"{fid}: base unknown, want {base}")
        # SECURITY: a base the structure cannot decide must stay unknown.
        elif got_base:
            confident_wrong_base.append(f"{fid}: {sorted(got_base)} where none is decidable")
        detail.append((fid, family, len(hits), {k: sorted(v) for k, v in sorted(layers.items())}))

    n = len(EXPECT)

    def pct(a, b):
        return 100.0 if b == 0 else 100.0 * a / b

    lines = []
    lines.append("# Tagger accuracy on the pinned corpus (page 04 section 12, `UNX-QA-02`)")
    lines.append("")
    lines.append(
        "Report date 2026-11-26. This is the static cross-check of "
        "`crates/nexus-detect/tests/rule_pack_v1.rs`, the authoritative in-engine "
        "measurement that CI runs. The script mirrors the engine's decision path "
        "(fingerprints, rule pack `registry/unx-rules-v1.json`, combine, per-task "
        "modalities) and compares against the same hand-checked expectations, so its "
        "numbers predict CI's. See the script header for the evidence-level statement."
    )
    lines.append("")
    lines.append(f"- Corpus: **{n}** real header fixtures (`tests/fixtures/unx-headers/`, pinned by `UNX-QA-01`)")
    lines.append(f"- Task agreement with the Hub `pipeline_tag`: **{task_ok}/{task_n} = {pct(task_ok, task_n):.1f} %** (target 97 %) — {'MEETS' if pct(task_ok, task_n) >= 97.0 else 'MISSES'}")
    lines.append(f"- Role (exact set per fixture): **{role_ok}/{n} = {pct(role_ok, n):.1f} %** (target 98 %) — {'MEETS' if pct(role_ok, n) >= 98.0 else 'MISSES'}")
    lines.append(f"- Modality (exact set per fixture): **{mod_ok}/{n} = {pct(mod_ok, n):.1f} %** (target 99 %) — {'MEETS' if pct(mod_ok, n) >= 99.0 else 'MISSES'}")
    lines.append(f"- Compatibility group: **{base_ok}/{base_n} = {pct(base_ok, base_n):.1f} %** (target 95 %), confident wrong answers: **{len(confident_wrong_base)}** (must be 0) — {'MEETS' if pct(base_ok, base_n) >= 95.0 and not confident_wrong_base else 'MISSES'}")
    for family in sorted(unknown):
        u, t = unknown[family]
        lines.append(f"- Unknown task rate, family `{family}`: {u}/{t}")
    if misses:
        lines.append("")
        lines.append("## Misses (stated plainly)")
        for m in misses:
            lines.append(f"- {m}")
    lines.append("")
    lines.append("## Tag layers emitted per fixture")
    lines.append("")
    lines.append("| Fixture | Family | Hits | Layers |")
    lines.append("|---|---|---|---|")
    for fid, family, nhits, layers in detail:
        shown = "; ".join(f"{k}: {', '.join(v)}" for k, v in layers.items()) or "-"
        lines.append(f"| `{fid}` | {family} | {nhits} | {shown} |")
    lines.append("")
    lines.append("## What this report is, and is not")
    lines.append("")
    lines.append(
        "- It measures the shipped decision logic over the pinned corpus: structural "
        "fingerprints plus the reviewed rule pack, the same inputs the engine uses at scan time."
    )
    lines.append(
        "- It is a tuning-corpus measurement: the pack was reviewed against these fixtures, "
        "so the numbers are not a blind benchmark. The corpus stays pinned by digest "
        "(`SOURCES.json`), and new fixtures enter it through review, not by being fitted to the rules."
    )
    lines.append(
        "- The verdicts are the test's own: `rule_pack_v1.rs` asserts these targets in CI; "
        "this script lets the same measurement run without a Rust toolchain."
    )
    out = "\n".join(lines) + "\n"
    print(out)
    if args.markdown:
        pathlib.Path(args.markdown).write_text(out + "\n", encoding="utf-8")
        print(f"report body written to {args.markdown}")

    # The script's exit code reflects the run, not the verdicts: a miss is a
    # finding to be stated, not a failure of the script.
    return 0


if __name__ == "__main__":
    sys.exit(main())
