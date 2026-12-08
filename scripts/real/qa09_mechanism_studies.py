#!/usr/bin/env python3
"""scripts/real/qa09_mechanism_studies.py -- the eight measured (M) cells of the mechanism matrix (UNX-QA-09; TEST TOOLING).

Purpose: page 05 section 11 marks eight cells "M: plausible, must be measured before it is offered". This tool
  measures each one on real published weights and states a verdict by a rule fixed in advance (below), so the
  registry can link a study RESULT instead of "study pending":

  Study 1 - copy-on-write adapter ring (cells: encoders, diffusion transformers, convolutional denoisers, speech
    recognisers). Two LoRA adapters (rank 8, every nn.Linear of the network, seeded) are applied as an OVERLAY
    (y = W x + b + s * B(A x)) while the base weights stay shared and untouched, and compared with a merged copy
    (W' = W + s * B A). Measured: overlay vs merged output difference, base unchanged after swaps (SHA-256 of all
    base tensors before/after), swap A -> B -> none returning the base output bit for bit, swap time vs merge time,
    extra memory (adapter bytes vs a full copy), forward overhead of the overlay.
    Verdict "applies" when: rel. difference <= 1e-4, base digest unchanged, none-swap returns the base output
    exactly, and adapter bytes <= 10 % of the base.
  Study 2 - cell-major tiling of the feed-forward block (cells: encoders, diffusion transformers, speech
    recognisers). Every FFN is computed as 8 independent cells (the up projection split by output rows, the down
    projection by input columns; the activation is element-wise so cells never mix) and the whole network output
    is compared with the untiled network. Verdict "applies" when rel. difference <= 1e-5 for every model.
  Study 3 - Matryoshka fractional cells (cell: embedders trained for truncation). STS-B test Spearman correlation
    of cosine similarity at 768/512/256/128/64 dimensions for an embedder trained with Matryoshka loss
    (snowflake-arctic-embed-m-v1.5) and the same architecture without it (snowflake-arctic-embed-m).
    Verdict "applies for embedders trained for truncation" when the trained model keeps >= 95 % of its full
    score at 256 dims and loses less than the untrained one at 128 and 64 dims.

Inputs: --models (folder with all-minilm-l6-v2, whisper-tiny, study/pixart-256, study/arctic-m(-v1.5), study/stsb),
  --sd-unet (an SD 2.1 diffusers `unet` folder), --out NEW.json.
Outputs: JSON report (per study, per model: numbers + verdict), printed and written to --out.
Security: local files only (HF offline, no remote code: `trust_remote_code` never set), safetensors weights only,
  seeded randomness, no network. Report names folders by basename only (CWE-200).
Dependencies: torch, transformers, diffusers, scipy, pyarrow from the reference venv (versions in the report).
"""
import argparse
import copy
import hashlib
import json
import os
import time

os.environ["HF_HUB_OFFLINE"] = "1"  # SECURITY: no network from a test tool.
os.environ["TRANSFORMERS_OFFLINE"] = "1"

import torch  # noqa: E402
import torch.nn as nn  # noqa: E402

torch.set_grad_enabled(False)
torch.manual_seed(0)


# ----------------------------------------------------------------------------- helpers
def base_digest(model):
    """SHA-256 over every parameter and buffer (name + bytes): proves the base was not written."""
    h = hashlib.sha256()
    for n, t in sorted(model.state_dict().items()):
        h.update(n.encode())
        h.update(t.detach().contiguous().cpu().numpy().tobytes())
    return h.hexdigest()


def nbytes(model):
    return sum(p.numel() * p.element_size() for p in model.parameters())


def rel_diff(a, b):
    return float((a - b).abs().max() / (b.abs().max() + 1e-12))


def timed(fn, reps=3):
    fn()  # warm-up
    t0 = time.perf_counter()
    for _ in range(reps):
        out = fn()
    return out, (time.perf_counter() - t0) / reps


def tied_ptrs(model):
    """Data pointers of embedding tables: a Linear that shares one (a tied output head) is left out of the
    adapters, because merging into it would also change the embedding the overlay never touches."""
    return {m.weight.data_ptr() for m in model.modules() if isinstance(m, nn.Embedding)}


def linears(model):
    tied = tied_ptrs(model)
    return [(n, m) for n, m in model.named_modules()
            if isinstance(m, nn.Linear) and m.weight.data_ptr() not in tied]


def tied_linears(model):
    tied = tied_ptrs(model)
    return [n for n, m in model.named_modules() if isinstance(m, nn.Linear) and m.weight.data_ptr() in tied]


def make_adapter(model, seed, rank=8, rel=0.02):
    """Seeded LoRA (A, B) for every nn.Linear, scaled so ||s B A|| is ~rel of ||W|| (a realistic adapter size)."""
    g = torch.Generator().manual_seed(seed)
    ad = {}
    for n, m in linears(model):
        o, i = m.weight.shape
        r = min(rank, o, i)
        a = torch.randn(r, i, generator=g) / i ** 0.5
        b = torch.randn(o, r, generator=g) / r ** 0.5
        s = rel * float(m.weight.norm()) / float((b @ a).norm() + 1e-12)
        ad[n] = (a, b, s)
    return ad


class Ring:
    """The copy-on-write adapter ring: hooks add s*B(Ax) to each Linear's output; the base is never written."""

    def __init__(self, model):
        self.active = None
        self.handles = []
        for n, m in linears(model):
            self.handles.append(m.register_forward_hook(self._hook(n)))

    def _hook(self, name):
        def h(mod, inp, out):
            if self.active is None or name not in self.active:
                return out
            a, b, s = self.active[name]
            x = inp[0]
            return out + s * ((x @ a.t()) @ b.t())
        return h

    def select(self, adapter):
        self.active = adapter  # a pointer swap: no tensor is copied

    def close(self):
        for h in self.handles:
            h.remove()


def merged_copy(model, adapter):
    m2 = copy.deepcopy(model)
    mods = dict(m2.named_modules())
    for n, (a, b, s) in adapter.items():
        mods[n].weight += s * (b @ a)
    return m2


def study_ring(name, model, run):
    """run(model) -> output tensor. Returns the measured ring study for one model."""
    d0 = base_digest(model)
    base_out, t_base = timed(lambda: run(model))
    ad1, ad2 = make_adapter(model, 1), make_adapter(model, 2)
    ring = Ring(model)
    t0 = time.perf_counter()
    ring.select(ad1)
    t_swap = time.perf_counter() - t0
    o1, t_overlay = timed(lambda: run(model))
    ring.select(ad2)
    o2 = run(model)
    ring.select(None)
    back = run(model)
    ring.close()
    d1 = base_digest(model)
    t0 = time.perf_counter()
    m1 = merged_copy(model, ad1)
    t_merge = time.perf_counter() - t0
    r1 = run(m1)
    del m1
    m2 = merged_copy(model, ad2)
    r2 = run(m2)
    del m2
    adapter_bytes = sum((a.numel() + b.numel()) * 4 for a, b, _ in ad1.values())
    res = {
        "model": name,
        "linear_layers": len(ad1),
        "tied_head_linears_skipped": tied_linears(model),
        "overlay_vs_merged_rel_diff": max(rel_diff(o1, r1), rel_diff(o2, r2)),
        "adapter_changes_output_rel": rel_diff(o1, base_out),
        "base_digest_unchanged": d0 == d1,
        "none_swap_returns_base_exactly": bool(torch.equal(back, base_out)),
        "swap_seconds": t_swap,
        "merge_copy_seconds": t_merge,
        "adapter_bytes": adapter_bytes,
        "base_bytes": nbytes(model),
        "adapter_share_of_base": adapter_bytes / nbytes(model),
        "forward_seconds_base": t_base,
        "forward_seconds_overlay": t_overlay,
        "overlay_overhead": t_overlay / t_base - 1.0,
    }
    res["verdict"] = "applies" if (res["overlay_vs_merged_rel_diff"] <= 1e-4 and res["base_digest_unchanged"]
                                   and res["none_swap_returns_base_exactly"]
                                   and res["adapter_share_of_base"] <= 0.10) else "does-not-apply"
    return res


class TiledUp(nn.Module):
    """Up projection computed cell by cell (rows split), concatenated - the cell-major layout's read pattern."""

    def __init__(self, lin, cells):
        super().__init__()
        self.lin, self.cells = lin, cells

    def forward(self, x):
        ws = torch.chunk(self.lin.weight, self.cells, 0)
        bs = torch.chunk(self.lin.bias, self.cells, 0) if self.lin.bias is not None else [None] * self.cells
        return torch.cat([nn.functional.linear(x, w, b) for w, b in zip(ws, bs)], -1)


class TiledDown(nn.Module):
    """Down projection as a sum of per-cell partial products (columns split)."""

    def __init__(self, lin, cells):
        super().__init__()
        self.lin, self.cells = lin, cells

    def forward(self, h):
        ws = torch.chunk(self.lin.weight, self.cells, 1)
        hs = torch.chunk(h, self.cells, -1)
        y = sum(nn.functional.linear(hc, w) for hc, w in zip(hs, ws))
        return y + self.lin.bias if self.lin.bias is not None else y


def tile_ffn(model, pairs, cells=8):
    """pairs: list of (parent module, up attr path, down attr path)."""
    n = 0
    for parent, up, down in pairs:
        for path, cls in ((up, TiledUp), (down, TiledDown)):
            obj = parent
            parts = path.split(".")
            for p in parts[:-1]:
                obj = getattr(obj, p) if not p.isdigit() else obj[int(p)]
            last = parts[-1]
            cur = obj[int(last)] if last.isdigit() else getattr(obj, last)
            new = cls(cur, cells)
            if last.isdigit():
                obj[int(last)] = new
            else:
                setattr(obj, last, new)
        n += 1
    return n


def study_tiles(name, model, run, pairs_fn):
    base_out, t_base = timed(lambda: run(model))
    m2 = copy.deepcopy(model)
    blocks = tile_ffn(m2, pairs_fn(m2))
    out, t_tiled = timed(lambda: run(m2))
    res = {"model": name, "ffn_blocks_tiled": blocks, "cells_per_block": 8,
           "tiled_vs_untiled_rel_diff": rel_diff(out, base_out),
           "forward_seconds_untiled": t_base, "forward_seconds_tiled": t_tiled,
           "tiled_overhead": t_tiled / t_base - 1.0}
    res["verdict"] = "applies" if res["tiled_vs_untiled_rel_diff"] <= 1e-5 and blocks > 0 else "does-not-apply"
    return res


# ----------------------------------------------------------------------------- models
def load_encoder(models):
    from transformers import AutoModel, AutoTokenizer
    d = os.path.join(models, "all-minilm-l6-v2")
    m = AutoModel.from_pretrained(d, local_files_only=True).eval()
    t = AutoTokenizer.from_pretrained(d, local_files_only=True)
    enc = t(["The quick brown fox jumps over the lazy dog.", "A short second sentence."], return_tensors="pt", padding=True)
    run = lambda mm: mm(**enc).last_hidden_state  # noqa: E731
    pairs = lambda mm: [(layer, "intermediate.dense", "output.dense") for layer in mm.encoder.layer]  # noqa: E731
    return m, run, pairs


def load_whisper(models):
    from transformers import WhisperForConditionalGeneration
    d = os.path.join(models, "whisper-tiny")
    m = WhisperForConditionalGeneration.from_pretrained(d, local_files_only=True).eval()
    g = torch.Generator().manual_seed(3)
    feats = torch.randn(1, 80, 3000, generator=g) * 0.5
    dec = torch.tensor([[50258, 50259, 50359, 50363]])
    run = lambda mm: mm(input_features=feats, decoder_input_ids=dec).logits  # noqa: E731
    pairs = lambda mm: [(l, "fc1", "fc2") for l in list(mm.model.encoder.layers) + list(mm.model.decoder.layers)]  # noqa: E731
    return m, run, pairs


def load_pixart(models):
    from diffusers import PixArtTransformer2DModel
    d = os.path.join(models, "study", "pixart-256", "transformer")
    m = PixArtTransformer2DModel.from_pretrained(d, local_files_only=True, torch_dtype=torch.float32).eval()
    g = torch.Generator().manual_seed(4)
    lat = torch.randn(1, m.config.in_channels, 32, 32, generator=g)
    ctx = torch.randn(1, 16, m.config.caption_channels, generator=g) * 0.1
    ts = torch.tensor([500])
    run = lambda mm: mm(lat, encoder_hidden_states=ctx, timestep=ts,  # noqa: E731
                        added_cond_kwargs={"resolution": None, "aspect_ratio": None}).sample
    pairs = lambda mm: [(b.ff, "net.0.proj", "net.2") for b in mm.transformer_blocks]  # noqa: E731
    return m, run, pairs


def load_unet(path):
    from diffusers import UNet2DConditionModel
    variant = None if os.path.exists(os.path.join(path, "diffusion_pytorch_model.safetensors")) else "fp16"
    m = UNet2DConditionModel.from_pretrained(path, local_files_only=True, variant=variant,
                                             torch_dtype=torch.float32).eval()
    g = torch.Generator().manual_seed(5)
    lat = torch.randn(1, 4, 32, 32, generator=g)
    ctx = torch.randn(1, 77, m.config.cross_attention_dim, generator=g) * 0.5
    run = lambda mm: mm(lat, 500, encoder_hidden_states=ctx).sample  # noqa: E731
    return m, run


def matryoshka(models):
    """Study 3: STS-B Spearman per truncation dimension (CLS pooling, as the arctic models are used)."""
    import pyarrow.parquet as pq
    from scipy.stats import spearmanr
    from transformers import AutoModel, AutoTokenizer
    tb = pq.read_table(os.path.join(models, "study", "stsb", "data", "test-00000-of-00001.parquet")).to_pydict()
    s1, s2, gold = tb["sentence1"], tb["sentence2"], tb["score"]
    out = {"dataset": "sentence-transformers/stsb test", "pairs": len(gold)}
    dims = [768, 512, 256, 128, 64]
    for key in ("arctic-m-v1.5", "arctic-m"):
        d = os.path.join(models, "study", key)
        tok = AutoTokenizer.from_pretrained(d, local_files_only=True)
        mdl = AutoModel.from_pretrained(d, local_files_only=True, add_pooling_layer=False).eval()

        def emb(texts):
            vs = []
            for i in range(0, len(texts), 64):
                e = tok(texts[i:i + 64], return_tensors="pt", padding=True, truncation=True, max_length=128)
                vs.append(mdl(**e).last_hidden_state[:, 0])
            return torch.cat(vs)
        a, b = emb(s1), emb(s2)
        row = {}
        for k in dims:
            x = nn.functional.normalize(a[:, :k], dim=-1)
            y = nn.functional.normalize(b[:, :k], dim=-1)
            row[str(k)] = round(float(spearmanr((x * y).sum(-1).numpy(), gold).correlation), 4)
        out[key] = row
    t, u = out["arctic-m-v1.5"], out["arctic-m"]
    keep = lambda r, k: r[str(k)] / r["768"]  # noqa: E731
    out["retention_trained"] = {k: round(keep(t, k), 4) for k in dims}
    out["retention_untrained"] = {k: round(keep(u, k), 4) for k in dims}
    out["verdict"] = ("applies-for-embedders-trained-for-truncation"
                      if keep(t, 256) >= 0.95 and keep(t, 128) > keep(u, 128) and keep(t, 64) > keep(u, 64)
                      else "does-not-apply")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--models", required=True)
    ap.add_argument("--sd-unet", required=True)
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    if os.path.exists(a.out):
        raise SystemExit("--out must not exist")  # never overwrite a report
    import diffusers
    import transformers
    rep = {"engine": {"torch": torch.__version__, "transformers": transformers.__version__,
                      "diffusers": diffusers.__version__, "threads": torch.get_num_threads()},
           "ring": [], "tiles": []}
    for name, loader in (("all-minilm-l6-v2 (encoder)", lambda: load_encoder(a.models)),
                         ("whisper-tiny (speech recogniser)", lambda: load_whisper(a.models)),
                         ("pixart-xl-2-256 (diffusion transformer)", lambda: load_pixart(a.models))):
        m, run, pairs = loader()
        rep["ring"].append(study_ring(name, m, run))
        rep["tiles"].append(study_tiles(name, m, run, pairs))
        print(json.dumps({"ring": rep["ring"][-1], "tiles": rep["tiles"][-1]}), flush=True)
        del m
    m, run = load_unet(a.sd_unet)
    rep["ring"].append(study_ring("sd2.1-base unet (convolutional denoiser)", m, run))
    print(json.dumps(rep["ring"][-1]), flush=True)
    del m
    rep["matryoshka"] = matryoshka(a.models)
    print(json.dumps(rep["matryoshka"]), flush=True)
    with open(a.out, "x") as f:
        json.dump(rep, f, indent=1)


if __name__ == "__main__":
    main()
