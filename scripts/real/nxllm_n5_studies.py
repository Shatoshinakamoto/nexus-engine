#!/usr/bin/env python3
# =============================================================================
# File: scripts/real/nxllm_n5_studies.py
# Purpose: NXLLM-ROADMAP section 6, N5 ("learning-based structural changes") exit gate: a published method plus a
#          measured report, or an honest "does not meet budget". Two studies on a real small model (SmolLM2-135M):
#            A. Dense -> MoE by expert clustering of FFN neurons ("MoEfication"): balanced k-means over each layer's
#               gate/up rows makes E experts; a per-layer linear router is fitted to predict each expert's activation
#               norm; then routers (and optionally experts) are distilled end to end against the dense teacher (KL).
#            B. Attention -> SSM by distillation: chosen attention layers become a gated linear recurrence
#               (S_t = g_t * S_{t-1} + phi(k_t) v_t^T, computed in its equivalent causal parallel form during
#               training) with a learnable feature map phi initialised from the layer's own q/k/v/o weights; stage 1
#               matches the layer's attention output (MSE), stage 2 distils the whole model (KL).
#          Budget (fixed before any run, written into the report): held-out perplexity at most +5% over the dense
#          model. Each configuration is marked "meets budget" or "does not meet budget".
# Inputs:  --model DIR (Hugging Face safetensors checkpoint, loaded with safetensors only - no pickle),
#          --data DIR (WikiText-2 raw parquet test/train files, CC BY-SA 3.0; only their SHA-256 is recorded),
#          --out DIR (results JSON + markdown written there).
# Outputs: results.json (all numbers, settings, input digests), report.md.
# Security controls:
#   - CWE-502: weights are read through transformers with use_safetensors=True; no torch.load of pickles.
#   - CWE-22: output files are written only inside --out, with fixed names.
#   - CWE-400: step counts, window counts and expert counts are range-checked.
#   - No network access: the model and data are local files (HF_HUB_OFFLINE is forced).
# Dependencies: torch 2.9.1 (CPU), transformers 4.57.3, pyarrow 26.0.1 (OSV-checked 2026-12-08 in the
#               reference venv; see docs/commands/real-measurement-scripts.md).
# =============================================================================
"""NXLLM N5 studies: dense->MoE by expert clustering and attention->SSM distillation (CPU, small scale)."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import time
from pathlib import Path

os.environ["HF_HUB_OFFLINE"] = "1"  # SECURITY: never reach the network from a measurement run.
os.environ["TRANSFORMERS_OFFLINE"] = "1"

import pyarrow.parquet as pq  # noqa: E402
import torch  # noqa: E402
import torch.nn as nn  # noqa: E402
import torch.nn.functional as F  # noqa: E402
from transformers import AutoModelForCausalLM, AutoTokenizer  # noqa: E402
from transformers.models.llama.modeling_llama import apply_rotary_pos_emb  # noqa: E402

BUDGET_PPL_RATIO = 1.05  # fixed fidelity budget: at most +5% held-out perplexity


def sha256(p: Path) -> str:
    """SHA-256 of a file, streamed."""
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def load_tokens(tok, parquet: Path) -> torch.Tensor:
    """Joins the WikiText rows (the usual "\\n\\n" join) and tokenises once."""
    text = "\n\n".join(pq.read_table(parquet).column("text").to_pylist())
    return torch.tensor(tok(text, add_special_tokens=False)["input_ids"], dtype=torch.long)


@torch.no_grad()
def perplexity(model, ids: torch.Tensor, windows: int, seq: int) -> float:
    """Mean next-token NLL over `windows` non-overlapping windows of `seq` tokens, as perplexity."""
    model.eval()
    nll, n = 0.0, 0
    for w in range(windows):
        x = ids[w * seq:(w + 1) * seq].unsqueeze(0)
        logits = model(x).logits[0, :-1].float()
        nll += F.cross_entropy(logits, x[0, 1:], reduction="sum").item()
        n += seq - 1
    return math.exp(nll / n)


def batches(ids: torch.Tensor, seq: int, bs: int, gen: torch.Generator):
    """Endless random training windows from the train split."""
    hi = ids.numel() - seq - 1
    while True:
        starts = torch.randint(0, hi, (bs,), generator=gen)
        yield torch.stack([ids[s:s + seq] for s in starts.tolist()])


def kl_distill(student, teacher, data, steps: int, lr: float, params, log, tag: str) -> None:
    """End-to-end distillation: KL(teacher || student) on next-token distributions, only `params` train."""
    opt = torch.optim.AdamW(params, lr=lr, weight_decay=0.0)
    student.train()
    t0 = time.time()
    for step in range(steps):
        x = next(data)
        with torch.no_grad():
            tl = teacher(x).logits.float()
        sl = student(x).logits.float()
        loss = F.kl_div(F.log_softmax(sl, -1), F.log_softmax(tl, -1), log_target=True, reduction="batchmean") / x.shape[1]
        opt.zero_grad(set_to_none=True)
        loss.backward()
        torch.nn.utils.clip_grad_norm_(params, 1.0)
        opt.step()
        if step % 25 == 0 or step == steps - 1:
            log(f"[{tag}] kl step {step}/{steps} loss {loss.item():.4f} ({time.time() - t0:.0f}s)")
    student.eval()


# ----------------------------------------------------------------------------- Study A: MoE by clustering


def balanced_kmeans(feats: torch.Tensor, k: int, iters: int, gen: torch.Generator) -> torch.Tensor:
    """k-means with equal-size clusters (greedy capacity-limited assignment each round). Returns labels [n]."""
    n = feats.shape[0]
    cap = n // k
    cent = feats[torch.randperm(n, generator=gen)[:k]].clone()
    labels = torch.zeros(n, dtype=torch.long)
    for _ in range(iters):
        d = torch.cdist(feats, cent)  # [n, k]
        order = torch.argsort(d.min(1).values)  # most confident first
        counts = [0] * k
        for i in order.tolist():
            for c in torch.argsort(d[i]).tolist():
                if counts[c] < cap:
                    labels[i] = c
                    counts[c] += 1
                    break
        for c in range(k):
            cent[c] = feats[labels == c].mean(0)
    return labels


class MoEMLP(nn.Module):
    """A dense SwiGLU MLP regrouped into E experts (neuron permutation, no weight change) plus a linear router.

    mode "router": top-k experts by router score; "oracle": top-k by the true expert activation norm (upper bound
    for the clustering); "dense": all experts (must equal the original MLP). Every expert is computed and masked -
    this measures quality only; the active-FFN fraction k/E is reported analytically.
    """

    def __init__(self, mlp, labels: torch.Tensor, experts: int):
        super().__init__()
        self.mlp, self.E = mlp, experts
        self.register_buffer("labels", labels.clone())
        self.router = nn.Linear(mlp.gate_proj.in_features, experts, bias=True)
        nn.init.zeros_(self.router.weight)
        nn.init.zeros_(self.router.bias)
        self.mode, self.k = "dense", experts
        self.capture = None  # set to a list to collect (x, expert norms) for router fitting

    def expert_acts(self, x):
        h = self.mlp.act_fn(self.mlp.gate_proj(x)) * self.mlp.up_proj(x)  # [B,T,I]
        onehot = F.one_hot(self.labels, self.E).to(h.dtype)  # [I,E]
        norms = torch.sqrt((h * h) @ onehot + 1e-12)  # [B,T,E]
        return h, norms

    def forward(self, x):
        h, norms = self.expert_acts(x)
        if self.capture is not None:
            self.capture.append((x.detach().reshape(-1, x.shape[-1]), norms.detach().reshape(-1, self.E)))
        if self.mode == "dense":
            return self.mlp.down_proj(h)
        score = norms if self.mode == "oracle" else self.router(x)
        top = score.topk(self.k, dim=-1).indices
        keep = torch.zeros_like(score).scatter(-1, top, 1.0)  # [B,T,E]
        if self.mode == "router":
            # Straight-through gate: the value stays exactly 1 for chosen experts, but the gradient of the router
            # softmax flows, so end-to-end distillation can train the router (top-k itself has no gradient).
            p = torch.softmax(score, -1)
            keep = keep * (1.0 + p - p.detach())
        mask = keep @ F.one_hot(self.labels, self.E).to(h.dtype).T  # [B,T,I]
        return self.mlp.down_proj(h * mask)


def study_moe(model_dir, train_ids, test_ids, args, log, dense_ppl, gen):
    out = []
    teacher = AutoModelForCausalLM.from_pretrained(model_dir, use_safetensors=True, torch_dtype=torch.float32)
    teacher.eval()
    for p in teacher.parameters():
        p.requires_grad_(False)
    model = AutoModelForCausalLM.from_pretrained(model_dir, use_safetensors=True, torch_dtype=torch.float32)
    E = args.experts
    moes = []
    for li, layer in enumerate(model.model.layers):
        mlp = layer.mlp
        feats = torch.cat([F.normalize(mlp.gate_proj.weight.detach(), dim=1), F.normalize(mlp.up_proj.weight.detach(), dim=1)], 1)
        labels = balanced_kmeans(feats, E, args.kmeans_iters, gen)
        m = MoEMLP(mlp, labels, E)
        layer.mlp = m
        moes.append(m)
    for p in model.parameters():
        p.requires_grad_(False)
    # Sanity: regrouping alone must not change the model.
    for m in moes:
        m.mode = "dense"
    same = perplexity(model, test_ids, args.windows, args.seq)
    log(f"[moe] regrouped dense ppl {same:.4f} (must equal dense {dense_ppl:.4f})")
    if abs(same - dense_ppl) > 1e-3 * dense_ppl:
        raise SystemExit("regrouping changed the dense model - refusing to report")
    # Router fit (MoEfication): least squares from x to expert activation norms, on calibration tokens.
    for m in moes:
        m.capture = []
    data = batches(train_ids, args.seq, args.bs, gen)
    with torch.no_grad():
        for _ in range(args.calib_batches):
            model(next(data))
    for m in moes:
        X = torch.cat([c[0] for c in m.capture])
        Y = torch.cat([c[1] for c in m.capture])
        m.capture = None
        Xa = torch.cat([X, torch.ones(X.shape[0], 1)], 1)
        sol = torch.linalg.lstsq(Xa, Y).solution  # [d+1, E]
        m.router.weight.data = sol[:-1].T.contiguous()
        m.router.bias.data = sol[-1].contiguous()
    for k in args.topk:
        row = {"study": "moe", "experts": E, "top_k": k, "active_ffn_fraction": k / E}
        for mode in ("oracle", "router"):
            for m in moes:
                m.mode, m.k = mode, k
            row[f"ppl_{mode}_no_training"] = perplexity(model, test_ids, args.windows, args.seq)
            log(f"[moe] k={k} {mode} ppl {row[f'ppl_{mode}_no_training']:.3f}")
        # Distillation: routers only, then routers + FFN weights (the expensive variant).
        snap = {n: p.detach().clone() for n, p in model.named_parameters()}
        for m in moes:
            m.mode, m.k = "router", k
        rparams = [p for m in moes for p in m.router.parameters()]
        for p in rparams:
            p.requires_grad_(True)
        kl_distill(model, teacher, data, args.steps, 1e-3, rparams, log, f"moe k={k} routers")
        row["ppl_router_distilled_routers"] = perplexity(model, test_ids, args.windows, args.seq)
        fparams = rparams + [p for m in moes for p in m.mlp.parameters()]
        for p in fparams:
            p.requires_grad_(True)
        kl_distill(model, teacher, data, args.steps, 5e-5, fparams, log, f"moe k={k} routers+ffn")
        row["ppl_router_distilled_routers_ffn"] = perplexity(model, test_ids, args.windows, args.seq)
        for p in fparams:
            p.requires_grad_(False)
        with torch.no_grad():  # restore weights for the next k
            for n, p in model.named_parameters():
                p.copy_(snap[n])
        best = min(row["ppl_router_no_training"], row["ppl_router_distilled_routers"], row["ppl_router_distilled_routers_ffn"])
        row["best_ppl"] = best
        row["ppl_ratio"] = best / dense_ppl
        row["meets_budget"] = best <= dense_ppl * BUDGET_PPL_RATIO
        log(f"[moe] k={k} {json.dumps(row)}")
        out.append(row)
    return out


# ----------------------------------------------------------------------------- Study B: attention -> SSM


class GatedLinearAttention(nn.Module):
    """Gated linear recurrence replacing softmax attention (an SSM in recurrent form).

    Recurrent form per head: S_t = g_t * S_{t-1} + phi(k_t) v_t^T, z_t = g_t * z_{t-1} + phi(k_t),
    y_t = phi(q_t)^T S_t / (phi(q_t)^T z_t). Training uses the exact causal parallel form with decay products
    D[i,j] = prod_{j<l<=i} g_l. State size per head is f x d (f = feature size), independent of sequence length.
    q/k/v/o projections start as the layer's own weights; phi is a learnable Hedgehog-style map
    [softmax(Wx), softmax(-Wx)] with W initialised to the identity.
    """

    def __init__(self, attn, cfg):
        super().__init__()
        self.q_proj, self.k_proj, self.v_proj, self.o_proj = attn.q_proj, attn.k_proj, attn.v_proj, attn.o_proj
        self.h, self.kvh = cfg.num_attention_heads, cfg.num_key_value_heads
        self.d = cfg.hidden_size // self.h
        self.fm_q = nn.Parameter(torch.eye(self.d).repeat(self.h, 1, 1))
        self.fm_k = nn.Parameter(torch.eye(self.d).repeat(self.h, 1, 1))
        self.gate = nn.Linear(cfg.hidden_size, self.h, bias=True)
        nn.init.zeros_(self.gate.weight)
        nn.init.constant_(self.gate.bias, 4.0)  # g ~ 0.98: long memory to start

    @staticmethod
    def phi(x, w):
        z = torch.einsum("bhtd,hde->bhte", x, w)
        return torch.cat([torch.softmax(z, -1), torch.softmax(-z, -1)], -1)

    def forward(self, hidden_states, position_embeddings=None, attention_mask=None, **kw):
        B, T, _ = hidden_states.shape
        q = self.q_proj(hidden_states).view(B, T, self.h, self.d).transpose(1, 2)
        k = self.k_proj(hidden_states).view(B, T, self.kvh, self.d).transpose(1, 2)
        v = self.v_proj(hidden_states).view(B, T, self.kvh, self.d).transpose(1, 2)
        cos, sin = position_embeddings
        q, k = apply_rotary_pos_emb(q, k, cos, sin)
        rep = self.h // self.kvh
        k, v = k.repeat_interleave(rep, 1), v.repeat_interleave(rep, 1)
        fq, fk = self.phi(q, self.fm_q), self.phi(k, self.fm_k)
        logg = F.logsigmoid(self.gate(hidden_states)).transpose(1, 2)  # [B,h,T]
        cum = torch.cumsum(logg, -1)
        decay = cum.unsqueeze(-1) - cum.unsqueeze(-2)  # [B,h,T,T] = sum_{j<l<=i} log g_l
        causal = torch.ones(T, T, dtype=torch.bool).tril()
        decay = decay.masked_fill(~causal, float("-inf")).exp()
        a = (fq @ fk.transpose(-1, -2)) * decay
        y = (a @ v) / (a.sum(-1, keepdim=True) + 1e-6)
        y = y.transpose(1, 2).reshape(B, T, self.h * self.d)
        return self.o_proj(y), None


def study_ssm(model_dir, train_ids, test_ids, args, log, dense_ppl, gen):
    out = []
    teacher = AutoModelForCausalLM.from_pretrained(model_dir, use_safetensors=True, torch_dtype=torch.float32)
    teacher.eval()
    for p in teacher.parameters():
        p.requires_grad_(False)
    cfg = teacher.config
    for n_layers in args.ssm_layers:
        model = AutoModelForCausalLM.from_pretrained(model_dir, use_safetensors=True, torch_dtype=torch.float32)
        for p in model.parameters():
            p.requires_grad_(False)
        L = cfg.num_hidden_layers
        # Spread replaced layers evenly, never the first layer (it is known to be the most attention-specific).
        idx = sorted({min(L - 1, 1 + round(i * (L - 2) / max(n_layers - 1, 1))) for i in range(n_layers)}) if n_layers > 1 else [L // 2]
        new = {}
        for i in idx:
            g = GatedLinearAttention(model.model.layers[i].self_attn, cfg)
            model.model.layers[i].self_attn = g
            new[i] = g
        row = {"study": "ssm", "replaced_layers": idx, "n_replaced": len(idx), "kv_cache_fraction_left": (L - len(idx)) / L}
        row["ppl_init"] = perplexity(model, test_ids, args.windows, args.seq)
        log(f"[ssm] {idx} init ppl {row['ppl_init']:.3f}")
        # Stage 1: layer-wise output matching against the teacher's attention output (teacher-forced inputs).
        caps = {}
        hooks = []
        for i in idx:
            def mk(i):
                def pre(mod, a, kwargs):
                    caps[i] = [kwargs["hidden_states"] if "hidden_states" in kwargs else a[0], kwargs.get("position_embeddings"), None]

                def post(mod, a, kwargs, output):
                    caps[i][2] = output[0]  # the teacher's own (causal) attention output: the exact target
                return pre, post
            pre, post = mk(i)
            hooks.append(teacher.model.layers[i].self_attn.register_forward_pre_hook(pre, with_kwargs=True))
            hooks.append(teacher.model.layers[i].self_attn.register_forward_hook(post, with_kwargs=True))
        params = [p for g in new.values() for n, p in g.named_parameters() if n.startswith(("fm_", "gate"))]
        for p in params:
            p.requires_grad_(True)
        opt = torch.optim.AdamW(params, lr=1e-2)
        data = batches(train_ids, args.seq, args.bs, gen)
        t0 = time.time()
        for step in range(args.steps):
            x = next(data)
            with torch.no_grad():
                teacher(x)
            loss = 0.0
            for i, g in new.items():
                hs, pe, target = caps[i]
                pred = g(hs, position_embeddings=pe)[0]
                loss = loss + F.mse_loss(pred, target) / target.pow(2).mean()
            opt.zero_grad(set_to_none=True)
            loss.backward()
            opt.step()
            if step % 25 == 0 or step == args.steps - 1:
                log(f"[ssm {idx}] stage1 step {step} rel-mse {loss.item() / len(new):.4f} ({time.time() - t0:.0f}s)")
        for h in hooks:
            h.remove()
        row["ppl_stage1"] = perplexity(model, test_ids, args.windows, args.seq)
        # Stage 2: end-to-end KL with the new layers' projections also trainable.
        params2 = params + [p for g in new.values() for p in (*g.q_proj.parameters(), *g.k_proj.parameters(), *g.v_proj.parameters(), *g.o_proj.parameters())]
        for p in params2:
            p.requires_grad_(True)
        kl_distill(model, teacher, data, args.steps, 1e-4, params2, log, f"ssm {idx}")
        row["ppl_stage2"] = perplexity(model, test_ids, args.windows, args.seq)
        best = min(row["ppl_stage1"], row["ppl_stage2"])
        row["best_ppl"], row["ppl_ratio"] = best, best / dense_ppl
        row["meets_budget"] = best <= dense_ppl * BUDGET_PPL_RATIO
        log(f"[ssm] {json.dumps(row)}")
        out.append(row)
        del model
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--model", required=True, type=Path)
    ap.add_argument("--data", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--study", choices=["moe", "ssm", "both"], default="both")
    ap.add_argument("--windows", type=int, default=40)
    ap.add_argument("--seq", type=int, default=256)
    ap.add_argument("--bs", type=int, default=4)
    ap.add_argument("--steps", type=int, default=150)
    ap.add_argument("--experts", type=int, default=8)
    ap.add_argument("--topk", type=int, nargs="+", default=[4, 2])
    ap.add_argument("--kmeans-iters", type=int, default=8)
    ap.add_argument("--calib-batches", type=int, default=8)
    ap.add_argument("--ssm-layers", type=int, nargs="+", default=[1, 3])
    ap.add_argument("--seed", type=int, default=0)
    a = ap.parse_args()
    # SECURITY: bounded sizes (CWE-400).
    if not (1 <= a.windows <= 400 and 16 <= a.seq <= 1024 and 1 <= a.bs <= 16 and 0 <= a.steps <= 5000
            and 2 <= a.experts <= 64 and all(1 <= k <= a.experts for k in a.topk) and all(1 <= n <= 64 for n in a.ssm_layers)):
        ap.error("argument out of range")
    torch.manual_seed(a.seed)
    gen = torch.Generator().manual_seed(a.seed)
    a.out.mkdir(parents=True, exist_ok=True)
    logf = open(a.out / "study.log", "a", encoding="utf-8")

    def log(msg):
        line = f"{time.strftime('%H:%M:%S')} {msg}"
        print(line, flush=True)
        logf.write(line + "\n")
        logf.flush()

    tok = AutoTokenizer.from_pretrained(a.model)
    test_ids = load_tokens(tok, a.data / "test.parquet")
    train_ids = load_tokens(tok, a.data / "train.parquet")
    dense = AutoModelForCausalLM.from_pretrained(a.model, use_safetensors=True, torch_dtype=torch.float32)
    dense_ppl = perplexity(dense, test_ids, a.windows, a.seq)
    del dense
    log(f"dense ppl {dense_ppl:.4f} on {a.windows}x{a.seq} WikiText-2 test tokens; budget <= {dense_ppl * BUDGET_PPL_RATIO:.4f}")
    res_path = a.out / "results.json"
    res = json.loads(res_path.read_text()) if res_path.exists() else {}
    res.update({
        "model": a.model.name, "model_sha256": sha256(a.model / "model.safetensors"),
        "data": {f: sha256(a.data / f) for f in ("test.parquet", "train.parquet")},
        "settings": {k: (str(v) if isinstance(v, Path) else v) for k, v in vars(a).items() if k not in ("model", "data", "out")},
        "torch": torch.__version__, "threads": torch.get_num_threads(),
        "dense_ppl": dense_ppl, "budget_ppl_ratio": BUDGET_PPL_RATIO,
    })
    if a.study in ("moe", "both"):
        res["moe"] = study_moe(a.model, train_ids, test_ids, a, log, dense_ppl, gen)
        res_path.write_text(json.dumps(res, indent=2))
    if a.study in ("ssm", "both"):
        res["ssm"] = study_ssm(a.model, train_ids, test_ids, a, log, dense_ppl, gen)
        res_path.write_text(json.dumps(res, indent=2))
    res_path.write_text(json.dumps(res, indent=2))
    log("done")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
