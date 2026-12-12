#!/usr/bin/env python3
"""gemma3n_ref.py -- float64 Hugging Face reference for the native Gemma 3n text graph (PRC-21b). TEST TOOLING.

Runs Hugging Face transformers' own `Gemma3nTextDecoderLayer` / `Gemma3nTextAltUp` / `Gemma3nTextLaurelBlock` /
`Gemma3nRotaryEmbedding` modules in float64, one layer at a time (the 15 GB cloud box cannot hold the whole model in
float64), on weights dequantised from the SAME GGUF the native engine loads, so the comparison measures the graph and
not the quantisation. The outer loop (embedding scale, per-layer inputs, AltUp copies, merge, final norm, soft-cap) is
written out from `Gemma3nTextModel.forward` line by line.

Inputs: --gguf (the model), --config (Hugging Face config.json of the same model), --ids (JSON list of token ids),
optional --embeds (JSON: {"at": first position, "rows": [[...]]} replacing those positions' input embeddings, for
audio soft tokens; their per-layer inputs use row 0 exactly as Hugging Face does for ids past the per-layer table).
Output (--out JSON): per position argmax, last-position logits top-64, last hidden after the final norm, max over
positions of the logits, and the full last-position logits (float64 as float).

Security: reads only local files given on the command line; no network, no pickle (GGUF via gguf-py, config via
json). Run with `python -I`.
"""
import argparse, json, math, sys
import numpy as np
import torch
from gguf import GGUFReader
from gguf.quants import dequantize
from transformers.models.gemma3n.configuration_gemma3n import Gemma3nTextConfig
from transformers.models.gemma3n import modeling_gemma3n as M

torch.set_grad_enabled(False)
DT = torch.float64


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--gguf", required=True)
    ap.add_argument("--config", required=True)
    ap.add_argument("--ids", required=True)
    ap.add_argument("--embeds")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    r = GGUFReader(a.gguf)
    T = {t.name: t for t in r.tensors}

    def w(name):
        t = T[name]
        x = dequantize(t.data, t.tensor_type)
        shape = [int(d) for d in reversed(t.shape)]
        return torch.from_numpy(np.ascontiguousarray(x).astype(np.float64).reshape(shape))

    def rows(name, idx):
        """Dequantise only rows `idx` of a 2-D tensor (the embedding tables are too large for float64 whole)."""
        t = T[name]
        raw = np.asarray(t.data)[np.asarray(idx)]
        x = dequantize(raw, t.tensor_type)
        return torch.from_numpy(np.ascontiguousarray(x).astype(np.float64).reshape(len(idx), int(t.shape[0])))

    def head_logits(name, hfinal):
        """`hfinal @ W.T` over the vocabulary in chunks of 16384 rows."""
        t = T[name]
        nrows = int(t.shape[1])
        outs = []
        for r0 in range(0, nrows, 16384):
            idx = list(range(r0, min(nrows, r0 + 16384)))
            outs.append(hfinal @ rows(name, idx).T)
        return torch.cat(outs, dim=-1)

    cfg_all = json.load(open(a.config))
    tc = dict(cfg_all["text_config"])
    cfg = Gemma3nTextConfig(**{k: v for k, v in tc.items() if k not in ("architectures", "model_type", "torch_dtype", "dtype")})
    cfg._attn_implementation = "eager"
    H, L, P = cfg.hidden_size, cfg.num_hidden_layers, cfg.hidden_size_per_layer_input
    n_alt, act = cfg.altup_num_inputs, cfg.altup_active_idx

    ids = json.load(open(a.ids))
    n = len(ids)
    x0 = rows("token_embd.weight", ids) * torch.tensor(H ** 0.5, dtype=DT)
    vp = int(T["per_layer_token_embd.weight"].shape[1])
    pids = [i if i < vp else 0 for i in ids]
    ple_raw = rows("per_layer_token_embd.weight", pids) * torch.tensor(P ** 0.5, dtype=DT)
    if a.embeds:
        e = json.load(open(a.embeds))
        at = e["at"]
        soft = torch.tensor(e["rows"], dtype=DT)
        x0[at:at + soft.shape[0]] = soft
        ple_raw[at:at + soft.shape[0]] = 0.0  # replaced below with row 0 (ids already map to 0 when >= table)
    x0 = x0.unsqueeze(0)  # [1, n, H]
    ple_raw = ple_raw.reshape(1, n, L, P)
    if a.embeds:
        # Hugging Face: soft-token positions carry their placeholder id (>= the per-layer table) -> row 0.
        tab0 = rows("per_layer_token_embd.weight", [0])[0] * torch.tensor(P ** 0.5, dtype=DT)
        ple_raw[0, at:at + soft.shape[0]] = tab0.reshape(L, P)

    # project_per_layer_inputs
    proj = torch.nn.functional.linear(x0, w("per_layer_model_proj.weight")) * torch.tensor(H ** -0.5, dtype=DT)
    proj = proj.reshape(1, n, L, P)
    pnorm = M.Gemma3nRMSNorm(P, eps=cfg.rms_norm_eps).to(DT)
    pnorm.weight.copy_(w("per_layer_proj_norm.weight"))
    ple = (pnorm(proj) + ple_raw) * torch.rsqrt(torch.tensor(2.0, dtype=DT))

    # AltUp copies
    ap_w = w("altup_proj.weight")  # [3, H, H]
    tm = torch.mean(x0 ** 2, dim=-1, keepdim=True) ** 0.5
    hs = [x0]
    for i in range(1, n_alt):
        c = torch.nn.functional.linear(x0, ap_w[i - 1])
        nm = torch.sqrt(torch.mean(c ** 2, dim=-1, keepdim=True).clamp(min=1e-5))
        hs.append(c * tm / nm)
    hidden = torch.stack(hs, dim=0)
    del ap_w

    pos = torch.arange(n).unsqueeze(0)
    rot = M.Gemma3nRotaryEmbedding(cfg)
    pe = {lt: tuple(t.to(DT) for t in rot(hidden.float(), pos, lt)) for lt in set(cfg.layer_types)}
    # Recompute cos/sin in float64 directly (the module computes in float32 then casts).
    for lt in set(cfg.layer_types):
        inv = getattr(rot, f"{lt}_inv_freq").to(DT)
        base = cfg.rope_parameters[lt]["rope_theta"]
        inv = 1.0 / (base ** (torch.arange(0, cfg.head_dim, 2, dtype=DT) / cfg.head_dim))
        f = pos[..., None].to(DT) * inv
        e2 = torch.cat((f, f), dim=-1)
        pe[lt] = (e2.cos(), e2.sin())
    neg = torch.finfo(DT).min
    qi = torch.arange(n)[:, None]
    ki = torch.arange(n)[None, :]
    full = torch.where(ki <= qi, torch.tensor(0.0, dtype=DT), torch.tensor(neg, dtype=DT))[None, None]
    slide = torch.where((ki <= qi) & (qi - ki < cfg.sliding_window), torch.tensor(0.0, dtype=DT), torch.tensor(neg, dtype=DT))[None, None]
    masks = {"full_attention": full, "sliding_attention": slide}
    shared = M.KVSharingDict() if hasattr(M, "KVSharingDict") else {}

    names = {
        "self_attn.q_proj.weight": "attn_q", "self_attn.k_proj.weight": "attn_k", "self_attn.v_proj.weight": "attn_v",
        "self_attn.o_proj.weight": "attn_output", "self_attn.q_norm.weight": "attn_q_norm",
        "self_attn.k_norm.weight": "attn_k_norm", "input_layernorm.weight": "attn_norm",
        "post_attention_layernorm.weight": "post_attention_norm", "pre_feedforward_layernorm.weight": "ffn_norm",
        "post_feedforward_layernorm.weight": "post_ffw_norm", "mlp.gate_proj.weight": "ffn_gate",
        "mlp.up_proj.weight": "ffn_up", "mlp.down_proj.weight": "ffn_down",
        "per_layer_input_gate.weight": "inp_gate", "per_layer_projection.weight": "proj",
        "post_per_layer_input_norm.weight": "post_norm", "altup.correction_coefs.weight": "altup_correct_coef",
        "altup.correct_output_scale": "altup_correct_scale", "altup.prediction_coefs.weight": "altup_predict_coef",
        "altup.modality_router.weight": "altup_router", "altup.router_norm.weight": "altup_router_norm",
        "laurel.linear_left.weight": "laurel_l", "laurel.linear_right.weight": "laurel_r",
        "laurel.post_laurel_norm.weight": "laurel_post_norm",
    }
    for li in range(L):
        layer = M.Gemma3nTextDecoderLayer(cfg, li).to(DT).eval()
        sd = layer.state_dict()
        for k in list(sd.keys()):
            if k in names:
                gname = f"blk.{li}.{names[k]}.weight"
                if gname in T:
                    t = w(gname)
                    assert tuple(t.shape) == tuple(sd[k].shape), (gname, t.shape, sd[k].shape)
                    sd[k] = t
                else:
                    raise SystemExit(f"missing {gname}")
        layer.load_state_dict(sd)
        lt = cfg.layer_types[li]
        hidden = layer(hidden, pe[lt], ple[:, :, li, :], shared_kv_states=shared, attention_mask=masks[lt],
                       position_ids=pos)
        if isinstance(hidden, tuple):
            hidden = hidden[0]
        print(f"layer {li} done", file=sys.stderr, flush=True)
        del layer, sd

    uw = w("altup_unembd_proj.weight")
    tm = torch.mean(hidden[0] ** 2, dim=-1, keepdim=True) ** 0.5
    hs = [hidden[0]]
    for i in range(1, n_alt):
        c = torch.nn.functional.linear(hidden[i], uw[i - 1])
        nm = torch.sqrt(torch.mean(c ** 2, dim=-1, keepdim=True).clamp(min=1e-5))
        hs.append(c * tm / nm)
    merged = torch.mean(torch.stack(hs), dim=0)
    onorm = M.Gemma3nRMSNorm(H, eps=cfg.rms_norm_eps).to(DT)
    onorm.weight.copy_(w("output_norm.weight"))
    final = onorm(merged)[0]  # [n, H]
    logits = head_logits("output.weight" if "output.weight" in T else "token_embd.weight", final)
    cap = cfg.final_logit_softcapping
    logits = torch.tanh(logits / cap) * cap
    last = logits[-1]
    top = torch.topk(last, 64)
    json.dump({
        "ids": ids,
        "argmax": logits.argmax(-1).tolist(),
        "top_ids": top.indices.tolist(),
        "top_logits": top.values.tolist(),
        "last_hidden": final[-1].tolist(),
        "last_logits": last.tolist(),
        "pos_top_ids": torch.topk(logits, 16, dim=-1).indices.tolist(),
        "pos_top_logits": torch.topk(logits, 16, dim=-1).values.tolist(),
        "margin": [float(torch.topk(row, 2).values[0] - torch.topk(row, 2).values[1]) for row in logits],
    }, open(a.out, "w"))
    print("ok", file=sys.stderr)


if __name__ == "__main__":
    main()
