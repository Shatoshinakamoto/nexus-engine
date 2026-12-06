"""gemma4_ref.py -- independent float64 NumPy reference for NRT-3 Gemma 4 E2B/E4B (test tool, not shipped).

Reads a Gemma 4 GGUF with its own minimal reader (F32, F16, BF16, Q8_0, Q4_0), dequantising each tensor only when it
is used so the whole model never sits in RAM, and runs the Hugging Face `Gemma4ForCausalLM` text formulas in float64
over the given token ids:
- embedding * sqrt(H); per-layer inputs (PLE) = (RMSNorm(W_ple @ emb / sqrt(H)) * w + E_ple[id] * sqrt(P)) / sqrt(2);
- each layer: x += post_attn_norm(attn(RMSNorm(x))); x += post_ffw_norm(GeGLU(ffn_norm(x)));
  then x += post_norm(W_proj (gelu_tanh(W_gate x) * ple_l)); x *= layer_output_scale;
- attention: per-head RMSNorm on Q and K (weights), on V (no weight); V = raw K when the layer has no attn_v; NeoX RoPE
  with theta `rope.freq_base_swa` on sliding layers and `rope.freq_base` with the `rope_freqs` divisors on global ones;
  scale 1.0; sliding window; KV-shared layers (index >= L - shared_kv_layers) reuse the K/V of the last sliding /
  global layer that has its own;
- final RMSNorm, tied head, logit soft-cap.
Writes every position's logits.
Usage: python3 -I gemma4_ref.py MODEL.gguf "ID,ID,..." OUT.json
Security: reads a local file only; no network, no pickle.
"""
import json, struct, sys
import numpy as np

T = {0: 'B', 1: 'b', 2: 'H', 3: 'h', 4: 'I', 5: 'i', 6: 'f', 7: '?', 10: 'Q', 11: 'q', 12: 'd'}

def read(path):
    f = open(path, 'rb')
    def r(fmt): return struct.unpack('<' + fmt, f.read(struct.calcsize('<' + fmt)))
    def s(): n, = r('Q'); return f.read(n).decode('utf8', 'surrogateescape')
    def val(t):
        if t == 8: return s()
        if t == 9:
            et, n = r('IQ'); return [val(et) for _ in range(n)]
        return r(T[t])[0]
    _, _, nt, nkv = r('4sIQQ')
    meta = {}
    for _ in range(nkv):
        k = s(); t, = r('I'); meta[k] = val(t)
    infos = {}
    for _ in range(nt):
        n = s(); nd, = r('I'); dims = r('Q' * nd); ty, = r('I'); off, = r('Q'); infos[n] = (dims, ty, off)
    align = meta.get('general.alignment', 32)
    base = (f.tell() + align - 1) // align * align
    mm = np.memmap(path, dtype=np.uint8, mode='r')
    return meta, infos, mm, base

def deq(ty, raw, cnt):
    if ty == 0: return raw.view(np.float32).astype(np.float64)
    if ty == 1: return raw.view(np.float16).astype(np.float64)
    if ty == 30: return (raw.view(np.uint16).astype(np.uint32) << 16).view(np.float32).astype(np.float64)
    if ty == 8:
        b = raw.reshape(-1, 34)
        d = b[:, :2].copy().view(np.float16).astype(np.float64)
        return (b[:, 2:].copy().view(np.int8).astype(np.float64) * d).reshape(-1)
    if ty == 2:
        b = raw.reshape(-1, 18)
        d = b[:, :2].copy().view(np.float16).astype(np.float64)
        q = b[:, 2:]
        lo = (q & 15).astype(np.float64) - 8; hi = (q >> 4).astype(np.float64) - 8
        return (np.concatenate([lo, hi], 1) * d).reshape(-1)
    raise SystemExit(f'type {ty} not supported by this reference')

BYTES = {0: (1, 4), 1: (1, 2), 30: (1, 2), 8: (32, 34), 2: (32, 18)}

class Model:
    def __init__(self, path):
        self.meta, self.infos, self.mm, self.base = read(path)
    def has(self, n): return n in self.infos
    def rows(self, n, ids):
        """Selected rows of a 2D tensor (embedding tables), dequantised."""
        dims, ty, off = self.infos[n]
        cols = dims[0]; per, by = BYTES[ty]; rb = cols // per * by
        out = []
        for i in ids:
            raw = np.frombuffer(self.mm, dtype=np.uint8, count=rb, offset=self.base + off + i * rb)
            out.append(deq(ty, raw.copy(), cols))
        return np.stack(out)
    def W(self, n):
        dims, ty, off = self.infos[n]
        cnt = int(np.prod(dims)); per, by = BYTES[ty]
        raw = np.frombuffer(self.mm, dtype=np.uint8, count=cnt // per * by, offset=self.base + off)
        return deq(ty, raw.copy(), cnt).reshape(tuple(reversed(dims)))

    def expert(self, n, e):
        """Expert e's matrix [rows, cols] of a stacked 3D expert slab (read alone, so big slabs stay on disk)."""
        dims, ty, off = self.infos[n]
        cols, rows, ne = dims; per, by = BYTES[ty]
        assert 0 <= e < ne
        eb = rows * cols // per * by
        raw = np.frombuffer(self.mm, dtype=np.uint8, count=eb, offset=self.base + off + e * eb)
        return deq(ty, raw.copy(), rows * cols).reshape(rows, cols)

def rms(x, w, eps):
    y = x / np.sqrt((x * x).mean(-1, keepdims=True) + eps)
    return y if w is None else y * w

def gelu(x): return 0.5 * x * (1 + np.tanh(np.sqrt(2 / np.pi) * (x + 0.044715 * x ** 3)))

def main(path, ids, out):
    m = Model(path); g = lambda k: m.meta['gemma4.' + k]
    L = g('block_count'); H = g('embedding_length'); nh = g('attention.head_count'); eps = g('attention.layer_norm_rms_epsilon')
    swa_flags = g('attention.sliding_window_pattern'); window = g('attention.sliding_window')
    hd_swa = g('attention.key_length_swa'); hd_glob = g('attention.key_length')
    th_swa = g('rope.freq_base_swa'); th_glob = g('rope.freq_base')
    kvh = g('attention.head_count_kv'); kvh = kvh if isinstance(kvh, list) else [kvh] * L
    shared = m.meta.get('gemma4.attention.shared_kv_layers', 0); first_shared = L - shared
    P = m.meta.get('gemma4.embedding_length_per_layer_input', 0)
    cap = m.meta.get('gemma4.final_logit_softcapping', 0.0)
    n = len(ids)
    x = m.rows('token_embd.weight', ids) * np.sqrt(H)
    if P:
        tab = m.rows('per_layer_token_embd.weight', ids).reshape(n, L, P) * np.sqrt(P)
        proj = (x @ m.W('per_layer_model_proj.weight').T / np.sqrt(H)).reshape(n, L, P)
        ple = (rms(proj, m.W('per_layer_proj_norm.weight'), eps) + tab) / np.sqrt(2)
    freqs = m.W('rope_freqs.weight') if m.has('rope_freqs.weight') else None
    def rope(z, hd, theta, fac):  # z [heads, n, hd], NeoX halves
        inv = theta ** (-np.arange(0, hd, 2) / hd)
        if fac is not None: inv = inv / fac
        ang = np.arange(n)[:, None] * inv[None, :]
        c, s_ = np.cos(ang), np.sin(ang)
        a, b = z[..., :hd // 2], z[..., hd // 2:]
        return np.concatenate([a * c - b * s_, b * c + a * s_], -1)
    kv_last = {}
    pos = np.arange(n)
    for i in range(L):
        p = f'blk.{i}.'; sl = bool(swa_flags[i]); hd = hd_swa if sl else hd_glob
        theta = th_swa if sl else th_glob; fac = None if sl else freqs
        y = rms(x, m.W(p + 'attn_norm.weight'), eps)
        q = (y @ m.W(p + 'attn_q.weight').T).reshape(n, nh, hd).transpose(1, 0, 2)
        q = rope(rms(q, m.W(p + 'attn_q_norm.weight'), eps), hd, theta, fac)
        if i >= first_shared:
            k, v = kv_last[sl]
        else:
            kr = (y @ m.W(p + 'attn_k.weight').T).reshape(n, kvh[i], hd).transpose(1, 0, 2)
            vr = (y @ m.W(p + 'attn_v.weight').T).reshape(n, kvh[i], hd).transpose(1, 0, 2) if m.has(p + 'attn_v.weight') else kr
            k = rope(rms(kr, m.W(p + 'attn_k_norm.weight'), eps), hd, theta, fac)
            v = rms(vr, None, eps)
            kv_last[sl] = (k, v)
        grp = nh // k.shape[0]
        kk = np.repeat(k, grp, 0); vv = np.repeat(v, grp, 0)
        sc = q @ kk.transpose(0, 2, 1)  # scale 1.0
        mask = pos[None, :] > pos[:, None]
        if sl: mask |= pos[:, None] - pos[None, :] >= window
        sc = np.where(mask, -np.inf, sc)
        sc = np.exp(sc - sc.max(-1, keepdims=True)); sc /= sc.sum(-1, keepdims=True)
        o = (sc @ vv).transpose(1, 0, 2).reshape(n, nh * hd) @ m.W(p + 'attn_output.weight').T
        x = x + rms(o, m.W(p + 'post_attention_norm.weight'), eps)
        z = rms(x, m.W(p + 'ffn_norm.weight'), eps)
        f = (gelu(z @ m.W(p + 'ffn_gate.weight').T) * (z @ m.W(p + 'ffn_up.weight').T)) @ m.W(p + 'ffn_down.weight').T
        if m.has(p + 'ffn_gate_inp.weight'):
            # 26B-A4B: dense MLP and expert block side by side (llama.cpp llm_build_gemma4).
            f = rms(f, m.W(p + 'post_ffw_norm_1.weight'), eps)
            r = rms(x, None, eps) / np.sqrt(H) * m.W(p + 'ffn_gate_inp.scale')
            lg = r @ m.W(p + 'ffn_gate_inp.weight').T
            pr = np.exp(lg - lg.max(-1, keepdims=True)); pr /= pr.sum(-1, keepdims=True)
            k = g('expert_used_count'); es = m.W(p + 'ffn_down_exps.scale')
            x2 = rms(x, m.W(p + 'pre_ffw_norm_2.weight'), eps)
            moe = np.zeros_like(x)
            fused = m.has(p + 'ffn_gate_up_exps.weight')
            for t in range(n):
                top = np.argsort(-pr[t], kind='stable')[:k]; w = pr[t, top] / pr[t, top].sum()
                for e, we in zip(top, w):
                    if fused:
                        gu = m.expert(p + 'ffn_gate_up_exps.weight', e); half = gu.shape[0] // 2
                        ge, ue = gu[:half], gu[half:]
                    else:
                        ge = m.expert(p + 'ffn_gate_exps.weight', e); ue = m.expert(p + 'ffn_up_exps.weight', e)
                    de = m.expert(p + 'ffn_down_exps.weight', e)
                    moe[t] += we * es[e] * (de @ (gelu(ge @ x2[t]) * (ue @ x2[t])))
            f = f + rms(moe, m.W(p + 'post_ffw_norm_2.weight'), eps)
        x = x + rms(f, m.W(p + 'post_ffw_norm.weight'), eps)
        if P:
            gte = gelu(x @ m.W(p + 'inp_gate.weight').T) * ple[:, i, :]
            x = x + rms(gte @ m.W(p + 'proj.weight').T, m.W(p + 'post_norm.weight'), eps)
        if m.has(p + 'layer_output_scale.weight'):
            x = x * m.W(p + 'layer_output_scale.weight')[0]
        print('layer', i, flush=True)
    x = rms(x, m.W('output_norm.weight'), eps)
    head = 'output.weight' if m.has('output.weight') else 'token_embd.weight'
    logits = x @ m.W(head).T
    if cap: logits = cap * np.tanh(logits / cap)
    json.dump({'ids': ids, 'logits': [[float(v) for v in row] for row in logits],
               'argmax': [int(a) for a in logits.argmax(-1)]}, open(out, 'w'))

if __name__ == '__main__':
    main(sys.argv[1], [int(v) for v in sys.argv[2].split(',')], sys.argv[3])
