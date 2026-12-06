"""lfm2_ref.py -- independent float64 NumPy reference for NRT-3 LFM2 (test tool, not shipped).

Reads an LFM2 GGUF with its own minimal reader (F32, F16, Q8_0), and runs the Hugging Face `Lfm2ForCausalLM`
formulas in float64 over the given token ids: per layer `h = x + op(RMSNorm(x))`, `x = h + SwiGLU(RMSNorm(h))`, where
op is the gated short conv (`in_proj` -> B, C, x; `C * causal_depthwise_conv(B * x)`; `out_proj`) or grouped-query
attention with per-head Q/K RMSNorm and NeoX RoPE; final RMSNorm (`embedding_norm`, GGUF `token_embd_norm`), tied
output head. Writes every position's logits.
Usage: python3 -I lfm2_ref.py MODEL.gguf "PROMPT" "ID,ID,..." OUT.json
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
    infos = []
    for _ in range(nt):
        n = s(); nd, = r('I'); dims = r('Q' * nd); ty, = r('I'); off, = r('Q'); infos.append((n, dims, ty, off))
    align = meta.get('general.alignment', 32)
    base = (f.tell() + align - 1) // align * align
    mm = np.memmap(path, dtype=np.uint8, mode='r')
    ten = {}
    for n, dims, ty, off in infos:
        cnt = int(np.prod(dims)); shape = tuple(reversed(dims))
        if ty in (0, 1):
            a = np.frombuffer(mm, dtype={0: np.float32, 1: np.float16}[ty], count=cnt, offset=base + off).astype(np.float32)
        elif ty == 8:  # Q8_0: blocks of (f16 scale, 32 x int8)
            nb = cnt // 32
            raw = np.frombuffer(mm, dtype=np.uint8, count=nb * 34, offset=base + off).reshape(nb, 34)
            d = raw[:, :2].copy().view(np.float16).astype(np.float32)
            q = raw[:, 2:].copy().view(np.int8).astype(np.float32)
            a = (q * d).reshape(-1)
        else:
            raise SystemExit(f'type {ty} of {n} not supported by this reference')
        ten[n] = a.reshape(shape)
    return meta, ten

def rms(x, w, eps):
    return x / np.sqrt((x * x).mean(-1, keepdims=True) + eps) * w

def main(path, prompt, ids, out):
    meta, t = read(path)
    L = meta['lfm2.block_count']; H = meta['lfm2.embedding_length']; nh = meta['lfm2.attention.head_count']
    kvh = meta['lfm2.attention.head_count_kv']; eps = meta['lfm2.attention.layer_norm_rms_epsilon']
    theta = meta['lfm2.rope.freq_base']; hd = H // nh
    n = len(ids)
    x = t['token_embd.weight'][ids].astype(np.float64)
    inv = theta ** (-np.arange(0, hd, 2) / hd)
    ang = np.arange(n)[:, None] * inv[None, :]
    cos, sin = np.cos(ang), np.sin(ang)
    def rope(z):  # [heads, n, hd], NeoX halves (rotate_half)
        a, b = z[..., :hd // 2], z[..., hd // 2:]
        return np.concatenate([a * cos - b * sin, b * cos + a * sin], -1)
    W = lambda name: t[name].astype(np.float64)
    for i in range(L):
        p = f'blk.{i}.'
        y = rms(x, W(p + 'attn_norm.weight'), eps)
        if p + 'shortconv.in_proj.weight' in t:
            bcx = y @ W(p + 'shortconv.in_proj.weight').T
            B, C, xx = bcx[:, :H], bcx[:, H:2 * H], bcx[:, 2 * H:]
            bx = B * xx
            w = W(p + 'shortconv.conv.weight')  # [H, Lk]
            Lk = w.shape[1]
            pad = np.concatenate([np.zeros((Lk - 1, H)), bx], 0)
            conv = sum(w[:, k] * pad[k:k + n] for k in range(Lk))
            o = (C * conv) @ W(p + 'shortconv.out_proj.weight').T
        else:
            kv = kvh[i]; g = nh // kv
            q = (y @ W(p + 'attn_q.weight').T).reshape(n, nh, hd).transpose(1, 0, 2)
            k = (y @ W(p + 'attn_k.weight').T).reshape(n, kv, hd).transpose(1, 0, 2)
            v = (y @ W(p + 'attn_v.weight').T).reshape(n, kv, hd).transpose(1, 0, 2)
            q = rope(rms(q, W(p + 'attn_q_norm.weight'), eps)); k = rope(rms(k, W(p + 'attn_k_norm.weight'), eps))
            k = np.repeat(k, g, 0); v = np.repeat(v, g, 0)
            sc = q @ k.transpose(0, 2, 1) / np.sqrt(hd)
            sc = sc + np.triu(np.full((n, n), -np.inf), 1)
            sc = np.exp(sc - sc.max(-1, keepdims=True)); sc /= sc.sum(-1, keepdims=True)
            o = (sc @ v).transpose(1, 0, 2).reshape(n, H) @ W(p + 'attn_output.weight').T
        h = x + o
        z = rms(h, W(p + 'ffn_norm.weight'), eps)
        g_ = z @ W(p + 'ffn_gate.weight').T; u = z @ W(p + 'ffn_up.weight').T
        x = h + (g_ / (1 + np.exp(-g_)) * u) @ W(p + 'ffn_down.weight').T
        print('layer', i, flush=True)
    x = rms(x, W('token_embd_norm.weight'), eps)
    head = t['output.weight'] if 'output.weight' in t else t['token_embd.weight']
    logits = x @ head.astype(np.float64).T
    json.dump({'prompt': prompt, 'ids': ids, 'logits': [[float(v) for v in row] for row in logits],
               'argmax': [int(a) for a in logits.argmax(-1)]}, open(out, 'w'))

if __name__ == '__main__':
    main(sys.argv[1], sys.argv[2], [int(v) for v in sys.argv[3].split(',')], sys.argv[4])
