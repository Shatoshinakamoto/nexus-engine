"""Independent NumPy reference of the Qwen3.5 forward pass (Hugging Face Qwen3_5 / Qwen3Next formulas), reading a
Q8_0 / F32 GGUF directly. Used only to check the native runtime's logits; not product code.
Usage: python3 -I qwen35_ref.py MODEL.gguf IDS_COMMA_SEPARATED OUT.json"""
import json, struct, sys
import numpy as np

path, ids_s, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
ids = [int(x) for x in ids_s.split(',')]
f = open(path, 'rb')
def r(fmt):
    return struct.unpack('<' + fmt, f.read(struct.calcsize('<' + fmt)))
def s():
    n, = r('Q'); return f.read(n).decode('utf8', 'replace')
T = {0:'B',1:'b',2:'H',3:'h',4:'I',5:'i',6:'f',7:'?',10:'Q',11:'q',12:'d'}
def val(t):
    if t == 8: return s()
    if t == 9:
        et, n = r('IQ'); return [val(et) for _ in range(n)]
    return r(T[t])[0]
magic, ver, nt, nkv = r('4sIQQ')
meta = {}
for _ in range(nkv):
    k = s(); t, = r('I')
    if k.startswith('tokenizer.ggml.') and k not in ('tokenizer.ggml.eos_token_id',):
        v = val(t); continue
    meta[k] = val(t)
infos = {}
for _ in range(nt):
    n = s(); nd, = r('I'); dims = r('Q' * nd); ty, = r('I'); off, = r('Q')
    infos[n] = (dims, ty, off)
align = meta.get('general.alignment', 32)
base = (f.tell() + align - 1) // align * align
mm = np.memmap(path, dtype=np.uint8, mode='r')
def tensor(name):
    dims, ty, off = infos[name]
    n = int(np.prod(dims)); o = base + off
    if ty == 0:
        a = np.frombuffer(mm[o:o + 4 * n].tobytes(), dtype=np.float32)
    elif ty == 8:  # Q8_0: blocks of 32 = f16 scale + 32 int8
        nb = n // 32
        raw = np.frombuffer(mm[o:o + nb * 34].tobytes(), dtype=np.uint8).reshape(nb, 34)
        d = raw[:, :2].copy().view(np.float16).astype(np.float32)
        q = raw[:, 2:].copy().view(np.int8).astype(np.float32)
        a = (q * d).reshape(-1)
    else:
        raise SystemExit(f'type {ty} not handled for {name}')
    return a.reshape(tuple(reversed(dims)))  # row-major [rows, cols]

A = 'qwen35'
H = meta[f'{A}.embedding_length']; L = meta[f'{A}.block_count'] - meta.get(f'{A}.nextn_predict_layers', 0)
nh = meta[f'{A}.attention.head_count']; nkvh = meta[f'{A}.attention.head_count_kv']; hd = meta[f'{A}.attention.key_length']
eps = meta[f'{A}.attention.layer_norm_rms_epsilon']; theta = meta[f'{A}.rope.freq_base']; nrot = meta[f'{A}.rope.dimension_count']
nk = meta[f'{A}.ssm.group_count']; dk = meta[f'{A}.ssm.state_size']; nv = meta[f'{A}.ssm.time_step_rank']
dv = meta[f'{A}.ssm.inner_size'] // nv; K = meta[f'{A}.ssm.conv_kernel']
recurrent = meta[f'{A}.attention.recurrent_layers']

def rms(x, w): return x / np.sqrt(np.mean(x * x) + eps) * w
def silu(x): return x / (1 + np.exp(-x))
def l2(x): return x / np.sqrt(np.sum(x * x) + 1e-6)
emb = tensor('token_embd.weight')
out_w = tensor('output.weight') if 'output.weight' in infos else emb

conv_hist = {}; S = {}; kc = {}; vc = {}
logits_all = []
for p, tok in enumerate(ids):
    x = emb[tok].astype(np.float64)
    for l in range(L):
        g = lambda n: tensor(f'blk.{l}.{n}').astype(np.float64)
        h = rms(x, g('attn_norm.weight'))
        if recurrent[l]:
            w = g('attn_qkv_gate.weight') @ h
            qkv, z = w[:2 * nk * dk + nv * dv], w[2 * nk * dk + nv * dv:]
            ba = g('ssm_beta_alpha.weight') @ h
            b, a = ba[:nv], ba[nv:]
            cw = g('ssm_conv1d.weight')  # [C, K]
            hist = conv_hist.setdefault(l, np.zeros((qkv.size, K - 1)))
            win = np.concatenate([hist, qkv[:, None]], axis=1)
            y = silu(np.sum(cw * win, axis=1))
            conv_hist[l] = win[:, 1:]
            q = y[:nk * dk].reshape(nk, dk); k = y[nk * dk:2 * nk * dk].reshape(nk, dk); v = y[2 * nk * dk:].reshape(nv, dv)
            Sl = S.setdefault(l, np.zeros((nv, dk, dv)))
            A_ = g('ssm_a'); dtb = g('ssm_dt.bias'); nw = g('ssm_norm.weight')
            o = np.zeros((nv, dv))
            for j in range(nv):
                kh = j % nk
                qj = l2(q[kh]) / np.sqrt(dk); kj = l2(k[kh])
                beta = 1 / (1 + np.exp(-b[j])); gg = A_[j] * np.log1p(np.exp(a[j] + dtb[j]))
                Sl[j] *= np.exp(gg)
                delta = beta * (v[j] - Sl[j].T @ kj)
                Sl[j] += np.outer(kj, delta)
                oj = Sl[j].T @ qj
                o[j] = rms(oj, nw) * silu(z[j * dv:(j + 1) * dv])
            x = x + g('ssm_out.weight') @ o.reshape(-1)
        else:
            qg = (g('attn_q.weight') @ h).reshape(nh, 2 * hd)
            q, gate = qg[:, :hd], qg[:, hd:]
            k = (g('attn_k.weight') @ h).reshape(nkvh, hd); v = (g('attn_v.weight') @ h).reshape(nkvh, hd)
            q = np.stack([rms(qi, g('attn_q_norm.weight')) for qi in q]); k = np.stack([rms(ki, g('attn_k_norm.weight')) for ki in k])
            inv = theta ** (-np.arange(0, nrot, 2) / nrot); ang = p * inv; c, sn = np.cos(ang), np.sin(ang)
            def rope(t):
                t = t.copy(); half = nrot // 2
                x1, x2 = t[:, :half].copy(), t[:, half:nrot].copy()
                t[:, :half] = x1 * c - x2 * sn; t[:, half:nrot] = x2 * c + x1 * sn
                return t
            q, k = rope(q), rope(k)
            kc.setdefault(l, []).append(k); vc.setdefault(l, []).append(v)
            Ks = np.stack(kc[l]); Vs = np.stack(vc[l])  # [T, nkv, hd]
            rep = nh // nkvh; o = np.zeros((nh, hd))
            for hh in range(nh):
                kv_h = hh // rep
                sc = Ks[:, kv_h] @ q[hh] / np.sqrt(hd); sc = np.exp(sc - sc.max()); sc /= sc.sum()
                o[hh] = sc @ Vs[:, kv_h]
            o = o * (1 / (1 + np.exp(-gate)))
            x = x + g('attn_output.weight') @ o.reshape(-1)
        h2 = rms(x, g('post_attention_norm.weight'))
        x = x + g('ffn_down.weight') @ (silu(g('ffn_gate.weight') @ h2) * (g('ffn_up.weight') @ h2))
    xf = rms(x, tensor('output_norm.weight').astype(np.float64))
    logits_all.append((out_w @ xf).astype(np.float32))
last = logits_all[-1]
top = np.argsort(-last)[:10]
json.dump({'ids': ids, 'top_ids': top.tolist(), 'top_logits': last[top].tolist(),
           "last_logits": last.tolist()}, open(out_path, 'w'))
print('top ids', top.tolist(), 'logits', [round(float(v), 4) for v in last[top]])
