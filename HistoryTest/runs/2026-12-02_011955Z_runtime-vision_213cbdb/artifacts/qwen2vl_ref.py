"""Independent NumPy reference of Qwen2-VL with one picture (Hugging Face Qwen2VisionTransformerPretrainedModel,
Qwen2VLForConditionalGeneration.get_rope_index and the Qwen2 decoder with multimodal RoPE), reading the llama.cpp
model GGUF (Q8_0 / F32) and mmproj GGUF (F16 / F32) directly. Used only to check the native runtime; not product code.
Usage: python3 -I qwen2vl_ref.py MODEL.gguf MMPROJ.gguf PICTURE.png PROMPT.json OUT.json
PROMPT.json (written by the native test): {"ids": [...], "image_start": i, "grid": [rows, cols]}.
Resize: PIL bilinear on float channels to the smart-resized size (the native resampling; Hugging Face uses bicubic),
so the comparison checks the encoder, the projector, the placement and the M-RoPE math."""
import json, struct, sys
import numpy as np
from PIL import Image

model_path, mm_path, pic, prompt_path, out_path = sys.argv[1:6]

def open_gguf(path):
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
        k = s(); t, = r('I'); v = val(t)
        if not k.startswith('tokenizer.ggml.'): meta[k] = v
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
        elif ty == 1:
            a = np.frombuffer(mm[o:o + 2 * n].tobytes(), dtype=np.float16)
        elif ty == 8:
            nb = n // 32
            raw = np.frombuffer(mm[o:o + nb * 34].tobytes(), dtype=np.uint8).reshape(nb, 34)
            d = raw[:, :2].copy().view(np.float16).astype(np.float32)
            q = raw[:, 2:].copy().view(np.int8).astype(np.float32)
            a = (q * d).reshape(-1)
        else:
            raise SystemExit(f'type {ty} not handled for {name}')
        return a.astype(np.float64).reshape(tuple(reversed(dims)))
    return meta, infos, tensor

# ---------------- vision tower ----------------
vm, vinfos, vt = open_gguf(mm_path)
assert vm['clip.projector_type'] == 'qwen2vl_merger'
P = vm['clip.vision.patch_size']; H = vm['clip.vision.embedding_length']; NH = vm['clip.vision.attention.head_count']
L = vm['clip.vision.block_count']; eps = vm['clip.vision.attention.layer_norm_epsilon']; S = vm['clip.vision.image_size']
mean = np.array(vm['clip.vision.image_mean']); std = np.array(vm['clip.vision.image_std'])
MS, factor = 2, P * 2
img = Image.open(pic).convert('RGB')
w0, h0 = img.size
def smart_resize(h, w, factor, min_pixels=56 * 56, max_pixels=S * S):  # Qwen2VLImageProcessor.smart_resize
    hb = max(factor, round(h / factor) * factor); wb = max(factor, round(w / factor) * factor)
    if hb * wb > max_pixels:
        beta = np.sqrt(h * w / max_pixels)
        hb = max(factor, int(np.floor(h / beta / factor)) * factor); wb = max(factor, int(np.floor(w / beta / factor)) * factor)
    elif hb * wb < min_pixels:
        beta = np.sqrt(min_pixels / (h * w))
        hb = int(np.ceil(h * beta / factor)) * factor; wb = int(np.ceil(w * beta / factor)) * factor
    return hb, wb
hb, wb = smart_resize(h0, w0, factor)
arr = np.asarray(img, dtype=np.float32)
x = np.stack([np.asarray(Image.fromarray(arr[:, :, c], 'F').resize((wb, hb), Image.BILINEAR), dtype=np.float64)
              for c in range(3)], 0) / 255.0
x = (x - mean[:, None, None]) / std[:, None, None]
gh, gw = hb // P, wb // P
# Qwen2VLImageProcessor: the frame repeated temporal_patch_size (2) times, patches ordered
# (gh/2, gw/2, 2, 2) and flattened (c, t, ky, kx).
frames = np.stack([x, x], 0)  # [T=2, C, H, W]
pt = frames.reshape(1, 2, 3, gh // MS, MS, P, gw // MS, MS, P)
pt = pt.transpose(0, 3, 6, 4, 7, 2, 1, 5, 8).reshape(gh * gw, 3 * 2 * P * P)
# PatchEmbed: Conv3d(3, H, kernel (2, P, P), no bias); llama.cpp stores the two temporal slices separately.
w3 = np.stack([vt('v.patch_embd.weight'), vt('v.patch_embd.weight.1')], 2)  # [H, 3, 2, P, P]
h = pt @ w3.reshape(H, -1).T
# rot_pos_emb
hpos = np.arange(gh)[:, None].repeat(gw, 1).reshape(gh // MS, MS, gw // MS, MS).transpose(0, 2, 1, 3).reshape(-1)
wpos = np.arange(gw)[None, :].repeat(gh, 0).reshape(gh // MS, MS, gw // MS, MS).transpose(0, 2, 1, 3).reshape(-1)
hd = H // NH; dim = hd // 2
inv = 1.0 / (10000 ** (np.arange(0, dim, 2) / dim))
freqs = np.concatenate([np.outer(hpos, inv), np.outer(wpos, inv)], 1)  # [n, hd/2]
emb = np.concatenate([freqs, freqs], 1); cos, sin = np.cos(emb), np.sin(emb)
def rot_half(v):
    a, b = v[..., :v.shape[-1] // 2], v[..., v.shape[-1] // 2:]
    return np.concatenate([-b, a], -1)
def ln(v, wt, b):
    mu = v.mean(-1, keepdims=True); var = ((v - mu) ** 2).mean(-1, keepdims=True)
    return (v - mu) / np.sqrt(var + eps) * wt + b
for i in range(L):
    t = lambda n: vt(f'v.blk.{i}.{n}')
    y = ln(h, t('ln1.weight'), t('ln1.bias'))
    q = (y @ t('attn_q.weight').T + t('attn_q.bias')).reshape(-1, NH, hd)
    k = (y @ t('attn_k.weight').T + t('attn_k.bias')).reshape(-1, NH, hd)
    v = (y @ t('attn_v.weight').T + t('attn_v.bias')).reshape(-1, NH, hd)
    q = q * cos[:, None] + rot_half(q) * sin[:, None]; k = k * cos[:, None] + rot_half(k) * sin[:, None]
    q, k, v = q.transpose(1, 0, 2), k.transpose(1, 0, 2), v.transpose(1, 0, 2)
    a = q @ k.transpose(0, 2, 1) / np.sqrt(hd)
    a = np.exp(a - a.max(-1, keepdims=True)); a /= a.sum(-1, keepdims=True)
    o = (a @ v).transpose(1, 0, 2).reshape(-1, H)
    h = h + o @ t('attn_out.weight').T + t('attn_out.bias')
    y = ln(h, t('ln2.weight'), t('ln2.bias'))
    fc1, fc2, b1, b2 = t('ffn_up.weight'), t('ffn_down.weight'), t('ffn_up.bias'), t('ffn_down.bias')
    if fc1.shape[1] != H: fc1, fc2, b1, b2 = fc2, fc1, b2, b1
    u = y @ fc1.T + b1
    u = u / (1 + np.exp(-1.702 * u))  # QuickGELU
    h = h + u @ fc2.T + b2
# PatchMerger: ln_q, view(-1, 4H), Linear, GELU (erf), Linear.
from math import erf
y = ln(h, vt('v.post_ln.weight'), vt('v.post_ln.bias')).reshape(-1, 4 * H)
y = y @ vt('mm.0.weight').T + vt('mm.0.bias')
y = 0.5 * y * (1 + np.vectorize(erf)(y / np.sqrt(2)))
soft = y @ vt('mm.2.weight').T + vt('mm.2.bias')
rows, cols = gh // MS, gw // MS
print('vision', soft.shape, 'grid', rows, cols, flush=True)

# ---------------- text model with the picture ----------------
prompt = json.load(open(prompt_path))
ids, i0 = prompt['ids'], prompt['image_start']
assert prompt['grid'] == [rows, cols], (prompt['grid'], rows, cols)
tm, tinfos, tt = open_gguf(model_path)
A = 'qwen2vl'
D = tm[f'{A}.embedding_length']; NL = tm[f'{A}.block_count']; nq = tm[f'{A}.attention.head_count']
nkv = tm[f'{A}.attention.head_count_kv']; hd2 = D // nq; teps = tm[f'{A}.attention.layer_norm_rms_epsilon']
theta = tm[f'{A}.rope.freq_base']; secs = tm[f'{A}.rope.dimension_sections'][:3]
E = tt('token_embd.weight')
x = E[ids].copy()
n_img = rows * cols
x[i0:i0 + n_img] = soft
# get_rope_index: text before the picture 0..i0-1 on all axes; picture (st, st+r, st+c); text after continues
# at max + 1.
pos = np.zeros((3, len(ids)), dtype=np.int64)
pos[:, :i0] = np.arange(i0)
st = i0
rr, cc = np.meshgrid(np.arange(rows), np.arange(cols), indexing='ij')
pos[0, i0:i0 + n_img] = st; pos[1, i0:i0 + n_img] = st + rr.reshape(-1); pos[2, i0:i0 + n_img] = st + cc.reshape(-1)
nxt = pos[:, i0:i0 + n_img].max() + 1
rest = len(ids) - (i0 + n_img)
pos[:, i0 + n_img:] = nxt + np.arange(rest)
inv_t = 1.0 / (theta ** (np.arange(0, hd2, 2) / hd2))  # 64
ang = pos[:, :, None] * inv_t[None, None, :]              # [3, n, 64]
sel = np.concatenate([np.full(secs[0], 0), np.full(secs[1], 1), np.full(secs[2], 2)])
ang = np.stack([ang[sel[j], :, j] for j in range(hd2 // 2)], 1)  # [n, 64]
cos_t = np.cos(np.concatenate([ang, ang], 1)); sin_t = np.sin(np.concatenate([ang, ang], 1))
def rms(v, wt):
    return v / np.sqrt((v * v).mean(-1, keepdims=True) + teps) * wt
n = len(ids)
mask = np.triu(np.full((n, n), -np.inf), 1)
for l in range(NL):
    g = lambda nme: tt(f'blk.{l}.{nme}')
    y = rms(x, g('attn_norm.weight'))
    q = (y @ g('attn_q.weight').T + g('attn_q.bias')).reshape(n, nq, hd2)
    k = (y @ g('attn_k.weight').T + g('attn_k.bias')).reshape(n, nkv, hd2)
    v = (y @ g('attn_v.weight').T + g('attn_v.bias')).reshape(n, nkv, hd2)
    q = q * cos_t[:, None] + rot_half(q) * sin_t[:, None]; k = k * cos_t[:, None] + rot_half(k) * sin_t[:, None]
    rep = nq // nkv
    k = np.repeat(k, rep, 1); v = np.repeat(v, rep, 1)
    a = np.einsum('qhd,khd->hqk', q, k) / np.sqrt(hd2) + mask
    a = np.exp(a - a.max(-1, keepdims=True)); a /= a.sum(-1, keepdims=True)
    o = np.einsum('hqk,khd->qhd', a, v).reshape(n, D)
    x = x + o @ g('attn_output.weight').T
    y = rms(x, g('ffn_norm.weight'))
    gt = y @ g('ffn_gate.weight').T; up = y @ g('ffn_up.weight').T
    x = x + (gt / (1 + np.exp(-gt)) * up) @ g('ffn_down.weight').T
    print('layer', l, flush=True)
last = rms(x[-1], tt('output_norm.weight'))
W = tt('output.weight') if 'output.weight' in tinfos else E
logits = W @ last
json.dump({'picture': pic.split('/')[-1], 'grid': [rows, cols], 'soft_tokens': soft.tolist(),
           'last_logits': logits.tolist()}, open(out_path, 'w'))
print('argmax', int(np.argmax(logits)), 'max', float(logits.max()))
