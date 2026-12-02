"""Independent NumPy reference of the SmolVLM / Idefics3 vision path (Hugging Face SiglipVisionTransformer +
Idefics3Connector formulas, float64), reading the llama.cpp mmproj GGUF directly. Used only to check the native
runtime's soft tokens; not product code.
Usage: python3 -I idefics3_ref.py MMPROJ.gguf PICTURE.png OUT.json
Resize: PIL bilinear on float channels to the encoder size (the resampling the native runtime implements; the Hugging
Face processor uses Lanczos, llama.cpp bilinear), so the comparison checks the encoder and projector math."""
import json, struct, sys
import numpy as np
from PIL import Image

path, pic, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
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
    k = s(); t, = r('I'); meta[k] = val(t)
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
    else:
        raise SystemExit(f'type {ty} not handled for {name}')
    return a.astype(np.float64).reshape(tuple(reversed(dims)))

assert meta['clip.projector_type'] == 'idefics3'
S = meta['clip.vision.image_size']; P = meta['clip.vision.patch_size']; H = meta['clip.vision.embedding_length']
NH = meta['clip.vision.attention.head_count']; L = meta['clip.vision.block_count']
eps = meta['clip.vision.attention.layer_norm_epsilon']; sf = meta['clip.vision.projector.scale_factor']
mean = np.array(meta['clip.vision.image_mean']); std = np.array(meta['clip.vision.image_std'])

img = Image.open(pic).convert('RGB')
chans = [np.asarray(Image.fromarray(np.asarray(img, dtype=np.float32)[:, :, c], 'F').resize((S, S), Image.BILINEAR),
                    dtype=np.float64) for c in range(3)]
x = np.stack(chans, 0) / 255.0                       # [3, S, S]
x = (x - mean[:, None, None]) / std[:, None, None]

# SiglipVisionEmbeddings: Conv2d(3, H, P, stride P) + position embedding (ids 0..n-1 for a full-size picture).
w = tensor('v.patch_embd.weight')                    # [H, 3, P, P]
g = S // P
patches = x.reshape(3, g, P, g, P).transpose(1, 3, 0, 2, 4).reshape(g * g, 3 * P * P)
h = patches @ w.reshape(H, -1).T + tensor('v.patch_embd.bias') + tensor('v.position_embd.weight')

def ln(v, wt, b):
    mu = v.mean(-1, keepdims=True); var = ((v - mu) ** 2).mean(-1, keepdims=True)
    return (v - mu) / np.sqrt(var + eps) * wt + b
def gelu_tanh(v):
    return 0.5 * v * (1 + np.tanh(np.sqrt(2 / np.pi) * (v + 0.044715 * v ** 3)))
hd = H // NH
for i in range(L):
    t = lambda n: tensor(f'v.blk.{i}.{n}')
    y = ln(h, t('ln1.weight'), t('ln1.bias'))
    q = (y @ t('attn_q.weight').T + t('attn_q.bias')).reshape(-1, NH, hd).transpose(1, 0, 2)
    k = (y @ t('attn_k.weight').T + t('attn_k.bias')).reshape(-1, NH, hd).transpose(1, 0, 2)
    v = (y @ t('attn_v.weight').T + t('attn_v.bias')).reshape(-1, NH, hd).transpose(1, 0, 2)
    a = q @ k.transpose(0, 2, 1) / np.sqrt(hd)
    a = np.exp(a - a.max(-1, keepdims=True)); a /= a.sum(-1, keepdims=True)
    o = (a @ v).transpose(1, 0, 2).reshape(-1, H)
    h = h + o @ t('attn_out.weight').T + t('attn_out.bias')
    y = ln(h, t('ln2.weight'), t('ln2.bias'))
    up, down = t('ffn_up.weight'), t('ffn_down.weight')
    upb, downb = t('ffn_up.bias'), t('ffn_down.bias')
    if up.shape[1] != H:   # fc1 is [ff, H]; some exporters swap the two names
        up, down, upb, downb = down, up, downb, upb
    h = h + gelu_tanh(y @ up.T + upb) @ down.T + downb
h = ln(h, tensor('v.post_ln.weight'), tensor('v.post_ln.bias'))

# Idefics3Connector.pixel_shuffle, transcribed step by step from the Hugging Face code (batch of 1).
bsz, seq, embed = 1, h.shape[0], H
side = int(seq ** 0.5)
xx = h.reshape(bsz, side, side, embed)
xx = xx.reshape(bsz, side, side // sf, embed * sf)
xx = xx.transpose(0, 2, 1, 3)
xx = xx.reshape(bsz, side // sf, side // sf, embed * sf * sf)
xx = xx.transpose(0, 2, 1, 3)
xx = xx.reshape(bsz, seq // (sf * sf), embed * sf * sf)[0]
out = xx @ tensor('mm.model.fc.weight').T          # Idefics3SimpleMLP: Linear(H * sf^2, text, bias=False)
json.dump({'picture': pic.split('/')[-1], 'tokens': out.tolist()}, open(out_path, 'w'))
print('tokens', out.shape, 'max |x|', float(np.abs(out).max()))
