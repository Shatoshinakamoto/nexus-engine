# =============================================================================
# File: scripts/research/mirage/mirage_np.py
# Purpose: NumPy reference of the Mirage vision model's encoder, detector and CTC reader (Cactus Compute,
#          Apache-2.0), written clean-room from the published forward-pass maths. Used to pin the details the maths
#          leaves open (2-D RoPE pairing, padding, OCR alphabet) against Cactus's own engine, and as an oracle for the
#          Rust port (crates/nexus-runtime/src/vision_mirage.rs). Research tool; not shipped.
# Inputs:  mirage.safetensors (operator-downloaded, pinned revision), PIL images.
# Outputs: Python values only (no files written).
# Security: reads local files only; safetensors parsed with explicit offsets (no pickle, CWE-502). Run with
#          `python3 -I` and keep downloaded images outside this folder.
# Dependencies: numpy, Pillow (both already used by other scripts in this repo).
# =============================================================================
import json, struct, numpy as np

def load(path):
    f = open(path, 'rb'); n = struct.unpack('<Q', f.read(8))[0]; h = json.loads(f.read(n)); base = 8 + n
    meta = h.pop('__metadata__', {}); data = open(path, 'rb').read()
    W = {}
    for k, v in h.items():
        a, b = v['data_offsets']; assert v['dtype'] == 'F32'
        W[k] = np.frombuffer(data, dtype='<f4', count=(b - a) // 4, offset=base + a).reshape(v['shape'])
    return W, meta

def rms(x, s=None, eps=1e-6):
    y = x / np.sqrt((x * x).mean(-1, keepdims=True) + eps)
    return y * (1 + s) if s is not None else y

silu = lambda x: x / (1 + np.exp(-np.clip(x, -80, 80)))
sigm = lambda x: 1 / (1 + np.exp(-np.clip(x, -80, 80)))
def gelu(x): return 0.5 * x * (1 + np.tanh(np.sqrt(2 / np.pi) * (x + 0.044715 * x ** 3)))

def conv(x, w, stride=(1, 1), pad='sym', groups=1):
    """x: HxWxC, w: kh,kw,cin/groups,cout (flax HWIO)."""
    kh, kw, ci, co = w.shape; H, Wd, C = x.shape; sh, sw = stride
    if pad == 'sym':
        ph = (kh // 2, kh // 2); pw = (kw // 2, kw // 2)
    else:  # JAX SAME
        oh = -(-H // sh); ow = -(-Wd // sw)
        th = max((oh - 1) * sh + kh - H, 0); tw = max((ow - 1) * sw + kw - Wd, 0)
        ph = (th // 2, th - th // 2); pw = (tw // 2, tw - tw // 2)
    xp = np.pad(x, (ph, pw, (0, 0)))
    oh = (xp.shape[0] - kh) // sh + 1; ow = (xp.shape[1] - kw) // sw + 1
    out = np.zeros((oh, ow, co), np.float32)
    for i in range(kh):
        for j in range(kw):
            patch = xp[i:i + sh * (oh - 1) + 1:sh, j:j + sw * (ow - 1) + 1:sw, :]
            if groups == 1:
                out += patch @ w[i, j]
            else:  # depthwise
                out += patch * w[i, j, 0]
    return out

PAD = 'sym'

# ---------------------------------------------------------------- charset
def charset():
    import string
    cs = list(string.printable[:95])  # digits, a-z, A-Z, punctuation, space (pinned by rendered-text test)
    cs += [chr(c) for c in range(0xC0, 0x100) if c not in (0xD7, 0xF7)]
    cs += [chr(c) for c in range(0x100, 0x180)]
    cs += list('€£¥°©®§¶·«»¿¡–—‘’“”…•')  # order as stored in mirage.cact
    assert len(cs) == 306, len(cs)
    return cs

# ---------------------------------------------------------------- reader
def reader_window(W, J):
    """J: 48x320x3 in [-1,1] -> logits 80x307"""
    p = 'reader/'
    g = rms(conv(J, W[p + 'w0'], (2, 2), PAD), W[p + 'stage_norm_0/scale'])
    strides = [(2, 2), (2, 1), (2, 1)]
    for j in range(3):
        g = conv(silu(g), W[p + f'dw_{j}'], strides[j], PAD, groups=2)
        g = rms(g @ W[p + f'pw_{j}/kernel'], W[p + f'stage_norm_{j+1}/scale'])
    Z = silu(g).mean(0)  # 80 x 384
    for b in range(4):
        h = rms(Z, W[p + f'norm_{b}/scale'])
        h = conv(h[None], W[p + f'mix_{b}'], (1, 1), PAD, groups=2)[0]
        u = h @ W[p + f'up_{b}/kernel']; v, gg = u[:, :384], u[:, 384:]
        Z = Z + (v * silu(gg)) @ W[p + f'down_{b}/kernel']
    return rms(Z, W[p + 'final_norm/scale']) @ W[p + 'out/kernel'] + W[p + 'out/bias']

def read_strip(W, strip):
    """strip: 48xUx3 uint8 -> text"""
    U = strip.shape[1]; cs = charset(); ids = []
    n = 1 + max(0, -(-(U - 320) // 224)); 
    for j in range(n):
        x = 224 * j
        win = np.full((48, 320, 3), 127, np.uint8); part = strip[:, x:x + 320]; win[:, :part.shape[1]] = part
        Z = reader_window(W, win.astype(np.float32) / 127.5 - 1)
        lo = 0 if x == 0 else 12
        hi = -(-(U - x) // 4) if x + 320 >= U else 68
        ids += list(Z[lo:hi].argmax(-1))
    out = []; prev = 0
    for l in ids:
        if l != 0 and l != prev: out.append(cs[l - 1])
        prev = l
    return ''.join(out)

# ---------------------------------------------------------------- Walsh (sequency order)
def walsh_sequency(x):
    x = np.array(x, dtype=np.float32, copy=True); n = x.shape[-1]; width = 1
    while width < n:
        blocks = x.reshape(*x.shape[:-1], n // (2 * width), 2, width)
        left = blocks[..., 0, :]; signs = np.where(np.arange(width) % 2 == 0, 1, -1).astype(np.float32)
        right = blocks[..., 1, :] * signs
        x = np.stack((left + right, left - right), axis=-1).reshape(x.shape); width *= 2
    return x / np.sqrt(n)

def band(u, w):
    n, k = w.shape; r = k // 2; up = np.pad(u, [(0, 0)] * (u.ndim - 1) + [(r, r)]); out = np.zeros_like(u)
    for t in range(k): out += w[:, t] * up[..., t:t + n]
    return out

HSCALE = 1.0
def hconv(W, p, x):
    u = walsh_sequency(x) * HSCALE
    g = gelu(band(u, W[p + 'gate_conv']) + W[p + 'gate_bias']); v = band(u, W[p + 'value_conv'])
    return walsh_sequency(band(g * v, W[p + 'out_conv'])) * HSCALE

# ---------------------------------------------------------------- preprocessing
def letterbox(img):
    """img: PIL RGB -> (512x512x3 float in [-1,1], r, h, w)"""
    from PIL import Image
    Wd, H = img.size; r = 512 / max(H, Wd); w = max(1, round(Wd * r)); h = max(1, round(H * r))
    c = np.zeros((512, 512, 3), np.float32)  # padding value 0 after normalisation (assumption)
    c[:h, :w] = np.asarray(img.resize((w, h), Image.BILINEAR), np.float32) / 127.5 - 1
    return c, r, h, w

def mask(h, w, s):
    m = np.zeros((512 // s, 512 // s, 1), np.float32); m[:-(-h // s), :-(-w // s)] = 1; return m

ROPE_PAIR = 'full'
def rope_1d(x, pos, theta=10000.0):
    q = x.shape[-1]; half = q // 2; r = np.arange(half); om = pos[..., None] * theta ** (-2 * r / q)
    c, s = np.cos(om), np.sin(om)
    if ROPE_PAIR == 'half':
        a, b = x[..., :half], x[..., half:]
        return np.concatenate([a * c - b * s, a * s + b * c], -1)
    a, b = x[..., 0::2], x[..., 1::2]; o = np.empty_like(x); o[..., 0::2] = a * c - b * s; o[..., 1::2] = a * s + b * c; return o

def encoder(W, I, h, w, row_first=True):
    m = {s: mask(h, w, s) for s in (2, 4, 8, 16, 32)}
    F = m[2] * rms(conv(I, W['stem/w0'], (2, 2), PAD), W['stem/norm_0/scale']); S = {}
    for j in range(1, 5):
        F = conv(silu(F), W[f'stem/dw_{j}'], (2, 2), PAD, groups=2)
        F = m[2 ** (j + 1)] * rms(F @ W[f'stem/pw_{j}/kernel'], W[f'stem/norm_{j}/scale'])
        S[2 ** (j + 1)] = silu(F)
    X = S[32].copy()  # 16x16x512
    m32 = m[32]
    for b in range(16):
        p = f'body_{b}/'
        Z = rms(X, W[p + 'mix_norm/scale'])
        v = conv(Z, W[p + 'mix/dw_value'], (1, 1), PAD, 2) + W[p + 'mix/b_value']
        g = conv(Z, W[p + 'mix/dw_gate'], (1, 1), PAD, 2) + W[p + 'mix/b_gate']
        X = X + m32 * conv(v * silu(g), W[p + 'mix/dw_down'], (1, 1), PAD, 2)
        H = hconv(W, p + 'hconv/', rms(X, W[p + 'hconv_norm/scale']))
        rc = np.sqrt(((m32 * H) ** 2).sum((0, 1)) + 1e-6); rb = rc.mean()
        G = H + W[p + 'grn/gamma'] * H * rc / (rb + 1e-6) + W[p + 'grn/beta']
        X = X + m32 * G
    Z = np.concatenate([X.reshape(256, 512), W['registers']], 0)
    mz = np.concatenate([m32.reshape(256, 1), np.ones((4, 1), np.float32)], 0)
    ii, jj = np.divmod(np.arange(256), 16)
    levels = [Z]
    for l in range(12):
        p = f'top_{l}/'
        z = rms(Z, W[p + 'attn_norm/scale'])
        q = (z @ W[p + 'self_attn/q_proj/kernel']).reshape(260, 4, 32)
        k = z @ W[p + 'self_attn/k_proj/kernel']; v = z @ W[p + 'self_attn/v_proj/kernel']
        q = rms(q, W[p + 'self_attn/q_norm/scale']); k = rms(k, W[p + 'self_attn/k_norm/scale'])
        def rot(x):
            x = x.copy(); a, bb = (ii, jj) if row_first else (jj, ii)
            x[:256, ..., :16] = rope_1d(x[:256, ..., :16], a.astype(np.float32) if x.ndim == 2 else a.astype(np.float32)[:, None] * 0 + a[:, None])
            return x
        def rope2d(x):
            x = x.copy(); a, bb = (ii, jj) if row_first else (jj, ii)
            if ROPE_PAIR == 'full':
                r8 = np.arange(8); fr = 10000.0 ** (-2 * r8 / 16)
                ang = np.concatenate([a[:, None] * fr, bb[:, None] * fr], -1).astype(np.float32)  # 256 x 16
                c, s_ = np.cos(ang), np.sin(ang)
                if x.ndim == 3: c, s_ = c[:, None], s_[:, None]
                x1, x2 = x[:256, ..., :16].copy(), x[:256, ..., 16:].copy()
                x[:256, ..., :16] = x1 * c - x2 * s_; x[:256, ..., 16:] = x2 * c + x1 * s_
                return x
            if x.ndim == 3:
                x[:256, :, :16] = rope_1d(x[:256, :, :16], a[:, None].astype(np.float32))
                x[:256, :, 16:] = rope_1d(x[:256, :, 16:], bb[:, None].astype(np.float32))
            else:
                x[:256, :16] = rope_1d(x[:256, :16], a.astype(np.float32))
                x[:256, 16:] = rope_1d(x[:256, 16:], bb.astype(np.float32))
            return x
        if ROPE_ON: q = rope2d(q); k = rope2d(k)
        s = np.einsum('phd,jd->hpj', q, k) / np.sqrt(32) + np.where(mz[:, 0] > 0, 0, -1e30)[None, None, :]
        s = np.exp(s - s.max(-1, keepdims=True)); s /= s.sum(-1, keepdims=True)
        a = np.einsum('hpj,jd->phd', s, v).reshape(260, 256)
        A = (sigm(z @ W[p + 'self_attn/gate_proj/kernel']) * a) @ W[p + 'self_attn/out_proj/kernel']
        Z = Z + mz * sigm(W[p + 'attn_gate'][0]) * rms(A, W[p + 'post_attn_norm/scale'])
        Z = Z + mz * hconv(W, p + 'hconv/', rms(Z, W[p + 'hconv_norm/scale']))
        levels.append(Z)
    E = rms(Z[:256], W['enc_norm/scale'])
    for l in range(12 if LEVELS else 0):
        E = E + GATEF(W['level_gates'][l]) * rms(levels[l + LSHIFT][:256], W[f'level_norm_{l}/scale'])
    E = m32.reshape(256, 1) * E
    return E, S, m

LEVELS = True
LSHIFT = 0
GATEF = lambda g: g
ROPE_ON = True
def up2(x): return x.repeat(2, 0).repeat(2, 1)

def resblock(W, F, dw, norm, pw):
    return F + conv(silu(rms(F, W[norm])), W[dw], (1, 1), PAD, 2) @ W[pw]

def neck(W, E, S):
    d = 'dense/'
    T = up2(E.reshape(16, 16, 512) @ W[d + 'coarse/kernel']) + S[16] @ W[d + 'mid/kernel']
    T = resblock(W, T, d + 'neck_dw', d + 'neck_norm/scale', d + 'neck_pw/kernel')
    F = up2(T) + S[8] @ W[d + 'fine/kernel']
    for i in range(3): F = resblock(W, F, d + f'dw_{i}', d + f'block_norm_{i}/scale', d + f'pw_{i}/kernel')
    return silu(rms(F, W[d + 'final_norm/scale']))
