"""bert_ref.py -- independent float64 NumPy reference for NRT-2b (BERT-family encoders). Test tool, not shipped.

Reads a llama.cpp `bert` / `nomic-bert` GGUF with its own minimal reader (ggufr.py), tokenizes with its own
implementation of Hugging Face BasicTokenizer + WordPiece rules, runs the encoder in float64 following the
Hugging Face BertModel / NomicBertModel formulas, pools (mean or CLS) and L2-normalises.
Usage: python3 -I bert_ref.py MODEL.gguf OUT.json   (texts are built in below)
       python3 -I bert_ref.py --hf HF_DIR OUT.json   (a Hugging Face BERT folder: model.safetensors + vocab.txt +
                                                       config.json; fully independent of any GGUF conversion)
"""
import json, math, sys, unicodedata
import numpy as np
sys.path.insert(0, __import__('os').path.dirname(__file__))
import ggufr

TEXTS = [
    "search_query: What is the capital of France?",
    "search_document: Paris is the capital and largest city of France.",
    "search_document: The mitochondria is the powerhouse of the cell.",
    "search_document: Bananas are rich in potassium, which helps muscles work.",
    "search_query: Which fruit has a lot of potassium?",
    "search_query: What part of a cell makes energy?",
    "Héllo, WORLD!! naïve café -- 東京 tokenizer's un-tokenizable supercalifragilisticexpialidocious 12345.67",
    "x" * 120,
]

def is_punct(ch):
    cp = ord(ch)
    if 33 <= cp <= 47 or 58 <= cp <= 64 or 91 <= cp <= 96 or 123 <= cp <= 126:
        return True
    return unicodedata.category(ch).startswith('P')

def is_cjk(cp):
    return (0x4E00 <= cp <= 0x9FFF or 0x3400 <= cp <= 0x4DBF or 0x20000 <= cp <= 0x2A6DF or 0x2A700 <= cp <= 0x2B73F
            or 0x2B740 <= cp <= 0x2B81F or 0x2B820 <= cp <= 0x2CEAF or 0xF900 <= cp <= 0xFAFF or 0x2F800 <= cp <= 0x2FA1F)

def basic(text):
    out = []
    for ch in text:
        cp = ord(ch)
        if cp == 0 or cp == 0xFFFD:
            continue
        if ch in "\t\n\r" or unicodedata.category(ch) == 'Zs':
            out.append(' '); continue
        if unicodedata.category(ch) in ('Cc', 'Cf'):
            continue
        out.append(f' {ch} ' if is_cjk(cp) else ch)
    words = []
    for w in ''.join(out).split():
        w = ''.join(c for c in unicodedata.normalize('NFD', w.lower()) if unicodedata.category(c) != 'Mn')
        cur = ''
        for c in w:
            if is_punct(c):
                if cur: words.append(cur); cur = ''
                words.append(c)
            else:
                cur += c
        if cur: words.append(cur)
    return words

def wordpiece(words, vocab, unk):
    ids = []
    for w in words:
        if len(w) > 100:
            ids.append(unk); continue
        start, pieces, bad = 0, [], False
        while start < len(w):
            end, cur = len(w), None
            while start < end:
                sub = w[start:end] if start == 0 else '##' + w[start:end]
                if sub in vocab:
                    cur = vocab[sub]; break
                end -= 1
            if cur is None:
                bad = True; break
            pieces.append(cur); start = end
        ids.extend([unk] if bad else pieces)
    return ids

def layer_norm(x, w, b, eps):
    m = x.mean(-1, keepdims=True); v = ((x - m) ** 2).mean(-1, keepdims=True)
    return (x - m) / np.sqrt(v + eps) * w + b

def gelu_erf(x):
    import os
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'pylib'))
    from scipy.special import erf
    return 0.5 * x * (1.0 + erf(x / math.sqrt(2.0)))

def read_hf(d):
    """Hugging Face BertModel folder -> (meta, tensors) under the GGUF names used below, plus the vocab.txt map."""
    import os, struct
    cfg = json.load(open(os.path.join(d, 'config.json')))
    raw = open(os.path.join(d, 'model.safetensors'), 'rb').read()
    n, = struct.unpack('<Q', raw[:8]); hdr = json.loads(raw[8:8 + n]); base = 8 + n
    dt = {'F32': np.float32, 'F16': np.float16}
    src = {}
    for k, v in hdr.items():
        if k == '__metadata__' or v['dtype'] not in dt: continue  # position_ids buffer (I64) is not a weight
        a, b = v['data_offsets']
        src[k] = np.frombuffer(raw[base + a:base + b], dtype=dt[v['dtype']]).astype(np.float64).reshape(v['shape'])
    pre = 'bert.' if any(k.startswith('bert.') for k in src) else ''
    g = lambda k: src[pre + k]
    t = {'token_embd.weight': g('embeddings.word_embeddings.weight'),
         'position_embd.weight': g('embeddings.position_embeddings.weight'),
         'token_types.weight': g('embeddings.token_type_embeddings.weight'),
         'token_embd_norm.weight': g('embeddings.LayerNorm.weight'), 'token_embd_norm.bias': g('embeddings.LayerNorm.bias')}
    names = {'attn_q': 'attention.self.query', 'attn_k': 'attention.self.key', 'attn_v': 'attention.self.value',
             'attn_output': 'attention.output.dense', 'attn_output_norm': 'attention.output.LayerNorm',
             'ffn_up': 'intermediate.dense', 'ffn_down': 'output.dense', 'layer_output_norm': 'output.LayerNorm'}
    for i in range(cfg['num_hidden_layers']):
        for ours, theirs in names.items():
            for wb in ('weight', 'bias'):
                t[f'blk.{i}.{ours}.{wb}'] = g(f'encoder.layer.{i}.{theirs}.{wb}')
    vocab = {}
    for i, line in enumerate(open(os.path.join(d, 'vocab.txt'), encoding='utf8')):
        vocab.setdefault(line.rstrip('\n'), i)
    meta = {'general.architecture': 'bert', 'bert.block_count': cfg['num_hidden_layers'], 'bert.embedding_length': cfg['hidden_size'],
            'bert.attention.head_count': cfg['num_attention_heads'], 'bert.attention.layer_norm_epsilon': cfg['layer_norm_eps'],
            'bert.pooling_type': 1, 'tokenizer.ggml.unknown_token_id': vocab['[UNK]'],
            'tokenizer.ggml.cls_token_id': vocab['[CLS]'], 'tokenizer.ggml.seperator_token_id': vocab['[SEP]']}
    return meta, t, vocab

def main(path, out):
    if path.startswith('--hf='):
        meta, t, vocab = read_hf(path[5:])
    else:
        meta, t = ggufr.read(path)
        vocab = {}
        for i, tok in enumerate(meta['tokenizer.ggml.tokens']):
            orig = tok if (tok.startswith('[') and tok.endswith(']')) else (tok[1:] if tok.startswith('▁') else '##' + tok)
            vocab.setdefault(orig, i)
    fam = meta['general.architecture']
    unk = meta['tokenizer.ggml.unknown_token_id']
    cls = meta.get('tokenizer.ggml.cls_token_id', meta.get('tokenizer.ggml.bos_token_id'))
    sep = meta.get('tokenizer.ggml.seperator_token_id', meta.get('tokenizer.ggml.eos_token_id'))
    L = meta[f'{fam}.block_count']; H = meta[f'{fam}.embedding_length']; nh = meta[f'{fam}.attention.head_count']
    eps = meta.get(f'{fam}.attention.layer_norm_epsilon', 1e-12); hd = H // nh
    pooling = {1: 'mean', 2: 'cls'}[meta[f'{fam}.pooling_type']]
    res = {'family': fam, 'pooling': pooling, 'texts': TEXTS, 'ids': [], 'vecs': []}
    for text in TEXTS:
        ids = [cls] + wordpiece(basic(text), vocab, unk) + [sep]
        n = len(ids)
        x = t['token_embd.weight'][ids].copy()
        if 'token_types.weight' in t: x += t['token_types.weight'][0]
        if 'position_embd.weight' in t: x += t['position_embd.weight'][:n]
        x = layer_norm(x, t['token_embd_norm.weight'], t['token_embd_norm.bias'], eps)
        if fam == 'nomic-bert':
            theta = meta.get(f'{fam}.rope.freq_base', 1000.0)
            inv = theta ** (-np.arange(0, hd, 2) / hd)
            ang = np.arange(n)[:, None] * inv[None, :]
            cos, sin = np.cos(ang), np.sin(ang)
        def lin(name, v):
            y = v @ t[f'{name}.weight'].T
            return y + t[f'{name}.bias'] if f'{name}.bias' in t else y
        for i in range(L):
            p = f'blk.{i}.'
            if fam == 'nomic-bert':
                qkv = lin(p + 'attn_qkv', x); q, k, v = qkv[:, :H], qkv[:, H:2*H], qkv[:, 2*H:]
            else:
                q, k, v = lin(p + 'attn_q', x), lin(p + 'attn_k', x), lin(p + 'attn_v', x)
            q = q.reshape(n, nh, hd).transpose(1, 0, 2); k = k.reshape(n, nh, hd).transpose(1, 0, 2)
            v = v.reshape(n, nh, hd).transpose(1, 0, 2)
            if fam == 'nomic-bert':
                def rot(z):
                    a, b = z[..., :hd//2], z[..., hd//2:]
                    return np.concatenate([a * cos - b * sin, b * cos + a * sin], -1)
                q, k = rot(q), rot(k)
            s = q @ k.transpose(0, 2, 1) / math.sqrt(hd)
            s = np.exp(s - s.max(-1, keepdims=True)); s /= s.sum(-1, keepdims=True)
            a = (s @ v).transpose(1, 0, 2).reshape(n, H)
            x = layer_norm(x + lin(p + 'attn_output', a), t[p + 'attn_output_norm.weight'], t[p + 'attn_output_norm.bias'], eps)
            up = lin(p + 'ffn_up', x)
            if fam == 'nomic-bert':
                g = lin(p + 'ffn_gate', x); act = g / (1 + np.exp(-g)) * up
            else:
                act = gelu_erf(up)
            x = layer_norm(x + lin(p + 'ffn_down', act), t[p + 'layer_output_norm.weight'], t[p + 'layer_output_norm.bias'], eps)
        vec = x.mean(0) if pooling == 'mean' else x[0]
        vec = vec / np.linalg.norm(vec)
        res['ids'].append([int(i) for i in ids]); res['vecs'].append([float(z) for z in vec])
        print(n, text[:50], flush=True)
    json.dump(res, open(out, 'w'))

if __name__ == '__main__':
    if sys.argv[1] == '--hf':
        main('--hf=' + sys.argv[2], sys.argv[3])
    else:
        main(sys.argv[1], sys.argv[2])
