# =============================================================================
# File: scripts/research/mirage/cact.py
# Purpose: Clean-room reader for the documented `.cact` container and the CQ ("Cactus Quants") codec, from the format
#          description in the Apache-2.0 cactus-compute repository. Used to prove the native Rust codec is bit-exact.
# Inputs:  mirage.cact (untrusted bytes; offsets come from its directory). Research tool; not shipped.
# Security: struct-based parsing of a local file; no code execution from file content.
# Dependencies: numpy.
# =============================================================================
import struct, numpy as np
HDR = "<48If"; REC = "<BBHIIIIQQII"
def read(path):
    raw = open(path, 'rb').read(); h = struct.unpack_from(HDR, raw, 0)
    tag, n, cbn = h[:3]; off = struct.calcsize(HDR)
    cb = np.frombuffer(raw[off:off + 4 * cbn], np.float32); off += 4 * cbn
    recs = []
    for i in range(n):
        r = struct.unpack_from(REC, raw, off); off += struct.calcsize(REC)
        recs.append(dict(dtype=r[0], ndim=r[1], shape=r[3:3 + r[1]], offset=r[7], nbytes=r[8], group=r[9], bits=r[10]))
    return raw, h, cb, recs
if __name__ == '__main__':
    import os, sys; raw, h, cb, recs = read(os.path.join(os.environ.get('MIRAGE_DIR', 'mirage'), 'mirage.cact'))
    print(hex(h[0]), 'n', h[1], 'cbn', h[2], 'hdr', h[3:49])
    for i, r in enumerate(recs): print(i, r['dtype'], r['shape'], r['nbytes'], r['group'], r['bits'])

def hadamard(n):
    H = np.array([[1.0]], np.float32)
    while H.shape[0] < n: H = np.block([[H, H], [H, -H]])
    return (H / np.sqrt(n)).astype(np.float32)

def codebook(cb, bits):
    off = {2: 0, 3: 4, 4: 12}[bits]; return cb[off:off + (1 << bits)]

def unpack_cq(raw, rec, cb):
    out, ind = rec['shape']; g = rec['group']; bits = rec['bits']; inp = -(-ind // g) * g
    blob = raw[rec['offset']:rec['offset'] + rec['nbytes']]; npk = out * inp * bits // 8
    pk = np.frombuffer(blob[:npk], np.uint8).reshape(out, inp // 8, bits).astype(np.uint64)
    word = np.zeros(pk.shape[:-1], np.uint64)
    for b in range(bits): word |= pk[..., b] << np.uint64(8 * b)
    idx = np.stack([(word >> np.uint64(i * bits)) & np.uint64((1 << bits) - 1) for i in range(8)], -1).reshape(out, inp).astype(int)
    norms = np.frombuffer(blob[npk:], np.float16).reshape(out, inp // g).astype(np.float32)
    unit = codebook(cb, bits)[idx].reshape(out, inp // g, g)
    return ((unit * norms[..., None]) @ hadamard(g)).reshape(out, inp)[:, :ind]

def quant_cq(w_out_in, bits, cb, g=128):
    """CQ fake-quant of a logical [out,in] matrix (documented scheme): rotate groups by H, L2-normalise,
    nearest codebook level, FP16 norm, rotate back."""
    out, ind = w_out_in.shape; pad = (-ind) % g; wp = np.pad(w_out_in, ((0, 0), (0, pad)))
    G = wp.reshape(out, -1, g).astype(np.float32); H = hadamard(g); rot = G @ H
    nrm = np.sqrt((rot ** 2).sum(-1, keepdims=True)); unit = rot / np.maximum(nrm, 1e-12)
    c = codebook(cb, bits); idx = np.abs(unit[..., None] - c).argmin(-1)
    nrm = nrm.astype(np.float16).astype(np.float32)
    return ((c[idx] * nrm) @ H).reshape(out, -1)[:, :ind]
