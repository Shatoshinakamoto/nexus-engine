# =============================================================================
# File: scripts/research/mirage/cq_vs_q2a.py
# Purpose: Measures reconstruction error of Cactus's CQ 2/3-bit scheme vs NEXUS's Q2A cold-expert format
#          (crates/nexus-runtime/src/neuro_elastic.rs, re-expressed in NumPy) on Mirage's weights and synthetic
#          matrices. Feeds docs/research/mirage-vision-techniques-study.md section 3. Research tool; not shipped.
# Inputs:  $MIRAGE_DIR/{mirage.safetensors, mirage.cact}. Outputs: a few lines on stdout.
# Security: local files only; no network; no code from file content.
# =============================================================================
"""Compare 2-bit schemes on real weights: CQ2 (Cactus: Hadamard-128 + norm + Lloyd-Max, 2.125 bpw) vs
NEXUS Q2A (32-blocks affine 2-bit with LS refinement, f16 scale+min, 3.0 bpw) vs plain RTN affine-32."""
import os, sys, numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cact, mirage_np as M
MD = os.environ.get('MIRAGE_DIR', 'mirage')
raw,h,cb,recs=cact.read(os.path.join(MD, 'mirage.cact'))
W,_=M.load(os.path.join(MD, 'mirage.safetensors'))
def q2a(x):
    x=x.reshape(-1,32); lo=x.min(1,keepdims=True); hi=x.max(1,keepdims=True); m=lo; d=(hi-lo)/3
    for _ in range(3):
        idd=np.where(d>0,1/np.where(d>0,d,1),0); q=np.clip(np.round((x-m)*idd),0,3)
        n=32; sq=q.sum(1,keepdims=True); sqq=(q*q).sum(1,keepdims=True); sx=x.sum(1,keepdims=True); sqx=(q*x).sum(1,keepdims=True)
        det=n*sqq-sq*sq; ok=np.abs(det)>=1e-12
        dn=np.where(ok,(n*sqx-sq*sx)/np.where(ok,det,1),d); mn=np.where(ok,(sx-dn*sq)/n,m)
        bad=dn<0; d=np.where(bad,(hi-lo)/3,dn); m=np.where(bad,lo,mn)
    d=d.astype(np.float16).astype(np.float32); m=m.astype(np.float16).astype(np.float32)
    idd=np.where(d>0,1/np.where(d>0,d,1),0); q=np.clip(np.round((x-m)*idd),0,3)
    return (m+d*q).reshape(-1)
def rel(a,b): return float(np.linalg.norm(a-b)/np.linalg.norm(b))
rows=[]
names=[f'top_{l}/self_attn/{p}/kernel' for l in range(12) for p in ['q_proj','k_proj','v_proj','gate_proj','out_proj']]
names+=[f'stack/layers/block/self_attn/q_proj/kernel']
acc={'cq2':[], 'q2a':[]}
for n in names[:60]:
    w=W[n].T.astype(np.float32)  # [out,in]
    c=cact.quant_cq(w,2,cb); a=q2a(w.reshape(-1)).reshape(w.shape)
    acc['cq2'].append(rel(c,w)); acc['q2a'].append(rel(a,w))
g=np.random.RandomState(0).randn(512,512).astype(np.float32)
print('mirage encoder attention (60 matrices) rel. Frobenius error: CQ2 %.3f (2.125 bpw)  Q2A %.3f (3.0 bpw)'%(np.mean(acc['cq2']),np.mean(acc['q2a'])))
print('gaussian 512x512: CQ2 %.3f  Q2A %.3f'%(rel(cact.quant_cq(g,2,cb),g), rel(q2a(g.reshape(-1)).reshape(g.shape),g)))
# heavy-tailed (laplace + outliers) like LLM weights
t=np.random.RandomState(1).laplace(size=(512,512)).astype(np.float32); t[:, ::97]*=8
print('heavy-tailed 512x512: CQ2 %.3f  Q2A %.3f'%(rel(cact.quant_cq(t,2,cb),t), rel(q2a(t.reshape(-1)).reshape(t.shape),t)))
print('equal-budget check, CQ3 (3.125 bpw):  mirage attn %.3f  gaussian %.3f  heavy-tailed %.3f' % (
    np.mean([rel(cact.quant_cq(W[n].T.astype(np.float32),3,cb),W[n].T) for n in names[:60]]),
    rel(cact.quant_cq(g,3,cb),g), rel(cact.quant_cq(t,3,cb),t)))
