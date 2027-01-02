import json,sys,numpy as np,onnxruntime as ort,time
from tokenizers import Tokenizer
T=Tokenizer.from_file('tok.json');T.enable_truncation(192);T.enable_padding()
S=ort.InferenceSession('mini.onnx',providers=['CPUExecutionProvider'])
def emb(x):
    o=np.argsort([len(t) for t in x]);out=np.zeros((len(x),384),'f4')
    for i in range(0,len(x),64):
        ix=o[i:i+64];e=T.encode_batch([x[j] for j in ix]);a=np.array([q.ids for q in e]);m=np.array([q.attention_mask for q in e])
        h=S.run(None,{'input_ids':a,'attention_mask':m,'token_type_ids':[REDACTED:secret];v=(h*m[...,None]).sum(1)/m.sum(1,keepdims=True);out[ix]=v/np.linalg.norm(v,axis=1,keepdims=True)
    return out
t=time.time()
for n in sys.argv[1:]:
    for k in 'pq':
        r=[json.loads(l) for l in open(f'{n}-{k}.jsonl')];np.save(f'{n}-{k}.npy',emb([x['text'] for x in r]))
    print(n,time.time()-t)
