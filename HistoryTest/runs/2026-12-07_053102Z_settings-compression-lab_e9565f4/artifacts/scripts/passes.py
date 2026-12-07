import json,zlib,lzma,bz2,time,sys
DICT=open('/home/user/nexus-engine/claude-rust/core/src/settings_dict/v1.txt','rb').read()
def dz(b,d=None):
    c=zlib.compressobj(9,zlib.DEFLATED,-15,9,**({'zdict':d} if d else {}));return c.compress(b)+c.flush()
def iz(b,d=None):
    o=zlib.decompressobj(-15,**({'zdict':d} if d else {}));return o.decompress(b)+o.flush()
codecs={
 'deflate':(lambda b:dz(b),lambda b:iz(b)),
 'deflate+dict(first pass)':(None,None),
 'xz':(lambda b:lzma.compress(b,format=lzma.FORMAT_RAW,filters=[{"id":lzma.FILTER_LZMA2,"preset":9|lzma.PRESET_EXTREME}]),lambda b:lzma.decompress(b,format=lzma.FORMAT_RAW,filters=[{"id":lzma.FILTER_LZMA2}])),
 'bz2':(lambda b:bz2.compress(b,9),bz2.decompress)}
res={}
for name in ['S1','S2','S3']:
    src=open(name+'.json','rb').read(); res[name]={'bytes':len(src),'chains':{}}
    for cn,(enc,dec) in codecs.items():
        cur=src; sizes=[]; t0=time.perf_counter(); stack=[]
        for p in range(1,65):
            if cn.startswith('deflate+dict'):
                nxt=dz(cur,DICT) if p==1 else dz(cur); stack.append((p==1))
            else: nxt=enc(cur)
            cur=nxt; sizes.append(len(cur))
        te=time.perf_counter()-t0
        # decode all 64 back
        t0=time.perf_counter(); x=cur
        for p in range(64,0,-1):
            if cn.startswith('deflate+dict'): x=iz(x,DICT) if p==1 else iz(x)
            else: x=dec(x)
        td=time.perf_counter()-t0
        assert x==src, (name,cn)
        best=min(range(64),key=lambda i:sizes[i])
        res[name]['chains'][cn]={'pass_sizes':[sizes[i] for i in (0,1,2,3,7,15,31,63)],'best_pass':best+1,'best_bytes':sizes[best],'encode_s_64':round(te,4),'decode_s_64':round(td,4),'byte_exact':True}
for n,r in res.items():
    print(n,r['bytes'])
    for c,v in r['chains'].items(): print('  %-26s passes 1,2,3,4,8,16,32,64 -> %s  best pass %d = %d B; 64-pass enc %.3fs dec %.3fs exact'%(c,v['pass_sizes'],v['best_pass'],v['best_bytes'],v['encode_s_64'],v['decode_s_64']))
json.dump(res,open('passes-results.json','w'),indent=1)
