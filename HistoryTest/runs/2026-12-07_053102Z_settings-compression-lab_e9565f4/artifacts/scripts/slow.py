import pyppmd,brotli,zstandard,time,json,zlib
DICT=open('/home/user/nexus-engine/claude-rust/core/src/settings_dict/v1.txt','rb').read()
def t(f):
    t0=time.perf_counter(); r=f(); return r,time.perf_counter()-t0
rows=[]
for s in ['S0','S1','S2v','S3']:
    src=open(s+'.json','rb').read()
    out={'sample':s,'bytes':len(src)}
    c=zlib.compressobj(9,zlib.DEFLATED,-15,9,zdict=DICT); z=c.compress(src)+c.flush(); out['deflate+dict(v1)']=len(z)
    out['brotli q11 (built-in dict)']=len(brotli.compress(src,quality=11,lgwin=24))
    zd=zstandard.ZstdCompressionDict(DICT,dict_type=zstandard.DICT_TYPE_RAWCONTENT)
    zc=zstandard.ZstdCompressor(level=22,dict_data=zd); zz=zc.compress(src); assert zstandard.ZstdDecompressor(dict_data=zd).decompress(zz)==src
    out['zstd-22+dict(v1)']=len(zz)
    for order in (6,16,64):
        (enc,te)=t(lambda: pyppmd.compress(src,max_order=order)); (dec,td)=t(lambda: pyppmd.decompress(enc,max_order=order)); assert dec==src
        out[f'PPMd order {order}']=len(enc)
    # PPMd primed with dict: compress dict+src, subtract cost of dict alone (decoder also primes) -- estimate
    for order in (16,):
        a=pyppmd.compress(DICT+src,max_order=order); b=pyppmd.compress(DICT,max_order=order)
        out[f'PPMd o{order} primed with dict (est)']=len(a)-len(b)
    rows.append(out); print(out)
json.dump(rows,open('slow-results.json','w'),indent=1)
