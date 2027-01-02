import json,hashlib,re
W='/tmp/dp/tt/proof/'
o,c=[json.load(open(W+t+'.json')) for t in('one','cut')]
def flat(d,p=''):
    r={}
    for k,v in d.items(): r.update(flat(v,p+k+'.')) if isinstance(v,dict) else r.__setitem__(p+k,v)
    return r
a,b=flat(o),flat(c); print('run.json fields:',len(a),' different:',{k:(a[k],b.get(k)) for k in a if a[k]!=b.get(k)})
x,y=[open(W+t+'.nxu','rb').read() for t in('one','cut')]
h=[re.search(rb'body_sha256[^0-9a-f]{1,80}?([0-9a-f]{64})',z) for z in(x,y)]
print('body_sha256',*[m and m[1].decode() for m in h],'EQUAL' if h[0][1]==h[1][1] else 'DIFFERENT'); print('sizes',len(x),len(y))
