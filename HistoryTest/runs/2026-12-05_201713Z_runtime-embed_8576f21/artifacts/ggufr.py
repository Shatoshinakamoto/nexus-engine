"""Minimal read-only GGUF reader (test tool): metadata + tensors (F32/F16 only)."""
import struct, numpy as np
T={0:'B',1:'b',2:'H',3:'h',4:'I',5:'i',6:'f',7:'?',10:'Q',11:'q',12:'d'}
def read(path):
    f=open(path,'rb')
    def r(fmt): return struct.unpack('<'+fmt,f.read(struct.calcsize('<'+fmt)))
    def s(): n,=r('Q'); return f.read(n).decode('utf8','surrogateescape')
    def val(t):
        if t==8: return s()
        if t==9:
            et,n=r('IQ'); return [val(et) for _ in range(n)]
        return r(T[t])[0]
    magic,ver,nt,nkv=r('4sIQQ')
    meta={}
    for _ in range(nkv):
        k=s(); t,=r('I'); meta[k]=val(t)
    infos=[]
    for _ in range(nt):
        n=s(); nd,=r('I'); dims=r('Q'*nd); ty,=r('I'); off,=r('Q'); infos.append((n,dims,ty,off))
    align=meta.get('general.alignment',32)
    base=(f.tell()+align-1)//align*align
    mm=np.memmap(path,dtype=np.uint8,mode='r')
    ten={}
    for n,dims,ty,off in infos:
        cnt=int(np.prod(dims)); dt={0:np.float32,1:np.float16}[ty]
        a=np.frombuffer(mm,dtype=dt,count=cnt,offset=base+off).astype(np.float64)
        ten[n]=a.reshape(tuple(reversed(dims)))
    return meta,ten
