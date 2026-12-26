import json,numpy as np,time,sqlite3,re,sys
def hil(P,bits=10):
    X=[P[:,i].astype(np.int64).copy() for i in range(3)];M=1<<(bits-1);Q=M
    while Q>1:
        p=Q-1
        for i in range(3):
            c=(X[i]&Q)>0;t=(X[0]^X[i])&p;X0=np.where(c,X[0]^p,X[0]^t);X[i]=np.where(c,X[i],X[i]^t) if i else X0;X[0]=X0
        Q>>=1
    for i in(1,2):X[i]^=X[i-1]
    t=np.zeros_like(X[0]);Q=M
    while Q>1:t=np.where(X[2]&Q,t^(Q-1),t);Q>>=1
    X=[x^t for x in X];k=np.zeros_like(t)
    for b in range(bits-1,-1,-1):
        for x in X:k=(k<<1)|((x>>b)&1)
    return k
def mor(P,bits=10):
    k=np.zeros(len(P),np.int64)
    for b in range(bits-1,-1,-1):
        for i in range(3):k=(k<<1)|((P[:,i].astype(np.int64)>>b)&1)
    return k
for n in('dev','docs-nexus-p2p-ide'):
    ps=[json.loads(l) for l in open(n+'-p.jsonl')];qs=[json.loads(l) for l in open(n+'-q.jsonl')];A=np.load(n+'-p.npy');Qv=np.load(n+'-q.npy')
    if len(A)<1: continue
    N=len(A);src=[p['source'] for p in ps];S=Qv@A.T;ex=np.argsort(-S,1,kind='stable')[:,:10]
    hit=lambda L,k=4:np.mean([any(src[j]==q['source'] for j in l[:k]) for l,q in zip(L,qs)])
    rec=lambda L:np.mean([len(set(a)&set(b[:10]))/10 for a,b in zip(ex,L)])
    def rer(C):return [np.array(c)[np.argsort(-S[i,c],kind='stable')][:10] for i,c in enumerate(C)]
    print('==',n,N,len(qs));print('exact f32  %d B/vec hit@4 %.3f'%(1536,hit(ex)))
    # Poincare ball: exp map of unit vectors
    u=np.tanh(.5)*A;w=np.tanh(.5)*Qv;D=((w**2).sum(1)[:,None]+(u**2).sum(1)[None]-2*w@u.T)/((1-(w**2).sum(1))[:,None]*(1-(u**2).sum(1))[None]);h=np.argsort(D,1,kind='stable')[:,:10];print('poincare(exp map) same top10: %.4f'%rec(h))
    b=np.sign(A);bq=np.sign(Qv);H=bq@b.T
    for m in(40,100):
        c=np.argpartition(-H,m,1)[:,:m];r=rer(c);print('binary 48 B + rerank %d (%.1f%% scanned exactly): recall@10 %.3f hit@4 %.3f'%(m,100*m/N,rec(r),hit(r)))
    mu=A.mean(0);V=np.linalg.svd(A-mu,full_matrices=False)[2][:3];G=(A-mu)@V.T;g=(Qv-mu)@V.T;lo,hi=G.min(0),G.max(0);q=lambda x:np.clip((x-lo)/(hi-lo)*1023,0,1023)
    print('PCA3 variance kept %.3f'%(((G**2).sum())/((A-mu)**2).sum()))
    for nm,f in(('hilbert3d',hil),('morton3d',mor)):
        k=f(q(G));o=np.argsort(k);pos=np.searchsorted(k[o],f(q(g)))
        for m in(100,400):
            C=[o[max(0,min(p-m//2,N-m)):][:m] for p in pos];r=rer(C);print('%s window %d: recall@10 %.3f hit@4 %.3f'%(nm,m,rec(r),hit(r)))
    db=sqlite3.connect(':memory:');db.execute('create virtual table f using fts5(t)');db.executemany('insert into f(rowid,t) values(?,?)',[(i,p['text']) for i,p in enumerate(ps)])
    stop=set('the a an of to in is was were are and or for on at by with what which who when where how did does do from that this it as be'.split())
    B=[]
    for x in qs:
        t=[w for w in dict.fromkeys(re.findall(r'\w+',x['text'].lower())) if w not in stop][:32];B.append([r[0] for r in db.execute('select rowid from f where f match ? order by rank limit 50',(' OR '.join(f'"{w}"' for w in t),))] if t else [])
    print('bm25 hit@1 %.3f hit@4 %.3f'%(hit(B,1),hit(B)));E50=np.argsort(-S,1)[:,:50];F=[]
    for b1,e in zip(B,E50):
        s={}
        for l in(b1,e):
            for i,j in enumerate(l):s[j]=s.get(j,0)+1/(20+i)
        F.append(sorted(s,key=s.get,reverse=True)[:10])
    print('embed hit@1 %.3f | bm25+embed RRF hit@1 %.3f hit@4 %.3f'%(hit(ex,1),hit(F,1),hit(F)))
