# learned embeddings of a REAL tree (our docs+crates folders) at equal dimension: Poincare vs Euclidean vs simply storing the parent
import os,numpy as np,time,sys
rng=np.random.default_rng(0)
nodes={'':0};par=[-1]
R='/home/user/nexus-engine'
import subprocess
for f in subprocess.run(['git','-C',R,'ls-files','docs/features','docs/commands','docs/track2','docs/research','crates','site/content'],capture_output=True,text=True).stdout.split('\n')[::4]:
    p=''
    for s in f.split('/'):
        q=p+'/'+s
        if q not in nodes: nodes[q]=len(par);par.append(nodes[p])
        p=q
par=np.array(par);n=len(par);E=np.array([(i,par[i]) for i in range(1,n)])
nb=[set() for _ in range(n)]
for a,b in E: nb[a].add(b);nb[b].add(a)
def dist(X,Y,h):
    d2=((X-Y)**2).sum(-1)
    if not h: return np.sqrt(d2+1e-9)
    return np.arccosh(1+2*d2/((1-(X**2).sum(-1))*(1-(Y**2).sum(-1)))+1e-9)
def train(h,dim,ep=300,K=20,lr=None):
    X=rng.uniform(-1e-2,1e-2,(n,dim));B=256;m=np.zeros_like(X);v=np.zeros_like(X);t=0
    P=np.concatenate([E,E[:,::-1]])
    for e in range(ep):
        rng.shuffle(P)
        for i in range(0,len(P),B):
            b=P[i:i+B];u=b[:,0];C=np.concatenate([b[:,1:],rng.integers(0,n,(len(b),K))],1)
            U=X[u][:,None];V=X[C];d2=((U-V)**2).sum(-1)
            if h:
                al=1-(U**2).sum(-1);be=1-(V**2).sum(-1);g=1+2*d2/(al*be)+1e-9;D=np.arccosh(g);c=1/np.sqrt(g*g-1+1e-12)
                dU=(4*(U-V)/(al*be)[...,None]+4*(d2/(al*al*be))[...,None]*U)*c[...,None];dV=(4*(V-U)/(al*be)[...,None]+4*(d2/(al*be*be))[...,None]*V)*c[...,None]
            else:
                D=np.sqrt(d2+1e-9);dU=(U-V)/D[...,None];dV=-dU
            s=np.exp(-(D-D.min(1,keepdims=True)));s/=s.sum(1,keepdims=True);w=-s;w[:,0]+=1
            G=np.zeros_like(X);np.add.at(G,u,(w[...,None]*dU).sum(1));np.add.at(G,C,w[...,None]*dV)
            if h: G*=((1-(X**2).sum(1,keepdims=True))**2)/4
            t+=1;m=.9*m+.1*G;v=.99*v+.01*(G*G)
            step=(.02 if h else float(sys.argv[3]))*(1-e/ep*.9)
            X-=step*(m/(1-.9**t))/(np.sqrt(v/(1-.99**t))+1e-8)*(((1-(X**2).sum(1,keepdims=True))) if h else 1)
            if h:
                r=np.linalg.norm(X,axis=1,keepdims=True);X=np.where(r>.99999,X/r*.99999,X)
    ap=[]
    for i in range(n):
        D=dist(X[i],X,h);D[i]=1e9;o=np.argsort(D);r=np.isin(o,list(nb[i]));p=np.flatnonzero(r)+1;ap.append(np.mean(np.arange(1,len(p)+1)/p))
    return np.mean(ap)
h=int(sys.argv[1]);dim=int(sys.argv[2]);t=time.time();print('poincare' if h else 'euclid  ',dim,'nodes',n,'MAP %.3f'%train(h,dim),'%.0fs'%(time.time()-t),flush=True)
