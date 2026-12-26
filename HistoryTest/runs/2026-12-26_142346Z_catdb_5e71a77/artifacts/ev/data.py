import json,random,re,os
def w(n,ps,qs):
    for x,y in(('p',ps),('q',qs)): open(f'/tmp/lab/{n}-{x}.jsonl','w').write('\n'.join(map(json.dumps,y)))
    print(n,len(ps),len(qs),len({p['category'] for p in ps}))
slug=lambda t:re.sub(r'[^a-z0-9]+','-',t.lower()).strip('-')[:48] or 'x'
def squad(f,arts,nq,seed,name):
    d=json.load(open(f))['data']; d=[d[i] for i in arts(len(d))]; ps=[];qs=[];seen=set()
    for a in d:
        for i,p in enumerate(a['paragraphs']):
            if p['context'] in seen: continue
            seen.add(p['context']); s=f"{a['title']}#{i}"; c=slug(a['title']); ps.append(dict(category=c,source=s,text=p['context']))
            for q in p['qas']: qs.append(dict(text=q['question'],source=s,category=c))
    random.Random(seed).shuffle(qs); w(name,ps,qs[:nq])
squad('/tmp/lab/squad-train.json',lambda n:range(0,60),1500,1,'tune')
squad('/tmp/lab/squad-dev.json',lambda n:range(n),3000,2,'dev')
squad('/tmp/lab/squad-train.json',lambda n:range(60,n),3000,3,'big')
# our docs: folder tree as categories, index descriptions as queries
for repo in('nexus-engine','nexus-p2p-network','nexus-p2p-ide'):
    R=f'/home/user/{repo}/docs'; idx=open(R+'/README.md').read(); ps=[];have=set()
    for dp,dn,fs in os.walk(R):
        for f in fs:
            rel=os.path.relpath(os.path.join(dp,f),R)
            if not f.endswith('.md') or f in('README.md','CHANGELOG.md','SECURITY-LOG.md') or 'universal-' in rel or 'UNIVERSAL-' in rel: continue
            t=open(os.path.join(dp,f),errors='ignore').read(); have.add(rel)
            cat='/'.join(slug(x) for x in rel.split('/')[:-1][:6]) or 'root'
            buf='';ch=[]
            for para in t.split('\n\n'):
                if len(buf)+len(para)>1200 and buf: ch.append(buf);buf=''
                buf+=para[:4000]+'\n\n'
            ch.append(buf)
            for c in ch:
                if len(c)>60: ps.append(dict(category=cat,source=rel,text=c))
    qs=[]
    for l in idx.splitlines():
        m=re.match(r'\s*(?:\||[-*])\s*\[[^\]]*\]\(\.?/?([^)#]+\.md)\)\s*(?:\||[:—-]+)\s*(.+)',l)
        if m and m[1] in have:
            q=re.sub(r'\[([^\]]*)\]\([^)]*\)',r'\1',m[2]); q=q.replace('`','').strip(' |')[:300]
            if len(q)>25: qs.append(dict(text=q,source=m[1],category='/'.join(slug(x) for x in m[1].split('/')[:-1]) or 'root'))
    w('docs-'+repo,ps,qs)
