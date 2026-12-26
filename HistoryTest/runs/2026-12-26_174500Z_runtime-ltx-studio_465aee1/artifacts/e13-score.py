# Scores every finished picture against its typed prompt and compares the variants in pairs (same prompt and seed).
import json,os,subprocess,sys,statistics as st
P=[json.loads(l)["typed"] for l in open("rw-details.jsonl")]
have=[f for f in sorted(os.listdir("pics")) if f.endswith(".png")]
done=json.load(open("scores.json")) if os.path.exists("scores.json") else {}
todo=[f for f in have if f not in done]
for k in range(0,len(todo),64):
    part=todo[k:k+64]
    json.dump([{"png":os.path.abspath("pics/"+f),"prompt":P[int(f[:2])]} for f in part],open("pairs.json","w"))
    subprocess.run(["/tmp/ltx-build/sana/venv/bin/python","-I","/tmp/ltx-build/sana/real/clip_score.py","--clip-dir","/tmp/ltx-build/sana/clip","--pairs","pairs.json","--out","out.json"],check=True,stdout=subprocess.DEVNULL)
    r=json.load(open("out.json"))["pictures"]
    for f,x in zip(part,r): done[f]=x["clip_score"]
json.dump(done,open("scores.json","w"))
print(len(done),list(done.items())[:2])
def by(v,s): return {i:done[f"{i:02d}-{s}-{v}.png"] for i in range(48) if f"{i:02d}-{s}-{v}.png" in done}
import random; random.seed(1)
for s in ("1","2"):
    base=by("typed",s)
    for v in ("details","fixed","free"):
        o=by(v,s); d=[o[i]-base[i] for i in o if i in base]
        if len(d)<5: continue
        m=st.mean(d); b=sorted(st.mean(random.choices(d,k=len(d))) for _ in range(4000))
        print(f"seed {s} {v:8} n={len(d)} typed {st.mean(base[i] for i in o if i in base):.3f} -> {st.mean(o[i] for i in o if i in base):.3f} diff {m:+.3f} [{b[100]:+.3f},{b[3899]:+.3f}] better {sum(x>0 for x in d)} worse {sum(x<0 for x in d)}")
