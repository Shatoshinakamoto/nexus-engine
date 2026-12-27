import re,json
src=open("/home/user/nexus-engine/crates/nexus-runtime/src/media_prompt.rs").read()
NEVER=set(re.findall(r'"([a-z]+)"',re.search(r'const NEVER_ADDED.*?\];',src,re.S).group(0)))
def words(t): return [w.lower() for w in re.split(r"[^\w'-]+",t) if w]
def phrases(typed,ans):
    tw=words(typed);out=[]
    for raw in re.split(r"[,;.]",(ans.split("\n") or [""])[0]):
        p=raw.strip().strip("\"'* ");w=words(p)
        if not w or len(w)>5 or not re.fullmatch(r"[^\W\d_ ]*(?:[ '\-]|[^\W\d_])*",p) or any(c.isupper() for c in p[1:]) or any(len(x)>3 and x in tw for x in w): continue
        if any(x in NEVER for x in w): continue
        p=p.lower()
        if p not in out: out.append(p)
        if len(out)==8: break
    return out
if __name__=="__main__":
    for l in open("rw-details.jsonl"):
        d=json.loads(l);print(d["typed"],"|",", ".join(phrases(d["typed"],d["rewritten"])))
