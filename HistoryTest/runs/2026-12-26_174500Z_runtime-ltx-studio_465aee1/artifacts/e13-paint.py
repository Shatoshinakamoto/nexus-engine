import json,urllib.request,base64,os,time
P=[json.loads(l) for l in open("rw-details.jsonl")]; F=[json.loads(l) for l in open("rw-free.jsonl")]
from filt import phrases
FIX="soft natural light, sharp focus, detailed, photograph"
V={"typed":lambda i:P[i]["typed"],"fixed":lambda i:P[i]["typed"]+", "+FIX,"details":lambda i:", ".join([P[i]["typed"]]+phrases(P[i]["typed"],P[i]["rewritten"])),"free":lambda i:F[i]["rewritten"].strip(' "')}
os.makedirs("pics",exist_ok=True); rows=[]
for seed,vs in ((1,("typed","details","fixed")),(2,("typed","details")),(1,("free",))):
  for i in range(len(P)):
    for v in vs:
      f=V[v]
      out=f"pics/{i:02d}-{seed}-{v}.png"
      if not os.path.exists(out):
        b={"task":"text-to-image","prompt":f(i),"width":512,"height":512,"steps":2,"seed":seed}
        r=urllib.request.Request("http://127.0.0.1:18102/v1/nexus/image/generate",json.dumps(b).encode(),{"content-type":"application/json"})
        try: a=json.load(urllib.request.urlopen(r,timeout=600)); open(out,"wb").write(base64.b64decode(a["image_base64"]))
        except urllib.error.HTTPError as e: print(i,seed,v,e.code,e.read()[:200],flush=True)
print("done",flush=True)
