# LTX-E6: the same three requests against the program without (old) and with (new) "room before a refusal".
# usage: run.py PROGRAM LABEL SCENARIO   (engine | chat | chat-allowed)
import sys,subprocess,os,json,time,urllib.request,urllib.error,signal,mmap
prog,label,sc=sys.argv[1:4]; PORT="18110"; G=2**30
def mem(k="MemAvailable"): return int([l for l in open("/proc/meminfo") if l.startswith(k)][0].split()[1])*1024
env=dict(os.environ,NEXUS_MEDIA_PLAN_HOOK="1",NEXUS_SANA="1",NEXUS_SD_KERNELS="fast",NEXUS_MEDIA_PLAN_ROUTE="1",NEXUS_MEDIA_STUDIO="1")
if sc=="chat-allowed": env["NEXUS_MEDIA_PLAN_FREE_MODELS"]="1"
log=open(f"{label}-{sc}.log","w")
p=subprocess.Popen([prog,"serve","--host","127.0.0.1","--port",PORT,"--models-dir","m"],env=env,stdout=log,stderr=log)
rows=[]
def call(path,body=None,t=600):
    r=urllib.request.Request("http://127.0.0.1:"+PORT+path,None if body is None else json.dumps(body).encode(),{"content-type":"application/json"})
    try:
        with urllib.request.urlopen(r,timeout=t) as a: return a.status,json.load(a)
    except urllib.error.HTTPError as e: return e.code,json.loads(e.read() or b"{}")
def rss(): return int([l for l in open(f"/proc/{p.pid}/status") if l.startswith("VmRSS")][0].split()[1])*1024
def step(name,path,body):
    a=mem(); t=time.time(); c,r=call(path,body); 
    row=dict(program=label,scenario=sc,step=name,status=c,seconds=round(time.time()-t,1),available_before_gib=round(a/G,2),rss_after_gib=round(rss()/G,2),error=None if c==200 else json.dumps(r)[:260])
    rows.append(row); print(json.dumps(row),flush=True); return r
try:
    for _ in range(100):
        try: call("/v1/models",t=2); break
        except Exception: time.sleep(.1)
    pic=lambda model,side,steps,seed=1:{"task":"text-to-image","model":model,"prompt":"a red apple on a wooden table","width":side,"height":side,"steps":steps,"seed":seed}
    if sc=="engine": step("SD-Turbo 512","/v1/nexus/image/generate",pic("sd-turbo",512,5))
    else: step("chat with Gemma 2 2B","/api/chat",{"model":"gemma-2-2b-it-hf","stream":False,"messages":[{"role":"user","content":"Say hello."}],"options":{"num_predict":4}})
    ballast=None
    if sc!="engine":
        # Stands for other programs: enough that Sana-Sprint fits only without the chat model.
        n=int(sys.argv[4])*2**20 if len(sys.argv)>4 else 2*G
        ballast=mmap.mmap(-1,n)
        for o in range(0,n,4096): ballast[o]=1
    s,plan=call("/v1/nexus/media/plan",{"job":{"engine":"sana-sprint","width":1024,"height":1024,"steps":2}})
    print(json.dumps(dict(plan=plan.get("verdict"),need=round((plan.get("need_bytes") or 0)/G,2),avail=round((plan.get("available_bytes") or 0)/G,2),may_make_room=plan.get("may_make_room"))),flush=True)
    r=step("Sana-Sprint 1024","/v1/nexus/image/generate",pic("sana-sprint-0.6b",1024,2))
    r2=step("the same again","/v1/nexus/image/generate",pic("sana-sprint-0.6b",1024,2,2))
finally:
    p.send_signal(signal.SIGTERM); 
    try: p.wait(20)
    except subprocess.TimeoutExpired: p.kill()
open("rows.jsonl","a").write("".join(json.dumps(r)+"\n" for r in rows))
