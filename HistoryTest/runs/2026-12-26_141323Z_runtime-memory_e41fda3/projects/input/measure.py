"""Throwaway: memory of nexus-runtime serve while models load, are ejected and sit idle. argv: binary, models dir, port."""
import json,os,re,subprocess,sys,time,urllib.request
b,d,port=sys.argv[1],sys.argv[2],int(sys.argv[3]); n=int(sys.argv[4]) if len(sys.argv)>4 else 4
env={"PATH":os.environ["PATH"],"HOME":"/tmp/mhome","NEXUS_IDLE_SUSPEND_SECS":"5"}; os.makedirs("/tmp/mhome",exist_ok=True)
log=open(f"/tmp/serve-{port}.log","w")
p=subprocess.Popen([b,"serve","--models-dir",d,"--port",str(port)],env=env,stdout=log,stderr=log)
def call(path,body=None):
    r=urllib.request.Request(f"http://127.0.0.1:{port}{path}",data=json.dumps(body).encode() if body is not None else None,headers={"content-type":"application/json"})
    try: return json.load(urllib.request.urlopen(r,timeout=120))
    except urllib.error.HTTPError as e: return {"http":e.code,"body":e.read()[:200].decode()}
def mem():
    s=open(f"/proc/{p.pid}/status").read(); g=lambda k:int(re.search(k+r":\s+(\d+)",s)[1])//1024
    return f"rss={g('VmRSS')} private={g('RssAnon')} file={g('RssFile')} peak={g('VmHWM')} MiB"
try:
    for _ in range(100):
        try: call("/health"); break
        except Exception: time.sleep(.1)
    print("start",mem())
    t=time.time(); tags=[m["name"] for m in call("/api/tags")["models"]]; t1=time.time(); call("/api/tags"); print("tags",tags,f"first {t1-t:.2f}s second {time.time()-t1:.2f}s")
    names=[t for t in tags][:n]
    for m in names:
        r=call("/api/generate",{"model":m,"prompt":"Hi","options":{"num_predict":4}}); print("used",m,r.get("done_reason",r.get("done",r)),mem())
    ps=call("/api/ps"); print("ps",[(m["name"],m["size"]>>20,m.get("nexus_names"),m["expires_at"]) for m in ps["models"]],ps.get("nexus_memory"))
    for m in names:
        if m.endswith(".nxm"):
            r=call("/api/generate",{"model":m,"keep_alive":0}); print("eject",m,{k:v for k,v in r.items() if k!="created_at"},"still loaded:",m[:-4] in [x["name"] for x in call("/api/ps")["models"]],mem())
    for i in range(6): time.sleep(2); call("/api/ps")
    print("after 12 s idle with a status poll every 2 s",mem())
    for x in [x["name"] for x in call("/api/ps")["models"]]: call("/api/generate",{"model":x,"keep_alive":0})
    print("all ejected",mem())
finally:
    p.terminate(); p.wait()
