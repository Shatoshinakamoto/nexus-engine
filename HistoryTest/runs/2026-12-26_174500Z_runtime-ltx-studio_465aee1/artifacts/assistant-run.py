# Real run: the terminal assistant with a 1.5B chat model queues a picture on the same runtime (LTX-E14).
import sys,os,pty,select,time,subprocess,json,urllib.request,signal,re
rt,nx,task=sys.argv[1:4]; PORT="18120"; base="http://127.0.0.1:"+PORT
env=dict(os.environ,NEXUS_MEDIA_STUDIO="1",NEXUS_SD_KERNELS="fast",NEXUS_MEDIA_PLAN_HOOK="1")
log=open("srv.log","w"); p=subprocess.Popen([rt,"serve","--host","127.0.0.1","--port",PORT,"--models-dir","m"],env=env,stdout=log,stderr=log)
def get(path):
    with urllib.request.urlopen(base+path,timeout=30) as a: return json.load(a)
try:
    for _ in range(200):
        try: names=[m["id"] for m in get("/v1/models")["data"]]; break
        except Exception: time.sleep(.1)
    print("models",names); model=[n for n in names if "qwen" in n][0]
    pid,fd=pty.fork()
    if pid==0:
        os.chdir("work"); os.execv(nx,[nx,"--endpoint",base+"/v1" if False else base,"--model",model,"--media",base,"--max-steps","8","--no-save","--nexus-data-dir=/tmp/ltx-build/assist/data","--show-answers",task])
    out="";t=time.time();seen=0
    while time.time()-t<float(sys.argv[4]) if len(sys.argv)>4 else 170:
        r,_,_=select.select([fd],[],[],1)
        if r:
            try: b=os.read(fd,65536)
            except OSError: break
            if not b: break
            out+=b.decode("utf8","replace")
            if re.search(r"\[y/N\][^\n]*$",out[seen:]): os.write(fd,b"y\n"); seen=len(out)
    open("term.log","w").write(out); print(out[-6000:])
    for _ in range(90):
        j=[x for x in get("/v1/nexus/jobs").get("jobs",[]) if x.get("state") in("queued","running")]
        if not j: break
        time.sleep(1)
    print("jobs",json.dumps(get("/v1/nexus/jobs"))[:1500])
finally:
    p.send_signal(signal.SIGTERM)
