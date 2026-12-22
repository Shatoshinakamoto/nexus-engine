"""Throwaway: run a nexus-proxy binary with HTTP_PROXY set; does a chat to the local model reach the 'proxy'? And does a redirect get followed?"""
import sys,subprocess,threading,http.server,json,os,time,urllib.request,tempfile
B=sys.argv[1]; mode=sys.argv[2]; SECRET="[REDACTED:secret]"
seen=[]; local=[]
class P(http.server.BaseHTTPRequestHandler):
    log=seen
    def do(self):
        n=int(self.headers.get("content-length") or 0); b=self.rfile.read(n)
        self.log.append((self.command,self.path,b))
        r=json.dumps({"model":"m","message":{"role":"assistant","content":"hi"},"done":True,"models":[{"name":"m","model":"m"}]}).encode()
        self.send_response(200);self.send_header("content-type","application/json");self.send_header("content-length",str(len(r)));self.end_headers();self.wfile.write(r)
    do_GET=do_POST=do
    def log_message(self,*a):pass
class L(P):
    log=local
    def do(self):
        if mode=="redirect" and self.command=="POST":
            n=int(self.headers.get("content-length") or 0); local.append((self.command,self.path,self.rfile.read(n)))
            self.send_response(307);self.send_header("location",f"http://127.0.0.2:{away.server_port}/away");self.send_header("content-length","0");self.end_headers();return
        P.do(self)
    do_GET=do_POST=do
away=http.server.ThreadingHTTPServer(("0.0.0.0",0),P); m=http.server.ThreadingHTTPServer(("127.0.0.1",0),L)
for s in(away,m):threading.Thread(target=s.serve_forever,daemon=True).start()
env={k:v for k,v in os.environ.items() if "proxy" not in k.lower()}
if mode=="proxy": env["HTTP_PROXY"]=env["http_proxy"]=f"http://127.0.0.2:{away.server_port}"
d=tempfile.mkdtemp(); port="18437"
p=subprocess.Popen([B,"--port",port,"--ollama-url",f"http://127.0.0.1:{m.server_port}"],cwd=d,env=env,stdout=open(d+"/o","w"),stderr=subprocess.STDOUT)
op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    for _ in range(50):
        try: op.open(f"http://127.0.0.1:{port}/health",timeout=1);break
        except Exception: time.sleep(.2)
    rq=urllib.request.Request(f"http://127.0.0.1:{port}/api/chat",json.dumps({"model":"m","stream":False,"messages":[{"role":"user","content":SECRET}]}).encode(),{"content-type":"application/json"})
    try: print("answer",op.open(rq,timeout=20).status)
    except Exception as e: print("answer",e, getattr(e,"read",lambda:b"")()[:200])
finally: p.kill()
hit=[x for x in seen if SECRET.encode() in x[2]]
print(mode,"requests outside:",len(seen),"CHAT TEXT LEFT:" ,bool(hit),"| reached local model:",len(local)); 
if not seen and not local: print(open(d+"/o").read()[-800:])
