"""Logging tap between 9router and Ollama (test harness only).
Logs each request (path, model, options, keep_alive, msg count, tool count, char size) and
response status/timing to a JSONL file. Optional DELAY_FIRST_BYTE_S simulates a slow cold load
on the PC (headers are only sent after load+prefill, as Ollama does)."""
import http.server, json, os, sys, time, urllib.request, threading
UP = os.environ.get("UP", "http://127.0.0.1:11434")
LOG = os.environ.get("TAPLOG", "/tmp/tap.jsonl")
DELAY = float(os.environ.get("DELAY_FIRST_BYTE_S", "0"))
lock = threading.Lock()
loaded = set()
def log(rec):
    with lock, open(LOG, "a") as f: f.write(json.dumps(rec) + "\n")
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def _do(self, method):
        n = int(self.headers.get("content-length") or 0)
        body = self.rfile.read(n) if n else None
        rec = {"t": time.time(), "method": method, "path": self.path}
        try:
            j = json.loads(body) if body else {}
            rec.update(model=j.get("model"), stream=j.get("stream"), options=j.get("options"), keep_alive=j.get("keep_alive"),
                       msgs=len(j.get("messages") or []), tools=len(j.get("tools") or []), chars=len(body or b""),
                       roles=[m.get("role") for m in (j.get("messages") or [])][:6],
                       system_head=next((str(m.get("content"))[:160] for m in (j.get("messages") or []) if m.get("role")=="system"), None))
        except Exception: pass
        t0 = time.time()
        m = rec.get("model")
        if DELAY and m and m not in loaded and (self.path.startswith("/api/chat") or self.path.startswith("/api/generate")):
            time.sleep(DELAY)
        req = urllib.request.Request(UP + self.path, data=body, method=method, headers={k: v for k, v in self.headers.items() if k.lower() not in ("host", "content-length")})
        try:
            r = urllib.request.urlopen(req, timeout=3600)
            status = r.status
        except urllib.error.HTTPError as e:
            r = e; status = e.code
        try:
            self.send_response(status)
            for k, v in r.headers.items():
                if k.lower() in ("transfer-encoding", "connection", "content-length"): continue
                self.send_header(k, v)
            self.send_header("transfer-encoding", "chunked"); self.end_headers()
            first = None; total = 0; tail = b""
            while True:
                chunk = r.read1(65536) if hasattr(r, "read1") else r.read(65536)
                if not chunk: break
                if first is None: first = time.time() - t0
                total += len(chunk); tail = (tail + chunk)[-600:]
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk)); self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n"); self.wfile.flush()
            if m: loaded.add(m)
            rec.update(status=status, first_byte_s=first, total_s=time.time() - t0, bytes=total, tail=tail.decode("utf-8", "replace")[-300:])
        except (BrokenPipeError, ConnectionResetError) as e:
            rec.update(status=status, client_aborted=True, total_s=time.time() - t0)
        log(rec)
    def do_POST(self): self._do("POST")
    def do_GET(self): self._do("GET")
http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 11500), H).serve_forever()
