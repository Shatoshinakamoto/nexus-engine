# Throwaway: the teacher writes answers over the runtime's batching server; resumable; right answers only are used later.
import json, re, sys, threading, urllib.request, queue, os, time
src, out, first, need, port, par = '/tmp/dst/rows_pc/train.jsonl', '/tmp/dp/tt/student.out', 0, 150, 11641, 8
rows = [json.loads(l) for l in open(src)][first:]
done = {}
if os.path.exists(out):
    for l in open(out):
        r = json.loads(l); done[r['i']] = r
num = lambda t: (lambda m: float(m[-1].replace(',', '')) if m else None)(re.findall(r'-?\d[\d,]*(?:\.\d+)?', t.replace('$', '')))
lock = threading.Lock(); f = open(out, 'a'); q = iter(range(len(rows))); t0 = time.time()
def ok(): return sum(r['stop'] for r in done.values())
def work():
    while True:
        with lock:
            if ok() >= need: return
            i = next((k for k in q if k not in done), None)
        if i is None: return
        body = {"model": "student", "messages": [{"role": "user", "content": rows[i]['prompt']}], "temperature": 0, "max_tokens": 400}
        req = urllib.request.Request(f"http://127.0.0.1:{port}/v1/chat/completions", json.dumps(body).encode(), {"Content-Type": "application/json"})
        try: a = json.load(urllib.request.urlopen(req, timeout=900))
        except Exception as e: print('error', i, e, flush=True); time.sleep(2); continue
        c = a['choices'][0]; t = c['message']['content']
        r = {"i": i, "stop": c['finish_reason'] == 'stop', "right": c['finish_reason'] == 'stop' and num(t) == num(rows[i]['answer'].splitlines()[-1]), "text": t, "tokens": a['usage']['completion_tokens']}
        with lock:
            done[i] = r; f.write(json.dumps(r) + '\n'); f.flush()
            if len(done) % 10 == 0: print(len(done), ok(), round(time.time() - t0), 's', flush=True)
ts = [threading.Thread(target=work) for _ in range(par)]; [t.start() for t in ts]; [t.join() for t in ts]
print('done', len(done), ok())
