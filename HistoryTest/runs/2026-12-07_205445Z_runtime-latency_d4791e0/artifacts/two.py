"""LAT-12 cloud check: one request alone, then two different requests at once; greedy answers must match the solo runs and both must finish."""
import json, sys, time, threading, urllib.request
URL = "http://127.0.0.1:18571/v1/chat/completions"
M = "qwen2.5-0.5b-instruct-q8_0"
P = ["Count from 1 to 40, separated by commas.", "List the planets of the solar system in order, one per line."]
def ask(p):
    body = json.dumps({"model": M, "messages": [{"role": "user", "content": p}], "temperature": 0, "max_tokens": 96}).encode()
    req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json"})
    t = time.time()
    with urllib.request.urlopen(req, timeout=600) as r:
        d = json.load(r)
    return d["choices"][0]["message"]["content"], time.time() - t
ask("hi")  # load
solo = [ask(p) for p in P]
res = [None, None]
def w(i): res[i] = ask(P[i])
for rnd in range(3):
    th = [threading.Thread(target=w, args=(i,)) for i in range(2)]
    t = time.time(); [x.start() for x in th]; [x.join(timeout=900) for x in th]; wall = time.time() - t
    same = [res[i] is not None and res[i][0] == solo[i][0] for i in range(2)]
    print(json.dumps({"round": rnd + 1, "same_as_solo": same, "solo_s": [round(s[1], 2) for s in solo], "pair_s": [round(r[1], 2) if r else None for r in res], "pair_wall_s": round(wall, 2)}))
    if not all(same): sys.exit(1)
