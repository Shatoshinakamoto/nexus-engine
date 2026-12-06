"""Sends chats through nexus-router9 to the NEXUS runtime and records answers and timings (test harness)."""
import json, sys, time, urllib.request
R = "http://127.0.0.1:20129"
op = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # loopback only, no proxy
def get(path):
    return json.load(op.open(R + path, timeout=30))
def chat(model, text, stream=False):
    body = json.dumps({"model": model, "stream": stream, "max_tokens": 40, "messages": [{"role": "user", "content": text}]}).encode()
    req = urllib.request.Request(R + "/v1/chat/completions", data=body, headers={"content-type": "application/json"})
    t = time.time()
    raw = op.open(req, timeout=300).read().decode()
    return round(time.time() - t, 2), raw
out = {"discover": get("/api/discover"), "models": get("/api/models?provider=nexus-runtime"), "chats": []}
for model, text, stream in [("nexus-runtime/qwen2.5-0.5b-instruct-q8_0", "What is the capital of Japan? One word.", False),
                            ("nexus-only", "What is 12 times 12? Just the number.", False),
                            ("nexus-only", "Count from 1 to 5.", True)]:
    secs, raw = chat(model, text, stream)
    if stream:
        parts = [json.loads(l[5:]) for l in raw.splitlines() if l.startswith("data:") and l.strip() != "data: [DONE]"]
        answer = "".join((p.get("choices") or [{}])[0].get("delta", {}).get("content") or "" for p in parts)
        out["chats"].append({"model": model, "stream": True, "chunks": len(parts), "answer": answer, "seconds": secs})
    else:
        d = json.loads(raw)
        out["chats"].append({"model": model, "stream": False, "answer": d["choices"][0]["message"]["content"], "seconds": secs, "usage": d.get("usage")})
out["status"] = get("/api/status")
json.dump(out, open(sys.argv[1], "w"), indent=1)
for c in out["chats"]:
    print(c)
print("discover:", [(x.get("id") or x.get("name"), x.get("up")) for x in out["discover"].get("servers", out["discover"].get("found", []))][:8])
print("models:", json.dumps(out["models"])[:300])
