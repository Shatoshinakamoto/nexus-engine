"""Throwaway: two turns of a long conversation against a running server; prints the seconds of each and the cache."""
import json, sys, time, urllib.request
base = "http://127.0.0.1:" + sys.argv[1]
def post(prompt):
    body = json.dumps({"model": "qwen3", "prompt": prompt, "stream": False, "raw": True,
                       "options": {"num_predict": 8, "temperature": 0, "num_ctx": 8192}}).encode()
    start = time.time()
    with urllib.request.urlopen(urllib.request.Request(base + "/api/generate", body, {"Content-Type": "application/json"}), timeout=3600) as r:
        out = json.load(r)
    return round(time.time() - start, 2), out.get("prompt_eval_count"), out.get("response")
history = "".join(f"Step {i}: the tool read the file number {i} and found no fault in it.\n" for i in range(int(sys.argv[2])))
print("turn 1", post(history + "Summary:"))
print("turn 2", post(history + "Summary: all good.\nNext step:"))
with urllib.request.urlopen(base + "/api/ps") as r:
    print(json.dumps(json.load(r)["models"][0]["nexus_serving"]["prefix_cache"]))
