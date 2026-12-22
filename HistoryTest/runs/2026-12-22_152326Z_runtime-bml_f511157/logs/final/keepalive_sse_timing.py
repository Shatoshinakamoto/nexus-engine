"""Throwaway: when do bytes reach a client of a streamed chat route while the model reads a long prompt?

Usage: sse_timing.py PORT ROUTE LINES [MAX_TOKENS]. Loopback only. Prints one line per piece of the stream that arrives
before the first text, with the seconds since the request, and the longest silence.
"""
import http.client, json, sys, time

port, route, lines = int(sys.argv[1]), sys.argv[2], int(sys.argv[3])
max_tokens = int(sys.argv[4]) if len(sys.argv) > 4 else 4
text = "\n".join(f"Log entry {i:05d}: station {['Cedar','Larch','Maple','Alder'][i % 4]} reported cloudy skies, wind {i * 7 % 23} km/h, reading {i * 37 % 900 + 100} units." for i in range(lines))
ask = f"Route {route}.\n{text}\n\nHow many stations are named in the log? Answer with the number only."
model = "Qwen3-0.6B-Q8_0"
if route == "/v1/responses":
    body = {"model": model, "stream": True, "max_output_tokens": max_tokens, "input": ask}
else:
    body = {"model": model, "stream": True, "max_tokens": max_tokens, "messages": [{"role": "user", "content": ask}]}
conn = http.client.HTTPConnection("127.0.0.1", port, timeout=900)
t0 = time.monotonic()
conn.request("POST", route, json.dumps(body), {"Content-Type": "application/json"})
resp = conn.getresponse()
print(f"{route}: HTTP {resp.status} after {time.monotonic() - t0:.1f} s")
last, longest, first_text, shown, pieces = time.monotonic(), 0.0, None, 0, 0
while True:
    data = resp.read1(65536)
    now = time.monotonic()
    longest = max(longest, now - last)
    last = now
    if not data:
        break
    pieces += 1
    s = data.decode("utf-8", "replace")
    is_text = '"text_delta"' in s or "output_text.delta" in s or ('"content":"' in s and '"content":""' not in s)
    if first_text is None:
        print(f"  {now - t0:7.1f} s  {s[:150]!r}")
        if is_text:
            first_text = now - t0
if first_text is None:
    print("  no text arrived")
print(f"  first text after {first_text and round(first_text, 1)} s, longest silence {longest:.1f} s, {pieces} pieces, end after {time.monotonic() - t0:.1f} s")
