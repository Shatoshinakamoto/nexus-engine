const PX = "http://127.0.0.1:11611", RT = "http://127.0.0.1:11610";
for (let i = 0; i < 100; i++) { try { await fetch(PX + "/api/tags"); break; } catch { await new Promise(r => setTimeout(r, 300)); } }
await fetch(RT + "/v1/nexus/runtime/config", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ default_max_tokens: 4000 }) });
const t0 = Date.now();
const r = await fetch(PX + "/api/chat", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ model: "qwen2.5-0.5b-instruct-q8_0", stream: true, nexus_inject: true, messages: [{ role: "user", content: "Write the numbers from 1 to 1000 in words, one per line, without stopping." }] }) });
console.log("chat", r.status, r.headers.get("x-nexus-inject-mode"));
const dec = new TextDecoder(); let buf = "", sid = null, text = "", injected = false, after = "", last = null;
for await (const chunk of r.body) {
  buf += dec.decode(chunk);
  let i; while ((i = buf.indexOf("\n")) >= 0) {
    const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1); if (!line) continue;
    const v = JSON.parse(line); last = v;
    if (v.error) console.log("ERROR LINE", v.error, "at", (Date.now() - t0) / 1000, "s");
    if (v.nexus_session) sid = v.nexus_session;
    const c = v.message?.content ?? "";
    if (injected) after += c; else text += c;
    if (!injected && sid && Date.now() - t0 > 35000) {
      injected = true;
      const ir = await fetch(`${PX}/api/nexus/sessions/${sid}/inject`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ content: "Stop counting now and reply with only the single word BANANA." }) });
      console.log("inject at", (Date.now() - t0) / 1000, "s:", ir.status, await ir.text());
    }
  }
}
console.log({ secs: (Date.now() - t0) / 1000, before: text.slice(-60), after: after.slice(-120), last: JSON.stringify(last).slice(0, 300) });
