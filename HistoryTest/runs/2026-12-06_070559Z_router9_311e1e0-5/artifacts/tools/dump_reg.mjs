// Dump 9router provider registry metadata (no secrets) as JSON for review.
const dir = process.argv[2];
import fs from "node:fs";
import path from "node:path";
const out = [];
for (const f of fs.readdirSync(dir)) {
  if (!f.endsWith(".js") || f === "index.js") continue;
  try {
    const m = await import(path.join(dir, f));
    const p = m.default;
    if (!p || !p.id) continue;
    out.push({ id: p.id, name: p.display?.name, category: p.category, authModes: p.authModes, format: p.transport?.format,
      baseUrl: p.transport?.baseUrl, website: p.display?.website, kinds: p.serviceKinds, nModels: (p.models||[]).length,
      models: (p.models||[]).filter(x=>!x.kind||x.kind==="llm").slice(0,12).map(x=>x.id) });
  } catch (e) { out.push({ file: f, error: String(e.message).slice(0,120) }); }
}
console.log(JSON.stringify(out, null, 1));
