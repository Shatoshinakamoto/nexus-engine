/**
 * File: tests/real/desktop/workshop_real_contract.ts -- real-model run of the desktop Workshop's requests. TEST TOOLING.
 * Purpose: prove that the request bodies the Workshop now builds (claude-ui/src/lib/unxModels.ts) and the routes the
 *          endpoint table resolves (claude-ui/src/shared/endpoints.ts) are accepted by the release `nexus-runtime`
 *          and do real work on real public weights (mock audit 2026-11-29, MA-05/MA-07/MA-08/MA-09/MA-17):
 *            fuse two real GGUF quantisations -> poll jobGet/jobResult -> convert the published model to .nxm with
 *            convertRequest -> chat with it -> save a "You said" note by path and read it back through explain.
 * Inputs: argv[2] = nexus-runtime binary (release); NEXUS_REAL_MODELS holding smollm2-135m-instruct-gguf
 *         (scripts/real/fetch_models.py). A missing model prints `skipped`, never a pass.
 * Outputs: one JSON line per check (RR-WS-nnn); exit 1 when a check fails.
 * Trust boundary: loopback port 18793, a temp models folder removed afterwards, a throw-away test token, no outside
 *                 network, no secrets. Dependencies: Node standard library + tsx (already used by claude-ui tests).
 */
import { spawn } from "node:child_process";
import { copyFileSync, existsSync, mkdtempSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { join } from "node:path";
import { adaptExplained, convertRequest, fuseRequest, jobIsTerminal } from "../../../claude-ui/src/lib/unxModels.ts";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../../../claude-ui/src/shared/endpoints.ts";

const BIN = process.argv[2];
const ROOT = process.env.NEXUS_REAL_MODELS ?? join(homedir(), ".cache", "nexus-real-models");
const GG = join(ROOT, "smollm2-135m-instruct-gguf");
const Q8 = "SmolLM2-135M-Instruct-Q8_0.gguf";
const Q4 = "SmolLM2-135M-Instruct-Q4_K_M.gguf";
const PORT = 18793;
const TOKEN = "test-token-workshop";
let failed = 0;

function check(id: string, ok: boolean, detail: unknown): boolean {
  console.log(JSON.stringify({ id, ok, detail }));
  if (!ok) failed++;
  return ok;
}

/** Sends one bridge action the way the desktop shells do: resolve through the endpoint table, then fetch. */
async function call(action: string, body: unknown = {}, timeoutMs = 600_000): Promise<{ status: number; data: any }> {
  const ep = resolveEndpoint(RUNTIME_ENDPOINTS as never, action, body) as { method: string; path: string; body?: unknown };
  const r = await fetch(`http://127.0.0.1:${PORT}${ep.path}`, {
    method: ep.method,
    headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
    body: ep.body === undefined ? undefined : JSON.stringify(ep.body),
    signal: AbortSignal.timeout(timeoutMs),
  });
  const text = await r.text();
  let data: any = null;
  try { data = JSON.parse(text); } catch { data = { raw: text.slice(0, 300) }; }
  return { status: r.status, data };
}

async function waitJob(id: string, secs = 1800): Promise<any> {
  const end = Date.now() + secs * 1000;
  for (;;) {
    const r = await call("jobGet", { job_id: id });
    const rec = r.data?.job ?? r.data;
    if (jobIsTerminal(rec?.state) || Date.now() > end) return rec;
    await new Promise((res) => setTimeout(res, 1000));
  }
}

async function main() {
  if (![Q8, Q4].every((f) => existsSync(join(GG, f)))) {
    console.log(JSON.stringify({ skipped: "real SmolLM2 GGUF models not fetched (scripts/real/fetch_models.py)" }));
    // Exit 3 so a recorder never files a skipped run as a pass.
    process.exit(3);
  }
  const models = mkdtempSync(join(tmpdir(), "rr_ws_models_"));
  for (const f of [Q8, Q4]) copyFileSync(join(GG, f), join(models, f));
  const env = { ...process.env, NEXUS_MANAGEMENT_TOKEN: TOKEN };
  delete env.NEXUS_RUNTIME_STATE_PATH;
  const proc = spawn(BIN, ["serve", "--models-dir", models, "--port", String(PORT)], { env, stdio: "ignore" });
  try {
    for (let i = 0; i < 100; i++) {
      try { if ((await fetch(`http://127.0.0.1:${PORT}/health`)).ok) break; } catch { /* not up yet */ }
      await new Promise((res) => setTimeout(res, 200));
    }
    // 1) Fuse with the exact body the Workshop builds: absolute paths, as the desktop scan lists them.
    const body = fuseRequest("linear", [{ model: join(models, Q8), weight: 0.5 }, { model: join(models, Q4), weight: 0.5 }], "ws-fused", ["Apache-2.0", "Apache-2.0"]);
    const t0 = Date.now();
    const f = await call("modelsFuse", { ...body, confirmed: true });
    if (!check("RR-WS-001", f.status === 202 && typeof f.data?.job?.id === "string", { status: f.status, body: f.data })) return;
    const rec = await waitJob(f.data.job.id);
    const res = await call("jobResult", { job_id: f.data.job.id });
    check("RR-WS-002", rec?.state === "completed" && res.status === 200, { state: rec?.state, error: rec?.error, seconds: (Date.now() - t0) / 1000, report: res.data?.report, published: res.data?.published });
    const pub = res.data?.published;
    const cos: number[] = res.data?.report?.mean_cosine_to_parents ?? [0];
    check("RR-WS-003", Math.min(...cos) > 0.99, { mean_cosine_to_parents: cos });
    if (!check("RR-WS-004", pub?.ok === true && typeof pub?.name === "string", pub)) return;
    // 2) "Convert to .nxm" with the Workshop's convertRequest (MA-08: valid policy + format).
    const cb = convertRequest(pub.name, "ws-fused", "q8_0");
    const cv = await call("modelsConvert", cb);
    if (!check("RR-WS-010", cv.status === 202, { status: cv.status, request: cb, body: cv.data })) return;
    const crec = await waitJob(cv.data.job.id);
    if (!check("RR-WS-011", crec?.state === "completed", { state: crec?.state, error: crec?.error })) return;
    // 3) Chat with the fused, converted model (inference route needs no token).
    const chat = await fetch(`http://127.0.0.1:${PORT}/v1/chat/completions`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "ws-fused", messages: [{ role: "user", content: "What is the capital of France? Answer in one word." }], max_tokens: 24, temperature: 0, seed: 1 }),
      signal: AbortSignal.timeout(600_000),
    });
    const cj: any = await chat.json().catch(() => ({}));
    const text: string = cj?.choices?.[0]?.message?.content ?? "";
    check("RR-WS-012", chat.status === 200 && /paris/i.test(text), { status: chat.status, text });
    // 4) Model Card: explain with ?path= (MA-17) and a "You said" note saved by path reads back (MA-09).
    const ex = await call("modelExplain", { path: "ws-fused.nxm" });
    check("RR-WS-020", ex.status === 200 && ex.data?.record !== undefined, { status: ex.status, error: ex.data?.error });
    const lab = await call("modelLabelSet", { path: "ws-fused.nxm", display_name: "ws-fused.nxm", notes: "fused from Q8_0 and Q4_K_M", capabilities: [] });
    const ex2 = await call("modelExplain", { path: "ws-fused.nxm" });
    check("RR-WS-021", lab.status === 200 && ex2.data?.user_label?.note === "fused from Q8_0 and Q4_K_M", { label: lab.status, user_label: ex2.data?.user_label });
    // 4b) The Model Card adapter turns the real answer into a filled card (MA-17), checked on the fused GGUF.
    const exg = await call("modelExplain", { path: "ws-fused.gguf" });
    const card = adaptExplained(exg.data);
    check("RR-WS-022", Boolean(card?.record?.primary_kind && card?.record?.format?.primary && card?.fit?.badge && card?.local_support?.badge && (card?.record?.capabilities?.length ?? 0) > 0), { card: { kind: card?.record?.primary_kind, format: card?.record?.format, license: card?.record?.license, fit: card?.fit?.badge, local: card?.local_support, store: card?.store, caps: card?.record?.capabilities } });
    // MA-19 (fixed): the converted .nxm is detected from its verified manifest as a language model.
    const nx = adaptExplained(ex2.data);
    check("RR-WS-023", nx?.record?.primary_kind === "llm" && (nx?.record?.capabilities ?? []).some((c) => c.id === "text-generation") && ex2.data?.record?.format?.encoding === "q8_0", { kind: nx?.record?.primary_kind, caps: nx?.record?.capabilities, architecture: ex2.data?.record?.architecture, format: ex2.data?.record?.format, unknowns: ex2.data?.record?.unknowns });
    // 5) Provenance: the fuse job wrote a real production record (MA-06: no invented hashes).
    const pr = await call("productionRecordsList");
    const recs: any[] = pr.data?.records ?? [];
    check("RR-WS-030", pr.status === 200 && recs.some((r) => /^[0-9a-f]{64}$/.test(String(r?.output_component_sha256 ?? r?.record?.output_component_sha256 ?? ""))), { status: pr.status, count: recs.length, sample: recs[0] });
  } finally {
    proc.kill("SIGTERM");
    rmSync(models, { recursive: true, force: true });
    process.exitCode = failed ? 1 : 0;
  }
}

main().then(() => console.log(JSON.stringify({ summary: "workshop_real_contract", failed }))).catch((e) => {
  // An exception is a failed run, never a silent pass.
  check("RR-WS-999", false, { error: e instanceof Error ? e.message : String(e) });
  process.exitCode = 1;
});
