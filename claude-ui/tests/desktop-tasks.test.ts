/**
 * File: claude-ui/tests/desktop-tasks.test.ts
 * Purpose: Unit tests for lib/desktopTasks.ts and the new runtime endpoint builders (owner request 2026-12-01,
 *          "Bring command-line-only tools into the desktop app"): form checks mirror the runtime's ranges, bodies
 *          carry only documented keys, task ids and `from` are validated, and streamed PCM chunks join into a WAV.
 * Security: exercises the CWE-20 / CWE-22 allow-lists with hostile values (relative paths, `..`, separators in names,
 *           wrong scopes, forged task ids) and checks that the browser preview never invents results.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  absPath,
  audioParts,
  imageBody,
  imagePart,
  imageProblem,
  fetchNames,
  gpuBenchProblem,
  grantsPqPinMissing,
  joinPcm,
  peerRows,
  musicProblem,
  nxuSignBody,
  nxuSignProblem,
  nxuWireBody,
  nxuWireProblem,
  outputName,
  pcmFromBase64,
  sliceFuseBody,
  sliceFuseProblem,
  sliceRunBody,
  sliceRunProblem,
  speechBody,
  speechProblem,
  startedTaskId,
  swarmChangeBody,
  swarmEnableBody,
  swarmFetchProblem,
  swarmGenerateBody,
  swarmGenerateProblem,
  swarmGenerateResult,
  wavBytes,
} from "../src/lib/desktopTasks.ts";
import { resolveEndpoint, RUNTIME_ENDPOINTS } from "../src/shared/endpoints.ts";
import { createMockBridge } from "../src/bridge/mock.ts";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

test("paths and output names follow the runtime's rules", () => {
  for (const ok of ["/models/a.gguf", "C:\\models\\a.gguf", "A:/x/y.gguf"]) assert.ok(absPath(ok), ok);
  for (const bad of ["", "a.gguf", "/models/../etc/passwd", "C:..\\x", "\\\\server\\share"]) assert.ok(!absPath(bad), bad);
  for (const ok of ["fused-70b", "a", "M_1.q8"]) assert.ok(outputName(ok), ok);
  for (const bad of ["", ".x", "-x", "a/b", "a\\b", "a..b", "x y", "a".repeat(101)]) assert.ok(!outputName(bad), bad);
});

test("peer rows show only well-formed peers, no addresses, capped", () => {
  const id = "ab".repeat(32);
  const rows = peerRows({
    ok: true,
    running: true,
    peers: [
      { node_id: id, lan: true, models: [{ swarm: "cd".repeat(32), caps: ["share.slices", "<img src=x>", "run.engine.llama"] }], expires_in_s: 125, addr: "203.0.113.9:4000" },
      { node_id: "not-hex", lan: false, models: [], expires_in_s: 5 },
      { node_id: "AB".repeat(32), models: [] },
    ],
  });
  assert.equal(rows.length, 1);
  assert.deepEqual(rows[0], { short: `${id.slice(0, 16)}…`, nodeId: id, where: "this network", swarms: 1, caps: ["run.engine.llama", "share.slices"], expiresIn: "2 min" });
  assert.ok(!JSON.stringify(rows).includes("203.0.113.9"));
  assert.deepEqual(peerRows(null), []);
  assert.deepEqual(peerRows({ peers: "x" }), []);
  assert.equal(peerRows({ peers: Array(500).fill({ node_id: id, models: [] }) }).length, 200);
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "swarmPeers", {}), { method: "GET", path: "/v1/nexus/swarm/peers" });
});

test("swarm bodies send the consent version and only known scopes", () => {
  assert.deepEqual(swarmEnableBody(3), { enabled: true, accept_consent: 3 });
  assert.deepEqual(swarmChangeBody("seed", false), { seed: false });
  assert.deepEqual(swarmChangeBody("inference_peers", "all"), { inference_peers: "all" });
  assert.equal(swarmChangeBody("inference_peers", "everyone" as "all"), null);
  assert.equal(swarmChangeBody("seed", "all"), null);
  assert.equal(swarmFetchProblem("ab".repeat(32), "model.gguf"), null);
  assert.ok(swarmFetchProblem("AB".repeat(32), "model.gguf"));
  assert.ok(swarmFetchProblem("ab".repeat(32), "../model.gguf"));
  assert.ok(swarmFetchProblem("ab".repeat(32), ".hidden"));
  assert.ok(swarmFetchProblem("ab".repeat(32), Array(17).fill("m").join("\n")));
  assert.deepEqual(fetchNames(" a.gguf \n\n b.gguf\r\n"), ["a.gguf", "b.gguf"]);
});

test("slice forms are range-checked and bodies keep documented keys", () => {
  const run = { model: "/m/x-00001-of-00009.gguf", budgetMib: "", workers: "4", sweeps: "2", minFreeMib: "4096", limitSlices: "" };
  assert.equal(sliceRunProblem(run), null);
  assert.deepEqual(sliceRunBody(run), { model: run.model, workers: 4, sweeps: 2, min_free_mib: 4096 });
  assert.equal(sliceRunBody({ ...run, budgetMib: "8192", limitSlices: "5" }).budget_mib, 8192);
  assert.ok(sliceRunProblem({ ...run, model: "x.gguf" }));
  assert.ok(sliceRunProblem({ ...run, workers: "17" }));
  assert.ok(sliceRunProblem({ ...run, budgetMib: "10" }));
  assert.equal(sliceRunProblem({ ...run, model: "/home/u/.ollama/models/blobs/sha256-" + "a".repeat(64) }), null);
  const fuse = { a: "/m/a.gguf", b: "/m/b.gguf", output: "fused", method: "slerp" as const, t: "0.3", outType: "q8_0" as const, workers: "2" };
  assert.equal(sliceFuseProblem(fuse), null);
  assert.deepEqual(sliceFuseBody(fuse), { a: "/m/a.gguf", b: "/m/b.gguf", output_name: "fused", method: "slerp", t: 0.3, out_type: "q8_0", workers: 2, confirmed: true });
  assert.ok(sliceFuseProblem({ ...fuse, output: "../x" }));
  assert.ok(sliceFuseProblem({ ...fuse, t: "1.5" }));
});

test("GPU, update and media forms", () => {
  const g = { model: "m", tensor: "layers.0.mlp.up_proj.weight", adapter: "0", bufferMb: "512", tokens: "32", prompt: "hi" };
  assert.equal(gpuBenchProblem(g), null);
  assert.ok(gpuBenchProblem({ ...g, bufferMb: "0" }));
  assert.ok(gpuBenchProblem({ ...g, tokens: "129" }));
  assert.ok(gpuBenchProblem({ ...g, adapter: "" }));
  const s = { adapter: "/a/adapter.safetensors", base: "/a/model.safetensors", arch: "llama", alpha: "16", rows: "10", steps: "5", days: "30", output: "u1" };
  assert.equal(nxuSignProblem(s), null);
  assert.equal(nxuSignBody(s).confirmed, true);
  assert.equal(nxuSignBody(s).alpha, 16);
  assert.ok(nxuSignProblem({ ...s, arch: "Llama" }));
  assert.ok(nxuSignProblem({ ...s, alpha: "0" }));
  assert.ok(nxuSignProblem({ ...s, days: "31" }));
  assert.ok(nxuSignProblem({ ...s, base: "model.safetensors" }));
  assert.equal(nxuWireProblem("/u/a.nxu", "", "out", "nxu"), null);
  assert.ok(nxuWireProblem("/u/a.nxz", "", "out", "nxu"));
  assert.ok(nxuWireProblem("/u/a.nxz", "rel.nxu", "out", "nxz"));
  assert.deepEqual(nxuWireBody("/u/a.nxu", " ", "o", 2), { file: "/u/a.nxu", output_name: "o", stride: 2 });
  assert.equal(musicProblem("piano", "8"), null);
  assert.ok(musicProblem("piano", "31"));
  assert.ok(musicProblem("", "8"));
  assert.equal(speechProblem("Hello", ""), null);
  assert.ok(speechProblem("x".repeat(601), ""));
});

test("OGEC-14: speech engine choice, speed range and request body", () => {
  // Fast voice: speed 0.5..=2 with at most two decimals; empty means normal speed; the voice text is ignored.
  assert.equal(speechProblem("Hello", "", "vits", ""), null);
  assert.equal(speechProblem("Hello", "", "vits", "1.25"), null);
  assert.equal(speechProblem("Hello", "x".repeat(400), "vits", "2"), null);
  for (const bad of ["0.4", "2.01", "abc", "-1", "1e0", "1.234", "NaN", "Infinity"]) assert.ok(speechProblem("Hello", "", "vits", bad), bad);
  // Parler: the description limit applies, speed is not checked (it is not sent).
  assert.ok(speechProblem("Hello", "x".repeat(301), "parler", ""));
  assert.equal(speechProblem("Hello", "warm voice", "parler", "9"), null);
  // Bodies carry only what the engine takes.
  assert.deepEqual(speechBody("Hi", "warm", "vits", "1.5", 7), { input: "Hi", engine: "vits", speed: 1.5, seed: 7 });
  assert.deepEqual(speechBody("Hi", "warm", "vits", " ", undefined), { input: "Hi", engine: "vits" });
  assert.deepEqual(speechBody("Hi", "warm", "parler", "1.5", undefined), { input: "Hi", engine: "parler", description: "warm" });
  assert.deepEqual(speechBody("Hi", "  ", "parler", "", 3), { input: "Hi", engine: "parler", seed: 3 });
});

test("audio chunks join in order into a WAV file", () => {
  const b64 = (vals: number[]) => {
    const bytes = new Uint8Array(vals.length * 2);
    new DataView(bytes.buffer).setInt16(0, 0, true);
    vals.forEach((v, i) => new DataView(bytes.buffer).setInt16(2 * i, v, true));
    return btoa(String.fromCharCode(...bytes));
  };
  const chunks = [
    { type: "start", sample_rate: 16000, ai_generated: true },
    { type: "chunk", seq: 1, t_ms: 0.125, sample_offset: 2, samples: 2, pcm_base64: b64([3, -4]), last: true },
    { type: "chunk", seq: 0, t_ms: 0, sample_offset: 0, samples: 2, pcm_base64: b64([1, -32768]), last: false },
    { type: "done", output: { id: "o" } },
    null,
    "junk",
  ];
  const parts = audioParts(chunks);
  assert.equal(parts.start?.sample_rate, 16000);
  assert.deepEqual(parts.audio.map((c) => c.seq), [0, 1]);
  assert.ok(parts.done);
  const pcm = joinPcm(parts.audio);
  assert.deepEqual(Array.from(pcm), [1, -32768, 3, -4]);
  const wav = wavBytes(pcm, 16000);
  assert.equal(wav.length, 44 + 8);
  assert.equal(String.fromCharCode(...wav.slice(0, 4)), "RIFF");
  assert.equal(new DataView(wav.buffer).getUint32(24, true), 16000);
  assert.equal(pcmFromBase64("!!not base64!!").length, 0);
});

test("required post-quantum grant signatures without a pinned ML-DSA key are named as refusing every grant", () => {
  const grants = { accept: true, own_peering: false, require_pq: true, issuers_count: 1, pq_issuers_count: 0 };
  assert.equal(grantsPqPinMissing(grants), true);
  assert.equal(grantsPqPinMissing({ ...grants, pq_issuers_count: 1 }), false);
  assert.equal(grantsPqPinMissing({ ...grants, require_pq: false }), false);
  // An older runtime does not send the block at all: the page then claims nothing.
  assert.equal(grantsPqPinMissing(undefined), false);
});

test("task endpoints validate ids and `from`; new actions keep only documented keys", () => {
  const id = "task_" + "0a".repeat(12);
  assert.equal(startedTaskId({ task: id }), id);
  assert.equal(startedTaskId({ task: "task_../../x" }), null);
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "taskGet", { task_id: id, from: 7 }), { method: "GET", path: `/v1/nexus/tasks/${id}?from=7` });
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "taskGet", { task_id: id, from: -1 }).path.endsWith("from=0"), true);
  assert.equal(resolveEndpoint(RUNTIME_ENDPOINTS, "taskGet", { task_id: id, from: "3" }).path.endsWith("from=0"), true);
  assert.throws(() => resolveEndpoint(RUNTIME_ENDPOINTS, "taskGet", { task_id: "task_x/../y" }), /Invalid task_id/);
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "taskCancel", { task_id: id }), { method: "POST", path: `/v1/nexus/tasks/${id}/cancel`, body: {} });
  const set = resolveEndpoint(RUNTIME_ENDPOINTS, "swarmSettingsSet", { enabled: true, accept_consent: 1, trusted_peers: ["x"], stun_servers: ["evil:1"] });
  assert.deepEqual(set.body, { enabled: true, accept_consent: 1 });
  const pqSet = resolveEndpoint(RUNTIME_ENDPOINTS, "swarmSettingsSet", { grants_accept: true, grants_own_peering: true, grants_require_pq: true, grants_pq_issuers: ["aa"] });
  assert.deepEqual(pqSet.body, { grants_accept: true, grants_own_peering: true, grants_require_pq: true });
  const fuse = resolveEndpoint(RUNTIME_ENDPOINTS, "sliceFuseStart", { a: "/a", b: "/b", output_name: "o", confirmed: true, extra: 1 });
  assert.deepEqual(Object.keys(fuse.body as object).sort(), ["a", "b", "confirmed", "output_name"]);
  for (const a of ["swarmSettingsSet", "swarmFetch", "swarmGenerate", "sliceRunStart", "sliceFuseStart", "gpuCheckStart", "gpuBenchStart", "nxuSignStart"]) {
    assert.ok((SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a), `${a} must be confirmed`);
  }
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("swarmKill"), "the kill switch needs no dialog");
  // GPU safety (2026-12-01): listing GPUs runs nothing on them and needs no dialog; the test and benchmark carry
  // `confirmed` only through the picked keys.
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("gpuAdapters"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("gpuInventory"));
  assert.ok(!(SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes("gpuPlacement"));
  const list = resolveEndpoint(RUNTIME_ENDPOINTS, "gpuAdapters", { run_kernels: true });
  assert.equal(list.method, "GET");
  assert.equal(list.path, "/v1/nexus/gpu/adapters");
  const inv = resolveEndpoint(RUNTIME_ENDPOINTS, "gpuInventory", { run_kernels: true });
  assert.equal(inv.method, "GET");
  assert.equal(inv.path, "/v1/nexus/gpu/inventory");
  const plc = resolveEndpoint(RUNTIME_ENDPOINTS, "gpuPlacement", { run_kernels: true });
  assert.equal(plc.method, "GET");
  assert.equal(plc.path, "/v1/nexus/gpu/placement");
  const check = resolveEndpoint(RUNTIME_ENDPOINTS, "gpuCheckStart", { confirmed: true, adapter: 3 });
  assert.deepEqual(check.body, { confirmed: true });
});

test("the browser preview shows the swarm off and refuses runtime work honestly", async () => {
  const bridge = createMockBridge();
  await bridge.services.start("runtime");
  const st = await bridge.runtime.call<{ state: string }>("swarmStatus");
  assert.ok(st.ok && st.data.state === "off");
  const tasks = await bridge.runtime.call<{ tasks: unknown[] }>("tasksList");
  assert.ok(tasks.ok && tasks.data.tasks.length === 0);
  for (const a of ["sliceRunStart", "musicStart", "nxuSignStart", "gpuCheckStart", "swarmKill"] as const) {
    const r = await bridge.runtime.call(a, {});
    assert.equal(r.ok, false, a);
  }
});

test("split generation (SWM-11): form checks, body, endpoint keys and answer parsing", () => {
  const f = { model: "qwen.gguf", prompt: "Name a planet.", stages: 2, maxTokens: 32, temperature: 0.8, seed: 7 };
  assert.equal(swarmGenerateProblem(f), null);
  for (const bad of [
    { ...f, model: "../qwen.gguf" },
    { ...f, model: "a\\qwen.gguf" },
    { ...f, model: ".qwen.gguf" },
    { ...f, model: "qwen.nexus" },
    { ...f, prompt: "" },
    { ...f, prompt: "x".repeat(16 * 1024 + 1) },
    { ...f, stages: 0 },
    { ...f, stages: 5 },
    { ...f, maxTokens: 257 },
    { ...f, temperature: Number.NaN },
    { ...f, temperature: 2.5 },
    { ...f, seed: -1 },
    { ...f, seed: 1.5 },
  ]) {
    assert.ok(swarmGenerateProblem(bad), JSON.stringify(bad).slice(0, 80));
  }
  assert.deepEqual(swarmGenerateBody({ ...f, model: " qwen.gguf " }), {
    model: "qwen.gguf",
    messages: [{ role: "user", content: "Name a planet." }],
    stages: 2,
    max_tokens: 32,
    temperature: 0.8,
    seed: 7,
  });
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "swarmGenerate", { ...swarmGenerateBody(f), peer_addr: "203.0.113.9:1" });
  assert.equal(call.method, "POST");
  assert.equal(call.path, "/v1/nexus/swarm/generate");
  assert.ok(!JSON.stringify(call.body).includes("203.0.113.9"), "unknown keys are dropped");
  const out = swarmGenerateResult({ ok: true, text: "Mars", seconds: 1.25, finish_reason: "stop", plan: [{ layers: [0, 14], where: "here" }, { layers: [14, 28], where: "peer" }, { layers: "x", where: "peer" }] });
  assert.deepEqual(out, { text: "Mars", seconds: 1.25, finish: "stop", plan: [{ layers: [0, 14], where: "here" }, { layers: [14, 28], where: "peer" }] });
  assert.equal(swarmGenerateResult({ ok: false }), null);
  assert.equal(swarmGenerateResult("x"), null);
});

test("OGEC-14 image: form checks, documented body keys, and only a real PNG becomes a picture", () => {
  assert.equal(imageProblem("a lighthouse", ""), null);
  assert.equal(imageProblem("a lighthouse", "4"), null);
  assert.ok(imageProblem("", ""));
  assert.ok(imageProblem("x".repeat(2001), ""));
  for (const bad of ["0", "5", "1.5", "-1", "x"]) assert.ok(imageProblem("a", bad), bad);
  assert.deepEqual(imageBody("a", 512, "preview", "", 7), { prompt: "a", width: 512, height: 512, decode: "preview", seed: 7 });
  assert.deepEqual(imageBody("a", 256, "full", "2"), { prompt: "a", width: 256, height: 256, decode: "full", steps: 2 });
  const call = resolveEndpoint(RUNTIME_ENDPOINTS, "imageStart", { ...imageBody("a", 512, "preview", ""), consent_id: "c", init_image_base64: "x" });
  assert.equal(call.method, "POST");
  assert.equal(call.path, "/v1/nexus/tasks/image");
  assert.deepEqual(Object.keys(call.body as object).sort(), ["decode", "height", "prompt", "width"], "unknown keys are dropped");
  assert.equal(imagePart([]), null);
  assert.equal(imagePart([{ image_base64: "PHN2Zz48L3N2Zz4=" }]), null, "an SVG (markup) is not shown");
  assert.equal(imagePart([{ image_base64: "iVBORw0KGgo\"><script>" }]), null, "characters outside base64 are refused");
  const p = imagePart([{ type: "x" }, { image_base64: "iVBORw0KGgoAAAA=", decode: "preview", seed: 11, output: { id: "out_1" } }]);
  assert.deepEqual(p, { src: "data:image/png;base64,iVBORw0KGgoAAAA=", decode: "preview", seed: 11, output: { id: "out_1" } });
  assert.equal(imagePart([{ image_base64: "iVBORw0KGgo=", decode: "weird" }])?.decode, "full");
});
