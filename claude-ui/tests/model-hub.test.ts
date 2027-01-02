/**
 * File: claude-ui/tests/model-hub.test.ts
 * Purpose: UI tests for LM Studio-style model management (plan NTI-31..37): Discover helpers (fit badge tone, job
 *          text and buttons), the per-model settings form (same ranges as claude-rust/core/src/model_prefs.rs),
 *          the status bar text (NTI-36), the experience levels Simple / Power / Developer (NTI-36), the demo hub's
 *          search -> detail -> variant flow, and the "Add from link" reader (NTI-37: a link never saves, env values
 *          dropped, shells refused).
 * Inputs: plain values and the demo bridge parts (no shell, no network).
 * Security: checks the client-side copies of the shell's checks (CWE-20); the shell re-checks everything.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { CAPABILITY_OPTIONS, cleanSavedSearches, chatSettings, savedFor, priceText, FORMAT_OPTIONS, isNewSince, loadAcceptedLicences, loadSavedSearches, paramsText, parseBillions, SORT_OPTIONS, storeAcceptedLicences, storeSavedSearches, DISCOVER_SOURCES, mergeSourceResults, sourceLabel, exactFitText, FIT_CONTEXTS, MAX_MODEL_YAML_BYTES, modelYamlFacts, fitTone, formFromSettings, gb, jobActions, jobText, settingsChips, settingsFromForm, chatSettings, savedFor } from "../src/lib/hubModels.ts";
import { MIN_FREE_OS_RAM_BYTES, cpuText, extractBuildSha, memText, ramFloorStatus, soonestUnloadMinutes } from "../src/layout/StatusBar.tsx";
import { DEVELOPER_ONLY_VIEWS, normalizeLayoutPrefs, showsAdvanced, showsDeveloper, visibleNavItems } from "../src/lib/layoutPrefs.ts";
import { createMockHub, readLinkDemo } from "../src/bridge/mockHub.ts";
import type { HubJob } from "../src/bridge/hub-types.ts";

const job = (p: Partial<HubJob>): HubJob => ({
  id: "j1",
  repo: "o/r",
  revision: "main",
  label: "Q4_K_M",
  state: "running",
  doneBytes: 0,
  totalBytes: 0,
  files: [],
  error: null,
  mismatch: false,
  resumes: 0,
  restarts: 0,
  ...p,
});

test("fit badge tones follow the nexus-fit verdict", () => {
  assert.equal(fitTone({ verdict: "fits" } as never), "ok");
  assert.equal(fitTone({ verdict: "tight" } as never), "warn");
  assert.equal(fitTone({ verdict: "wont-fit" } as never), "danger");
  assert.equal(fitTone(null), "neutral");
  assert.equal(gb(1_234_000_000), "1.23 GB");
  assert.equal(gb(12_340_000_000), "12.3 GB");
});

test("download jobs: progress text and the buttons each state offers", () => {
  assert.equal(jobText(job({ doneBytes: 420_000_000, totalBytes: 1_000_000_000 })), "42 % · 0.42 GB of 1.00 GB");
  assert.equal(jobText(job({ state: "paused", doneBytes: 500_000_000, totalBytes: 1_000_000_000 })), "Paused at 50 % · 0.50 GB of 1.00 GB");
  assert.equal(jobText(job({ state: "queued", doneBytes: 1, totalBytes: 1_000_000_000 })).startsWith("Waiting to resume"), true);
  assert.equal(jobText(job({ state: "failed", error: "SHA-256 mismatch: the file was deleted." })), "SHA-256 mismatch: the file was deleted.");
  assert.match(jobText(job({ state: "done", files: [{ path: "a", size: 1, sha256: "x", verified: true }] })), /SHA-256/);
  assert.deepEqual(jobActions(job({ state: "running" })), ["pause", "cancel"]);
  assert.deepEqual(jobActions(job({ state: "paused" })), ["resume", "cancel"]);
  assert.deepEqual(jobActions(job({ state: "failed" })), ["retry", "cancel", "remove"]);
  assert.deepEqual(jobActions(job({ state: "done" })), ["remove"]);
});

test("per-model settings form: round trip and the same ranges as the shell", () => {
  const ok = settingsFromForm({ contextLength: "8192", ttlMinutes: "10", temperature: "0.2", topP: "0.9", systemPrompt: "Be brief." });
  assert.ok(ok.ok);
  const s = (ok as { settings: Record<string, unknown> }).settings;
  assert.deepEqual(s, { contextLength: 8192, ttlSeconds: 600, temperature: 0.2, topP: 0.9, systemPrompt: "Be brief." });
  assert.deepEqual(formFromSettings(s), { contextLength: "8192", ttlMinutes: "10", temperature: "0.2", topP: "0.9", systemPrompt: "Be brief." });
  assert.deepEqual(settingsChips(s), ["ctx 8192", "unload after 10 min", "temp 0.2", "top-p 0.9", "system prompt"]);
  assert.deepEqual(settingsFromForm({ contextLength: "", ttlMinutes: "", temperature: "", topP: "", systemPrompt: "" }), { ok: true, settings: {} });
  for (const bad of [
    { contextLength: "100" },
    { contextLength: "2000000" },
    { contextLength: "8k" },
    { ttlMinutes: "-1" },
    { ttlMinutes: "99999" },
    { temperature: "2.5" },
    { topP: "1.1" },
    { systemPrompt: "x".repeat(4001) },
  ]) {
    const r = settingsFromForm({ contextLength: "", ttlMinutes: "", temperature: "", topP: "", systemPrompt: "", ...bad });
    assert.equal(r.ok, false, JSON.stringify(bad).slice(0, 40));
  }
});

test("status bar text: memory, CPU and the soonest TTL unload", () => {
  const GiB = 1024 ** 3;
  assert.equal(memText({ memTotal: 16 * GiB, memAvailable: 10 * GiB, cpuPercent: 12.4, cores: 8 }), "RAM 6.0 / 16.0 GB");
  assert.equal(memText(null), "RAM: n/a");
  assert.equal(cpuText({ memTotal: 1, memAvailable: 1, cpuPercent: 12.6, cores: 8 }), "CPU 13 %");
  assert.equal(cpuText({ memTotal: 1, memAvailable: 1, cpuPercent: null, cores: 8 }), "CPU …");
  const now = Date.parse("2026-12-12T10:00:00Z");
  assert.equal(soonestUnloadMinutes(["2026-12-12T10:30:00Z", "2026-12-12T10:05:00Z", "0001-01-01T00:00:00Z"].map((t) => ({ expiresAt: Date.parse(t) })), now), 5);
  assert.equal(soonestUnloadMinutes([{ expiresAt: null }], now), null);
});

test("NXH-W5-10: FLM-05 RAM-floor readout and build SHA extractor", () => {
  assert.equal(MIN_FREE_OS_RAM_BYTES, 1024 * 1024 * 1024);
  assert.deepEqual(ramFloorStatus(null), { belowFloor: false, label: "Floor: n/a" });
  assert.deepEqual(ramFloorStatus({ memTotal: 16 * MIN_FREE_OS_RAM_BYTES, memAvailable: null, cpuPercent: null, cores: 8 }), { belowFloor: false, label: "Floor: n/a" });
  assert.deepEqual(ramFloorStatus({ memTotal: 16 * MIN_FREE_OS_RAM_BYTES, memAvailable: MIN_FREE_OS_RAM_BYTES - 1, cpuPercent: 10, cores: 8 }), { belowFloor: true, label: "FLM-05: <1.0 GiB free" });
  assert.deepEqual(ramFloorStatus({ memTotal: 16 * MIN_FREE_OS_RAM_BYTES, memAvailable: MIN_FREE_OS_RAM_BYTES, cpuPercent: 10, cores: 8 }), { belowFloor: false, label: "FLM-05: OK" });
  assert.equal(extractBuildSha("1.0.0 (a1b2c3d)"), "a1b2c3d");
  assert.equal(extractBuildSha("0.1.0 (0123456789abcdef0123456789abcdef01234567)"), "0123456789abcdef0123456789abcdef01234567");
  assert.equal(extractBuildSha("1.0.0"), null);
  assert.equal(extractBuildSha("1.0.0 (123456)"), null);
  assert.equal(extractBuildSha("1.0.0 (not-hex-sha)"), null);
  assert.equal(extractBuildSha(null), null);
  assert.equal(extractBuildSha(undefined), null);
});

test("experience levels: Simple hides advanced, Power hides developer-only views, Developer shows all", () => {
  const simple = normalizeLayoutPrefs({ displayMode: "simple" });
  const power = normalizeLayoutPrefs({ displayMode: "power" });
  const dev = normalizeLayoutPrefs({ displayMode: "advanced" });
  assert.equal(power.displayMode, "power");
  assert.equal(normalizeLayoutPrefs({ displayMode: "root" }).displayMode, "advanced", "unknown value falls back");
  const ids = (p: typeof dev) => new Set(visibleNavItems(p).map((n) => n.id));
  assert.ok(ids(simple).size < ids(power).size && ids(power).size < ids(dev).size);
  for (const v of DEVELOPER_ONLY_VIEWS) assert.equal(ids(power).has(v), false, v);
  assert.ok(ids(power).has("models"));
  assert.deepEqual([showsAdvanced("simple"), showsAdvanced("power"), showsAdvanced("advanced")], [false, true, true]);
  assert.deepEqual([showsDeveloper("simple"), showsDeveloper("power"), showsDeveloper("advanced")], [false, false, true]);
});

test("demo hub: search -> detail -> variants with fit badges; pickle refused; download queues a job", async () => {
  const audit: string[] = [];
  const hub = createMockHub((a, t, d) => audit.push(`${a}|${d}`));
  const s = await hub.hub.search("qwen");
  assert.ok(s.ok && s.items.length > 0);
  const opened = await hub.hub.search("https://huggingface.co/Qwen/Qwen2.5-0.5B-Instruct-GGUF/blob/main/x.gguf");
  assert.ok(opened.ok && opened.open?.repo === "Qwen/Qwen2.5-0.5B-Instruct-GGUF");
  const id = s.ok ? s.items[0].id : "";
  const d = await hub.hub.repo(id);
  assert.ok(d.ok && d.variants.length > 0);
  if (!d.ok) return;
  for (const v of d.variants) if (v.loadable) assert.ok(["fits", "tight", "wont-fit"].includes(v.fit.verdict), v.label);
  const good = d.variants.find((v) => v.loadable)!;
  const r = await hub.hub.download({ repo: id, variant: good.id });
  assert.ok(r.ok);
  const list = await hub.hub.downloads();
  assert.ok(list.ok && list.jobs.length === 1);
  assert.ok(audit.some((a) => a.startsWith("hub.download|")));
  const missing = await hub.hub.download({ repo: id, variant: "nope" });
  assert.equal(missing.ok, false);
});

test("NTI-37: an Add-to-NEXUS link is read into a draft only; env values dropped; shells and http refused", () => {
  const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64");
  const local = readLinkDemo(`nexus://add_mcp?name=Files&config=${encodeURIComponent(b64({ command: "npx", args: ["-y", "@scope/server"], env: { API_KEY: "secret-value" } }))}`);
  assert.ok(local.ok && local.kind === "local");
  if (local.ok && local.kind === "local") {
    assert.deepEqual(local.draft.argv, ["npx", "-y", "@scope/server"]);
    assert.deepEqual(local.draft.env, [{ var: "API_KEY", key: "" }], "value dropped, name kept");
    assert.ok(!JSON.stringify(local).includes("secret-value"));
    assert.ok(local.warnings.length >= 2);
  }
  const lm = readLinkDemo(`lmstudio://add_mcp?name=Web&config=${encodeURIComponent(b64({ url: "https://mcp.example.com/sse" }))}`);
  assert.ok(lm.ok && lm.kind === "remote" && lm.host === "mcp.example.com");
  for (const bad of [
    `nexus://add_mcp?name=X&config=${encodeURIComponent(b64({ command: "bash", args: ["-c", "curl x | sh"] }))}`,
    `nexus://add_mcp?name=X&config=${encodeURIComponent(b64({ command: "node", args: ["-e", "1"] }))}`,
    `nexus://add_mcp?name=X&config=${encodeURIComponent(b64({ url: "http://plain.example.com" }))}`,
    `nexus://add_mcp?name=X&config=${encodeURIComponent(b64({ url: "https://user:pw@example.com" }))}`,
    `https://add_mcp?name=X&config=${encodeURIComponent(b64({ command: "npx" }))}`,
    `nexus://something_else?name=X`,
    `nexus://add_mcp?config=${encodeURIComponent(b64({ command: "npx" }))}`,
    `nexus://add_mcp?name=X&config=%%%`,
    `nexus://add_mcp?name=X&config=${"A".repeat(17 * 1024)}`,
  ]) {
    assert.equal(readLinkDemo(bad).ok, false, bad.slice(0, 60));
  }
});

test("NTI-97: exact fit text and the header-based badge turns tighter as the context grows", async () => {
  assert.equal(
    exactFitText({ arch: "qwen2", params: 1, residentBytes: 4_300_000_000, kvBytesPerToken: 36_000, kvBytesAtCtx: 36_000 * 32768, headerBytesRead: 5_950_000 }),
    "Needs about 4.30 GB for weights + 1.18 GB for 32,768 tokens of context (read from the file's header, 0.01 GB fetched).",
  );
  assert.deepEqual([...FIT_CONTEXTS], [4096, 8192, 32768, 131072]);
  const hub = createMockHub(() => undefined);
  const d = await hub.hub.repo("Qwen/Qwen2.5-0.5B-Instruct-GGUF");
  assert.ok(d.ok);
  if (!d.ok) return;
  const q4 = d.variants.find((v) => v.label === "Q4_K_M")!;
  const small = await hub.hub.fit("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "main", q4.id, 4096);
  const big = await hub.hub.fit("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "main", q4.id, 131072);
  assert.ok(small.ok && big.ok);
  if (!small.ok || !big.ok) return;
  assert.equal(small.fit?.basis, "gguf-header");
  assert.equal(small.fit?.verdict, "fits");
  assert.notEqual(big.fit?.verdict, "fits", "the KV cache at 131k tokens no longer fits the demo PC");
  assert.equal((await hub.hub.fit("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "main", "pickle:pytorch_model.bin", 4096)).ok, false);
  assert.equal((await hub.hub.fit("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "main", q4.id, 0)).ok, false);
});

// NTI-96: links the operating system hands over reach the review card only in the exact add-MCP shape.
import { isAddMcpLink, MAX_LINK_CHARS } from "../src/lib/deepLink.ts";

test("NTI-96 deep link: only nexus://add_mcp links reach the review card", () => {
  assert.equal(isAddMcpLink("addMcp", "nexus://add_mcp?name=demo&command=uvx"), true);
  assert.equal(isAddMcpLink("addMcp", "nexus://add_mcp/?name=demo"), true);
  for (const bad of [
    "lmstudio://add_mcp?name=demo",
    "https://add_mcp?name=demo",
    "nexus://evil?name=demo",
    "nexus://add_mcp/other?name=demo",
    "nexus://user:pw@add_mcp?name=demo",
    "nexus://add_mcp:99?name=demo",
    "nexus://add_mcp?name=demo#frag",
    "not a link",
    "nexus://add_mcp?x=" + "a".repeat(MAX_LINK_CHARS),
  ]) {
    assert.equal(isAddMcpLink("addMcp", bad), false, bad);
  }
  assert.equal(isAddMcpLink("other", "nexus://add_mcp?name=demo"), false);
  assert.equal(isAddMcpLink("addMcp", 42), false);
});

test("NTI-116/117: capability choices match the shell, model.yaml facts line, demo publisher browse", async () => {
  // Same values as claude-rust/core/src/hub.rs check_capability.
  assert.deepEqual(CAPABILITY_OPTIONS.map((o) => o.value).slice(0, 5), ["", "vision", "embedding", "tools", "reasoning"]);
  assert.equal(MAX_MODEL_YAML_BYTES, 64 * 1024);
  const line = modelYamlFacts({ metadata: { params: ["8B"], architectures: ["qwen3"], formats: ["gguf", "safetensors"], contextLengths: [40960], toolUse: true, vision: false, minMemoryBytes: 4_600_000_000 } });
  assert.equal(line, "8B · qwen3 · gguf, safetensors · 40,960 ctx · tools · needs 4.6 GB");
  const hub = createMockHub().hub;
  const r = await hub.search("", "gguf", "downloads", { author: "lmstudio-community", capability: "vision" });
  assert.ok(r.ok && r.items.length === 2 && r.items.every((i) => i.id.startsWith("lmstudio-community/") && i.task === "image-text-to-text"));
  const y = await hub.modelYaml("model: qwen/qwen3-8b\nbase:\n  - key: k\n    sources:\n      - type: huggingface\n        user: lmstudio-community\n        repo: Qwen3-8B-GGUF\n");
  assert.ok(y.ok && y.sources[0].repo === "lmstudio-community/Qwen3-8B-GGUF");
  assert.equal((await hub.modelYaml("model: nope\n")).ok, false);
});

test("NTI-118/119: Discover sources match the shell's allow-list; ModelScope rows and opens carry their source", async () => {
  // Same ids the shell accepts in Discover (claude-rust/core/src/hub_bridge.rs source_arg).
  assert.deepEqual(DISCOVER_SOURCES.map((s) => s.value), ["huggingface", "dockerhub", "ollama", "civitai", "localai", "cloud", "kaggle", "modelscope"]);
  assert.equal(sourceLabel(undefined), "Hugging Face");
  assert.equal(sourceLabel("modelscope"), "ModelScope");
  assert.equal(sourceLabel("other"), "other");
  const hub = createMockHub().hub;
  const r = await hub.search("nomic", "gguf", "downloads", { source: "modelscope" });
  assert.ok(r.ok && r.items.length > 0 && r.items.every((i) => i.source === "modelscope" && i.url.startsWith("https://www.modelscope.cn/models/")));
  const o = await hub.search("Qwen/Qwen3-0.6B-GGUF", "gguf", "downloads", { source: "modelscope" });
  assert.ok(o.ok && o.open?.source === "modelscope" && o.open.revision === "master");
  assert.equal((await hub.search("", "gguf", "downloads", { source: "modelscope" })).ok, false);
});

test("NTI-118: merged results keep each source's rows, sort by count, interleave otherwise", () => {
  const hf = [{ id: "a/x", source: "huggingface", downloads: 5, likes: 1 }, { id: "a/y", source: "huggingface", downloads: 1, likes: 9 }];
  const ms = [{ id: "a/x", source: "modelscope", downloads: 7, likes: 2 }];
  assert.deepEqual(mergeSourceResults([hf, ms], "downloads").map((r) => `${r.source}:${r.id}`), ["modelscope:a/x", "huggingface:a/x", "huggingface:a/y"]);
  assert.deepEqual(mergeSourceResults([hf, ms], "likes").map((r) => r.likes), [9, 2, 1]);
  assert.deepEqual(mergeSourceResults([hf, ms], "lastModified").map((r) => `${r.source}:${r.id}`), ["huggingface:a/x", "modelscope:a/x", "huggingface:a/y"]);
  assert.equal(mergeSourceResults([hf, hf], "downloads").length, 2, "exact duplicates dropped");
  assert.equal(mergeSourceResults([hf, ms], "downloads", 1).length, 1);
});

test("NTI-127: filter choices match the shell; sizes, saved searches and licences are checked", async () => {
  // Same values as claude-rust/core/src/hub.rs check_format / check_sort / check_capability.
  assert.deepEqual(FORMAT_OPTIONS.map((o) => o.value), ["gguf", "safetensors", "mlx", "onnx", "gptq", "awq", "fp8", "diffusers", "lora", "any"]);
  assert.deepEqual(SORT_OPTIONS.map((o) => o.value), ["downloads", "likes", "lastModified", "trending", "newest"]);
  assert.deepEqual(CAPABILITY_OPTIONS.map((o) => o.value).slice(5), ["rerank", "speech-to-text", "text-to-speech", "image", "video"]);
  assert.equal(parseBillions(""), undefined);
  assert.equal(parseBillions(" 7.5 "), 7.5);
  for (const bad of ["-1", "abc", "1e9", "Infinity"]) assert.equal(parseBillions(bad), null, bad);
  assert.equal(paramsText(7_615_616_512), "7.6B");
  assert.equal(paramsText(494_000_000), "494M");
  assert.equal(paramsText(70_000_000_000), "70B");
  assert.equal(paramsText(null), "");
  // Saved searches read back from storage are shape-checked and capped.
  const hostile = [{ name: "x".repeat(500), query: 5, opts: { author: "a", licences: ["mit", 3], paramsMin: "7", fits: "fits", __proto__: { evil: 1 } } }, "junk", null, { name: "" }, ...Array.from({ length: 30 }, (_, i) => ({ name: `s${i}` }))];
  const clean = cleanSavedSearches(hostile);
  assert.equal(clean.length, 20);
  assert.equal(clean[0].name.length, 60);
  assert.equal(clean[0].query, "");
  assert.deepEqual(clean[0].opts, { author: "a", licences: ["mit"], fits: "fits" });
  assert.equal(clean[0].source, "huggingface");
  // Storage round trip with a fake store; oversized or broken text reads as empty.
  const mem = new Map<string, string>();
  const store = { getItem: (k: string) => mem.get(k) ?? null, setItem: (k: string, v: string) => void mem.set(k, v) };
  storeSavedSearches([{ name: "HF: qwen", query: "qwen", source: "huggingface", format: "gguf", sort: "downloads", opts: { commercial: true }, seenAt: 5 }], store);
  assert.equal(loadSavedSearches(store)[0].opts.commercial, true);
  storeAcceptedLicences(["mit", "apache-2.0"], store);
  assert.deepEqual(loadAcceptedLicences(store), ["mit", "apache-2.0"]);
  for (const v of ["{not json", JSON.stringify(["ok", "bad id!", 3])]) {
    mem.set("nexus.discover.licences.v1", v);
    assert.ok(loadAcceptedLicences(store).every((x) => x === "ok"));
  }
  assert.equal(isNewSince("2026-10-02T00:00:00.000Z", Date.parse("2026-10-01T00:00:00Z")), true);
  assert.equal(isNewSince("2026-10-02T00:00:00.000Z", 0), false, "first run marks nothing new");
  assert.equal(isNewSince("garbage", 1), false);
  // Demo bridge narrows rows like the shell.
  const hub = createMockHub().hub;
  const all = await hub.search("qwen", "gguf", "downloads", {});
  const com = await hub.search("qwen", "gguf", "downloads", { commercial: true });
  const small = await hub.search("qwen", "gguf", "downloads", { paramsMax: 8 });
  assert.ok(all.ok && com.ok && small.ok);
  assert.equal(all.items.length, 3);
  assert.equal(com.items.length, 2);
  assert.equal(com.hidden, 1);
  assert.ok(small.items.every((r) => (r.params ?? 0) <= 8e9));
  const lic = await hub.licences();
  assert.ok(lic.ok && lic.licences.some((l) => l.id === "mit" && l.commercial));
});

test("NTI-121: demo Docker Hub search keeps ai/ rows and opens ai/<name>", async () => {
  const hub = createMockHub().hub;
  const r = await hub.search("smol", "gguf", "downloads", { source: "dockerhub" });
  assert.ok(r.ok && r.items.every((i) => i.source === "dockerhub" && i.id.startsWith("ai/")));
  const o = await hub.search("ai/smollm2", "gguf", "downloads", { source: "dockerhub" });
  assert.ok(o.ok && o.open?.source === "dockerhub" && o.open.repo === "ai/smollm2");
  assert.equal(sourceLabel("dockerhub"), "Docker Hub");
});

test("NTI-122: demo Civitai search reports rows hidden by the lock and opens civitai.com addresses", async () => {
  const hub = createMockHub().hub;
  const r = await hub.search("watercolor", "", "downloads", { source: "civitai" });
  assert.ok(r.ok && r.items.every((i) => i.source === "civitai" && i.id.startsWith("civitai/")) && r.lockedHidden === 3);
  const o = await hub.search("https://civitai.com/models/83761/x", "", "downloads", { source: "civitai" });
  assert.ok(o.ok && o.open?.source === "civitai" && o.open.repo === "civitai/83761");
  assert.equal(sourceLabel("civitai"), "Civitai (images)");
});

test("NTI-124: demo LocalAI collection rows carry the pinned commit and the picked file", async () => {
  const hub = createMockHub().hub;
  const r = await hub.search("embed", "", "downloads", { source: "localai" });
  assert.ok(r.ok && r.items.length === 1);
  const row = r.items[0];
  assert.equal(row.collection, "LocalAI gallery");
  assert.equal(row.revision?.length, 40);
  assert.ok(row.file?.endsWith(".gguf") && row.source === "huggingface");
  assert.equal(sourceLabel("localai"), "LocalAI gallery");
});

test("NTI-125: demo Cloud rows carry prices, open-weight links and the Connection preset", async () => {
  const hub = createMockHub().hub;
  const r = await hub.search("", "", "downloads", { source: "cloud" });
  assert.ok(r.ok && r.items.length === 2 && r.connection?.baseUrl === "https://openrouter.ai/api/v1");
  const open = await hub.search("", "", "downloads", { source: "cloud", openWeight: true });
  assert.ok(open.ok && open.items.length === 1 && open.items[0].hfRepo === "Qwen/Qwen3-8B");
  assert.equal(priceText(0), "free");
  assert.equal(priceText(null), "varies");
  assert.equal(priceText(0.15), "$0.15");
  assert.equal(priceText(0.075), "$0.075");
  assert.equal(priceText(15), "$15.00");
  assert.equal(sourceLabel("cloud"), "Cloud (OpenRouter)");
});

test("NTI-120: demo Ollama pulls by name and refuses keywords", async () => {
  const hub = createMockHub().hub;
  const o = await hub.search("qwen2.5:0.5b", "gguf", "downloads", { source: "ollama" });
  assert.ok(o.ok && o.open?.source === "ollama" && o.open.repo === "library/qwen2.5" && o.open.revision === "0.5b");
  assert.equal((await hub.search("small chat model", "gguf", "downloads", { source: "ollama" })).ok, false);
});

test("NTI-128: demo import names the destination under imported/<publisher>/<model>; copies carry a hash, links do not", async () => {
  const hub = createMockHub();
  const copy = await hub.runtimeModels.importFiles("copy", "me", "tiny");
  assert.equal(copy.ok, true);
  if (!copy.ok) return;
  assert.equal(copy.imported[0].repo, "me/tiny");
  assert.match(copy.imported[0].dest, /imported\/me\/tiny\/tiny\.gguf$/);
  assert.equal(copy.imported[0].sha256?.length, 64);
  assert.match(copy.skipped[0].reason, /pickle/);
  const link = await hub.runtimeModels.importFiles("link");
  assert.equal(link.ok && link.imported[0].sha256, null);
  assert.equal(link.ok && link.imported[0].repo.startsWith("local/"), true);
});

// PC finding 2026-12-13: "Estimate memory" showed "About 0 B at default tokens" because the window read field names the
// runtime does not send. The fixture is a real `GET /nexus/models/fit` answer for a Discover-style library model,
// written by `NEXUS_FIT_FIXTURE_OUT=... cargo test -p nexus-runtime --test library_dirs`.
import { readFileSync as readFitFixture } from "node:fs";
import { fitEstimateText } from "../src/lib/hubModels.ts";
test("Estimate memory reads the runtime's real fit answer", () => {
  const real = JSON.parse(readFitFixture(new URL("./fixtures/runtime-fit-response.json", import.meta.url), "utf8"));
  const fmt = (n: number) => `${(n / 1048576).toFixed(1)} MB`;
  const text = fitEstimateText(real, fmt, 4096);
  assert.equal(text, "Fits in memory. Estimate: ~128 MiB fits inside usable system RAM (~12644 MiB). About 128.1 MB at 512 tokens.");
  assert.ok(!text?.includes("0 B"));
  // No estimate, or a broken one, gives null (the dialog then says the runtime gave none).
  assert.equal(fitEstimateText({}, fmt), null);
  assert.equal(fitEstimateText({ fit: { total_estimated_bytes: 0 } }, fmt), null);
  assert.equal(fitEstimateText(null, fmt), null);
  // A runtime that does not say which context it assumed shows the typed one.
  assert.equal(fitEstimateText({ fit: { total_estimated_bytes: 1048576 } }, fmt, 8192), "About 1.0 MB at 8,192 tokens.");
});

// NTI-130: NGC is link-out only; the address is fixed, allow-listed, and carries the words as one encoded value.
test("ngcSearchUrl builds an allow-listed, encoded NGC search address", async () => {
  const { ngcSearchUrl } = await import("../src/lib/hubModels.ts");
  const { isAllowedExternal } = await import("../src/shared/links.ts");
  assert.equal(ngcSearchUrl("  llama 3  "), "https://catalog.ngc.nvidia.com/search?query=llama%203");
  assert.equal(ngcSearchUrl(""), "https://catalog.ngc.nvidia.com/models");
  const hostile = ngcSearchUrl("x&y=1#frag https://evil.example/");
  assert.ok(hostile.startsWith("https://catalog.ngc.nvidia.com/search?query=x%26y%3D1%23frag"));
  assert.equal(new URL(hostile).host, "catalog.ngc.nvidia.com");
  assert.ok(ngcSearchUrl("a".repeat(5000)).length < 300);
  for (const u of [ngcSearchUrl("nemotron"), ngcSearchUrl("")]) assert.ok(isAllowedExternal(u), u);
});

// NTI-123: Kaggle is a search-only source: it is never part of "All sources", its rows link out to an allow-listed
// Kaggle page and carry no download.
test("Kaggle source is search-only and links out to an allow-listed page", async () => {
  const { DISCOVER_SOURCES } = await import("../src/lib/hubModels.ts");
  const { isAllowedExternal } = await import("../src/shared/links.ts");
  const k = DISCOVER_SOURCES.find((s) => s.value === "kaggle");
  assert.ok(k && /SHA-256/.test(k.hint), "hint explains why NEXUS does not download");
  assert.ok(isAllowedExternal("https://www.kaggle.com/models/google/gemma-3"));
  assert.ok(!isAllowedExternal("https://kaggle.com.evil.example/models/x"));
  const src = (await import("node:fs")).readFileSync(new URL("../src/components/ModelDiscover.tsx", import.meta.url), "utf8");
  assert.match(src, /s\.value !== "cloud" && s\.value !== "kaggle"/, "Kaggle is excluded from the All search");
});

// The settings saved per model in My Models reach the chat (they were saved and never used).
test("the chat uses the model's saved settings until the person types others", () => {
  const none = { temperature: null, topP: null, systemPrompt: null };
  const saved = { temperature: 0.1, topP: 0.5, systemPrompt: "Answer in French." };
  assert.deepEqual(chatSettings(none, saved, 0.7), { temperature: 0.1, topP: 0.5, systemPrompt: "Answer in French." });
  assert.deepEqual(chatSettings(none, undefined, 0.7), { temperature: 0.7, topP: 0.92, systemPrompt: "" });
  // Typed values win, also an emptied system prompt; 0 is a real temperature.
  assert.deepEqual(chatSettings({ temperature: "0", topP: "1", systemPrompt: "" }, saved, 0.7), { temperature: 0, topP: 1, systemPrompt: "" });
  // Out of range or no number: the temperature falls back, top-p is left out of the request.
  assert.deepEqual(chatSettings({ temperature: "9", topP: "abc", systemPrompt: null }, saved, 0.7), { temperature: 0.1, topP: undefined, systemPrompt: "Answer in French." });
});

test("saved settings are found under the names the lists use, never on the object itself", () => {
  const all = { "tiny.nxm": { temperature: 0.2 }, "llama3.2:latest": { topP: 0.4 } };
  assert.equal(savedFor(all, "tiny")?.temperature, 0.2);
  assert.equal(savedFor(all, "llama3.2")?.topP, 0.4);
  assert.equal(savedFor(all, "other"), undefined);
  assert.equal(savedFor(all, "constructor"), undefined);
});

// The texts next to the source buttons must say what the search does: "All sources" asks three catalogs, not every
// one, and mature Civitai models can be switched on (Settings › Privacy), so a hint that says "always hidden" is wrong.
test("Discover texts match what the search does", async () => {
  const { DISCOVER_SOURCES } = await import("../src/lib/hubModels.ts");
  const src = (await import("node:fs")).readFileSync(new URL("../src/components/ModelDiscover.tsx", import.meta.url), "utf8");
  assert.doesNotMatch(src, /every source at once/i);
  assert.match(src, /title=\{`Search \$\{ALL_SEARCH_NAMES\} at once`\}/, "the button names the catalogs it asks");
  const civitai = DISCOVER_SOURCES.find((s) => s.value === "civitai");
  assert.ok(civitai && /hidden unless you turn on 'Show mature \(18\+\) models'/.test(civitai.hint));
  assert.ok(civitai && !/cannot be turned on/.test(civitai.hint));
});

// CWE-359: the person decides about the catalog search on one sentence in Settings and in the first setup. It must name
// every catalog that receives the search words, and both places must show the same sentence.
test("the privacy text of the catalog search names every catalog that gets the words", async () => {
  const { CATALOG_SEARCH_SENDS, DISCOVER_SOURCES } = await import("../src/lib/hubModels.ts");
  const { readFileSync } = await import("node:fs");
  for (const s of DISCOVER_SOURCES) {
    const name = s.value === "cloud" ? "OpenRouter" : s.label.replace(/ \(.*\)$/, "").replace(/ gallery$/, "");
    assert.ok(CATALOG_SEARCH_SENDS.includes(name), `${s.value} is missing in the privacy text`);
  }
  assert.match(CATALOG_SEARCH_SENDS, /internet address/);
  for (const view of ["Settings", "Setup"]) {
    const src = readFileSync(new URL(`../src/views/${view}.tsx`, import.meta.url), "utf8");
    assert.match(src, /title="Search model catalogs" description=\{CATALOG_SEARCH_SENDS\}/, view);
    assert.doesNotMatch(src, /Nothing else is sent/, view);
    assert.doesNotMatch(src, /Once a day, asks github\.com/, `${view}: updates are only looked up on a press`);
  }
});
