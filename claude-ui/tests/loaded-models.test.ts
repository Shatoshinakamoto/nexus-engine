/**
 * File: claude-ui/tests/loaded-models.test.ts
 * Purpose: the loaded-models list (Models > Loaded, My Models, status bar): every loaded model gets its Eject button
 *          whatever name the lists use, both services are shown, ejects go to the service that holds the model, and a
 *          failed refresh never leaves an old model on the screen (owner report 2026-12-26).
 * Inputs: plain values and the demo bridge (no shell, no network).
 * Security: hostile answers are bounded and typed (CWE-20, CWE-400).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { findLoaded, MAX_LOADED_ROWS, parseLoaded, stateText } from "../src/lib/loadedModels.ts";
import { createMockHub } from "../src/bridge/mockHub.ts";
import { getState, openLoadedModels } from "../src/lib/store.ts";
import { StatusBar } from "../src/layout/StatusBar.tsx";
import { BridgeProvider } from "../src/lib/bridge-context.tsx";
import { createMockBridge } from "../src/bridge/mock.ts";

test("every name the lists use finds its loaded model", () => {
  const { rows } = parseLoaded({
    models: [
      { name: "tiny", nexus_source: "runtime", nexus_names: ["tiny", "tiny.nxm"] },
      { name: "ollama--llama3.2--3b", nexus_source: "runtime", nexus_names: ["ollama--llama3.2--3b", "llama3.2:3b"] },
      { name: "old-runtime", nexus_source: "runtime" },
      { name: "qwen2.5:latest", nexus_source: "ollama" },
    ],
  });
  assert.equal(findLoaded(rows, "tiny.nxm")?.name, "tiny");
  assert.equal(findLoaded(rows, "old-runtime.dbrt")?.name, "old-runtime", "a runtime without nexus_names still matches");
  assert.equal(findLoaded(rows, "llama3.2:3b")?.name, "ollama--llama3.2--3b");
  assert.equal(findLoaded(rows, "x", "llama3.2:3b")?.name, "ollama--llama3.2--3b", "by the list's direct label");
  assert.equal(findLoaded(rows, "qwen2.5")?.source, "ollama");
  assert.equal(findLoaded(rows, "tin"), undefined);
  assert.equal(findLoaded(rows, "tiny:3b"), undefined);
});

test("an exact name wins over a bare one", () => {
  const { rows } = parseLoaded({ models: [{ name: "a", nexus_source: "runtime" }, { name: "a:latest", nexus_source: "ollama" }] });
  assert.equal(findLoaded(rows, "a:latest")?.source, "ollama");
  assert.equal(findLoaded(rows, "a")?.source, "runtime");
});

test("text models, media engines, memory and a silent service are all read", () => {
  const l = parseLoaded({
    models: [{ name: "m", size: 10, nexus_memory: { estimated_bytes: 30 }, nexus_in_use: true, expires_at: "" }],
    nexus_components: [{ name: "music-musicgen", nexus_kind: "music", nexus_idle_secs: 130 }],
    nexus_memory: { budget_bytes: 60, total_bytes: 100, available_bytes: 40, process_bytes: 31 },
    nexus_sources: { runtime: { state: "ok" }, ollama: { state: "error", error: "timeout" } },
  });
  assert.deepEqual(l.rows.map((r) => [r.name, r.kind, r.bytes, r.inUse]), [["m", "text", 30, true], ["music-musicgen", "music", null, false]]);
  assert.deepEqual(l.memory, { budgetBytes: 60, totalBytes: 100, availableBytes: 40, processBytes: 31 });
  assert.equal(l.problems.length, 1);
  assert.match(l.problems[0], /Ollama.*timeout/);
  assert.equal(stateText(l.rows[0], 0), "In use now");
  assert.equal(stateText(l.rows[1], 0), "Idle for 2 min · stays until you eject it or memory runs low");
  assert.match(stateText({ ...l.rows[1], expiresAt: 600_000 }, 0), /unloads in 10 min/);
});

test("hostile answers are bounded and typed", () => {
  for (const bad of [null, 1, "x", [], { models: "x" }, { models: [null, 1, {}, { name: 5 }] }]) assert.deepEqual(parseLoaded(bad).rows, []);
  const many = parseLoaded({ models: Array.from({ length: 5000 }, (_, i) => ({ name: `m${i}`, size: "9", expires_at: 5, nexus_source: "http://x", nexus_names: "x" })) });
  assert.equal(many.rows.length, MAX_LOADED_ROWS);
  assert.deepEqual(many.rows[0], { name: "m0", source: "runtime", names: ["m0"], kind: "text", bytes: null, bytesAreMemory: false, gpuBytes: 0, inUse: false, idleSecs: null, expiresAt: null });
});

test("demo shell: load, list with both services, eject from the right one", async () => {
  const hub = createMockHub();
  const demo = ["runtime:qwen2.5-0.5b.nxm", "runtime:mistral-7b"];
  await hub.runtimeModels.load("tiny.nxm");
  const read = async () => {
    const r = await hub.runtimeModels.loaded();
    assert.ok(r.ok);
    return parseLoaded(r.data).rows.map((x) => `${x.source}:${x.name}`);
  };
  assert.deepEqual(await read(), [...demo, "runtime:tiny.nxm", "ollama:llama3.2:latest"]);
  await hub.runtimeModels.eject("llama3.2:latest", "ollama");
  assert.deepEqual(await read(), [...demo, "runtime:tiny.nxm"]);
  await hub.runtimeModels.eject("tiny.nxm");
  assert.deepEqual(await read(), demo);
});

test("the status bar opens Models > Loaded", () => {
  const html = renderToStaticMarkup(createElement(BridgeProvider, { bridge: createMockBridge(), children: createElement(StatusBar) } as never));
  assert.match(html, /<button[^>]*statusbar-link/);
  openLoadedModels();
  assert.equal(getState().view, "models");
  assert.equal(getState().modelsTab, "loaded");
});
