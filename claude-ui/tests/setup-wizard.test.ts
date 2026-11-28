/**
 * File: claude-ui/tests/setup-wizard.test.ts
 * Purpose: Unit tests for the first-run wizard's pure rules (src/views/Setup.tsx, plan section 5.5) and for the
 *          demo bridge's setup methods: the step order, what Finish saves and shows, which services start or
 *          restart afterwards, the default model it preselects, and how an import preview is applied.
 * Inputs: default settings with hostile and edge-case changes; the demo bridge.
 * Security: checks that Finish goes through the settings validator (CWE-20), that a program change is listed as
 *           one that asks the person (CWE-78, NIST CM-5), that Studio's engine state file is used only when the
 *           person keeps it (CWE-73), that a service started elsewhere is never restarted (CWE-283), and that the
 *           demo bridge refuses a path that is not a NEXUS program (CWE-345).
 * Dependencies: node:test, node:assert.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { applyImport, finishedConfig, groupImportItems, launchChanged, pickDefaultModel, servicesToRestart, servicesToStart, wizardChanges, wizardSteps } from "../src/views/Setup.tsx";
import { createMockBridge } from "../src/bridge/mock.ts";
import { defaultConfig } from "../src/shared/config.ts";
import type { DesktopConfig, ImportItem, ImportPreview, ServiceStatus } from "../src/bridge/types.ts";

const status = (id: ServiceStatus["id"], state: ServiceStatus["state"]): ServiceStatus => ({
  id,
  label: id,
  state,
  managed: id !== "ollama",
  port: 0,
  url: "",
  pid: null,
  startedAt: null,
  version: null,
  restarts: 0,
  lastError: null,
});

const withProxy = (c: DesktopConfig, patch: Partial<DesktopConfig["services"]["proxy"]>): DesktopConfig => ({ ...c, services: { ...c.services, proxy: { ...c.services.proxy, ...patch } } });

test("the wizard's steps: Import comes second, and only when there is something to import", () => {
  assert.deepEqual(wizardSteps(true), ["welcome", "import", "programs", "ollama", "models", "privacy", "done"]);
  assert.deepEqual(wizardSteps(false), ["welcome", "programs", "ollama", "models", "privacy", "done"]);
});

test("Finish saves the draft with setup marked done, through the validator, and lists what asks", () => {
  const saved = defaultConfig();
  const draft = withProxy({ ...saved, mockUpstream: false }, { binary: "/opt/nexus/bin/nexus-proxy" });
  const r = finishedConfig(draft);
  assert.ok(r.ok);
  assert.equal(r.config.setupDone, true);
  assert.equal(draft.setupDone, false, "the draft itself is not changed");
  const changes = wizardChanges(saved, r.config);
  assert.ok(!changes.some((c) => c.path === "setupDone"), "every finish marks setup done; that line is not shown");
  const program = changes.find((c) => c.path === "services.proxy.binary");
  assert.ok(program?.sensitive, "a new program asks the person in a system dialog");
  assert.ok(changes.some((c) => c.path === "mockUpstream" && !c.sensitive));
  // A draft the validator refuses is never sent.
  const bad = finishedConfig({ ...draft, engineStatePath: "relative/state.db" });
  assert.equal(bad.ok, false);
  const bad2 = finishedConfig(withProxy(draft, { port: 80 }));
  assert.equal(bad2.ok, false);
  // An unchanged draft only marks setup done.
  const same = finishedConfig(saved);
  assert.ok(same.ok);
  assert.deepEqual(wizardChanges(saved, same.config), []);
});

test("a service restarts only when a setting its launch reads changed", () => {
  const a = defaultConfig();
  assert.equal(launchChanged(a, a, "proxy"), false);
  assert.equal(launchChanged(a, { ...a, appearance: { ...a.appearance, theme: "dark" } }, "proxy"), false, "the theme is not a launch setting");
  assert.equal(launchChanged(a, { ...a, mockUpstream: false }, "proxy"), true);
  assert.equal(launchChanged(a, { ...a, engineStatePath: "/home/me/.nexus-studio/nexus_state.db" }, "proxy"), true);
  assert.equal(launchChanged(a, { ...a, services: { ...a.services, ollama: { port: 11500 } } }, "proxy"), true);
  assert.equal(launchChanged(a, withProxy(a, { args: ["--verbose"] }), "proxy"), true);
  assert.equal(launchChanged(a, withProxy(a, { args: ["--verbose"] }), "runtime"), false);
  assert.equal(launchChanged(a, { ...a, modelRoots: ["/models"] }, "runtime"), true, "the runtime's models folder is the first model folder");
  assert.equal(launchChanged(a, { ...a, modelRoots: ["/models"] }, "proxy"), false);
});

test("after a save, services that start with the app start, and running ones restart only for their own changes", () => {
  const prev = defaultConfig();
  const all = (proxy: ServiceStatus["state"], runtime: ServiceStatus["state"] = "stopped", gateway: ServiceStatus["state"] = "stopped") => [status("proxy", proxy), status("runtime", runtime), status("gateway", gateway), status("ollama", "external")];
  // Only the proxy starts with the app by default.
  for (const state of ["stopped", "crashed", "unavailable"] as const) assert.deepEqual(servicesToStart(prev, prev, all(state)), [{ id: "proxy", action: "start" }], state);
  assert.deepEqual(servicesToStart(prev, prev, all("running")), [], "running with the same settings: left alone");
  assert.deepEqual(servicesToStart(prev, { ...prev, mockUpstream: false }, all("running")), [{ id: "proxy", action: "restart" }]);
  assert.deepEqual(servicesToStart(prev, { ...prev, mockUpstream: false }, all("unhealthy")), [{ id: "proxy", action: "restart" }]);
  // SECURITY: a service started elsewhere is never restarted, and one already changing state is not touched (CWE-283).
  assert.deepEqual(servicesToStart(prev, { ...prev, mockUpstream: false }, all("external")), []);
  assert.deepEqual(servicesToStart(prev, { ...prev, mockUpstream: false }, all("starting")), []);
  // A service the person turned off, or that does not start with the app, stays as it is.
  assert.deepEqual(servicesToStart(prev, withProxy(prev, { autoStart: false }), all("stopped")), []);
  assert.deepEqual(servicesToStart(prev, withProxy(prev, { enabled: false }), all("stopped")), []);
  const runtimeToo: DesktopConfig = { ...prev, services: { ...prev.services, runtime: { ...prev.services.runtime, autoStart: true } } };
  assert.deepEqual(servicesToStart(prev, runtimeToo, all("running", "stopped")), [{ id: "runtime", action: "start" }]);
  // No status yet (the list has not arrived) counts as stopped.
  assert.deepEqual(servicesToStart(prev, prev, []), [{ id: "proxy", action: "start" }]);
});

test("the preselected model: the current one, else the suggested one, else the first that is not for embeddings", () => {
  const models = [{ name: "nomic-embed-text:latest" }, { name: "qwen2.5-coder:7b" }, { name: "llama3.2:1b" }];
  assert.equal(pickDefaultModel(models, "qwen2.5-coder:7b"), "qwen2.5-coder:7b");
  assert.equal(pickDefaultModel(models, ""), "llama3.2:1b");
  assert.equal(pickDefaultModel(models, "gone:latest"), "llama3.2:1b", "a model Ollama no longer has is replaced");
  assert.equal(pickDefaultModel([{ name: "nomic-embed-text:latest" }, { name: "mistral:7b" }], ""), "mistral:7b");
  assert.equal(pickDefaultModel([{ name: "nomic-embed-text:latest" }], ""), "");
  assert.equal(pickDefaultModel([], "llama3.2"), "");
  assert.equal(pickDefaultModel([{ name: "llama3.2:1b" }], ""), "llama3.2:1b");
});

test("an import preview is grouped by outcome, and Studio's engine state is used only when kept", () => {
  const items: ImportItem[] = [
    { key: "dbPath", status: "offer", detail: "Keep using your existing engine state: /home/me/.nexus-studio/nexus_state.db" },
    { key: "proxyUrl", status: "imported", detail: "Proxy port 11435 (no change)" },
    { key: "modelsDir", status: "skipped", detail: "That folder does not exist on this computer." },
    { key: "allowWriteTools", status: "not-imported", detail: "Not imported: security-relevant." },
  ];
  const g = groupImportItems(items);
  assert.deepEqual([g.offer.length, g.imported.length, g.skipped.length, g.left.length], [1, 1, 1, 1]);
  const preview: Extract<ImportPreview, { ok: true }> = { ok: true, source: "studio", path: "~/.nexus-studio/studio-settings.json", config: { ...defaultConfig(), mockUpstream: false }, items, engineState: "/home/me/.nexus-studio/nexus_state.db" };
  const off = applyImport(preview, false);
  assert.equal(off.engineStatePath, null, "off by default: this app keeps its own engine state");
  assert.equal(off.mockUpstream, false);
  const on = applyImport(preview, true);
  assert.equal(on.engineStatePath, "/home/me/.nexus-studio/nexus_state.db");
  assert.equal(preview.config.engineStatePath, null, "the preview itself is not changed");
  on.services.proxy.port = 1;
  assert.equal(preview.config.services.proxy.port, 11435, "the result is a copy");
  // The other app's preview offers nothing; its own engine state file (already checked by the shell) is kept.
  const other = applyImport({ ...preview, source: "other", engineState: null, config: { ...defaultConfig(), engineStatePath: "/home/me/state.db" } }, true);
  assert.equal(other.engineStatePath, "/home/me/state.db");
});

test("the demo bridge's setup methods behave like the shells", async () => {
  const bridge = createMockBridge();
  const found = await bridge.setup.find(null);
  assert.ok(found.ok);
  assert.ok(found.programs.every((p) => p.path.endsWith(p.service === "proxy" ? "nexus-proxy" : "nexus-runtime")));
  assert.ok(found.skippedPathEntries >= 1, "the demo PATH has a relative '.' entry, which is not searched");
  assert.equal(found.imports.studio, "~/.nexus-studio/studio-settings.json");
  const bad = await bridge.setup.find("relative/folder");
  assert.equal(bad.ok, false);
  // SECURITY: only a file named like the NEXUS program is ever checked (CWE-345).
  const refused = await bridge.setup.checkProgram("proxy", "/usr/bin/bash");
  assert.equal(refused.ok, false);
  const ok = await bridge.setup.checkProgram("proxy", "/usr/local/bin/nexus-proxy");
  assert.deepEqual(ok, { ok: true, version: "0.1.0" });
  const studio = await bridge.setup.importPreview("studio");
  assert.ok(studio.ok);
  assert.ok(studio.items.some((i) => i.key === "allowWriteTools" && i.status === "not-imported"), "security-relevant Studio keys never come over");
  assert.ok(studio.items.some((i) => i.key === "dbPath" && i.status === "offer"));
  assert.equal(studio.config.engineStatePath, null, "the engine state file is only offered");
  const other = await bridge.setup.importPreview("other");
  assert.equal(other.ok, false);
  // Ollama is asked directly, so it answers even while the proxy is stopped.
  await bridge.services.stop("proxy");
  const ollama = await bridge.setup.ollama();
  assert.equal(ollama.running, true);
  assert.ok(ollama.models.length >= 2);
});

test("Settings restarts only running services whose launch settings changed (F7)", () => {
  const prev = defaultConfig();
  const next = { ...prev, mockUpstream: false };
  const all = (proxy: ServiceStatus["state"]) => [status("proxy", proxy), status("runtime", "running"), status("gateway", "stopped")];
  assert.deepEqual(servicesToRestart(prev, next, all("running")), ["proxy"]);
  assert.deepEqual(servicesToRestart(prev, next, all("unhealthy")), ["proxy"]);
  for (const state of ["stopped", "starting", "external", "crashed"] as const) assert.deepEqual(servicesToRestart(prev, next, all(state)), [], state);
  assert.deepEqual(servicesToRestart(prev, prev, all("running")), [], "nothing changed, nothing restarted");
});
