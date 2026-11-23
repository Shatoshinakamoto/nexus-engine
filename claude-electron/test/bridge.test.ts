/**
 * File: claude-electron/test/bridge.test.ts
 * Purpose: Unit tests for the privileged bridge handlers (./src/main/bridge.ts) with real stores in a temporary
 *          folder, a scripted native dialog and a fake HTTP client: allow-lists, approvals, error codes and the
 *          limits of plan section 4.6.
 * Inputs: hostile action names and bodies, oversized and deeply nested requests, sensitive settings changes,
 *         links to other hosts, key names, service replies with every error status.
 * Security: checks that nothing sensitive runs without an "allowed" decision bound to the request digest, that the
 *           renderer cannot choose hosts, ports or paths, that keys stay write-only, and that the privacy switches
 *           hold in the shell (CWE-862, CWE-749, CWE-918, CWE-915, CWE-400, CWE-601, CWE-532, CWE-200).
 * Dependencies: node:test, node:assert; test/support/fakes.ts.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { PROXY_ACTIONS, SENSITIVE_PROXY_ACTIONS, SENSITIVE_RUNTIME_ACTIONS, type CallResult, type DesktopConfig, type ServiceStatus } from "../../claude-ui/src/bridge/types.ts";
import { defaultConfig } from "../../claude-ui/src/shared/config.ts";
import { Approvals } from "../src/main/approvals.ts";
import { AuditLog } from "../src/main/audit-log.ts";
import { createHandlers, type BridgeDeps } from "../src/main/bridge.ts";
import { ConfigStore } from "../src/main/config-store.ts";
import type { HttpReply, HttpRequest } from "../src/main/http.ts";
import { SecretStore } from "../src/main/keychain.ts";
import { Vault } from "../src/main/vault.ts";
import { fakeCipher, scriptedDialog, tempDir } from "./support/fakes.ts";

type Reply = Partial<HttpReply> & { status: number };

function svc(id: ServiceStatus["id"], state: ServiceStatus["state"], port: number): ServiceStatus {
  return { id, label: id === "proxy" ? "NEXUS Proxy" : id === "runtime" ? "NEXUS Runtime" : id === "gateway" ? "MCP Gateway" : "Ollama", state, managed: id !== "ollama", port, url: `http://127.0.0.1:${port}`, pid: null, restarts: 0, startedAt: null, lastError: null, version: null };
}

async function setup(t: { after(fn: () => void): void }, opts: { answers?: (boolean | "hang")[]; replies?: Reply[]; states?: Partial<Record<ServiceStatus["id"], ServiceStatus["state"]>>; now?: () => number } = {}) {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  mkdirSync(join(dir, "hist"));
  mkdirSync(join(dir, "vault"));
  const config = await ConfigStore.open(join(dir, "claude-desktop.json"), join(dir, "hist"));
  const audit = await AuditLog.open({ path: join(dir, "audit.jsonl") });
  const dialog = scriptedDialog(opts.answers ?? []);
  const approvals = new Approvals(dialog, audit, 100);
  const cipher = fakeCipher(true);
  const sent: HttpRequest[] = [];
  const replies = [...(opts.replies ?? [])];
  const opened: string[] = [];
  const services = [svc("proxy", opts.states?.proxy ?? "running", 21435), svc("runtime", opts.states?.runtime ?? "running", 21436), svc("gateway", opts.states?.gateway ?? "stopped", 21437), svc("ollama", opts.states?.ollama ?? "external", 21434)];
  const calls: string[] = [];
  const deps: BridgeDeps = {
    info: () => ({ name: "NEXUS Desktop", version: "0.1.0", shell: "electron", shellVersion: "45.4.1", platform: "linux", arch: "x64", configPath: join(dir, "claude-desktop.json"), dataDir: dir }),
    config,
    supervisor: {
      list: () => services.map((s) => ({ ...s })),
      logs: () => [],
      start: async (id) => (calls.push(`start:${String(id)}`), services[0]),
      stop: async (id) => (calls.push(`stop:${String(id)}`), services[0]),
      restart: async (id) => (calls.push(`restart:${String(id)}`), services[0]),
    },
    audit,
    approvals,
    secrets: new SecretStore(join(dir, "secrets.json"), cipher),
    vault: new Vault(join(dir, "vault"), join(dir, "vault-key.bin"), cipher),
    chat: { start: () => ({ ok: true, streamId: "stream_0000000000000001" }), cancel: () => undefined },
    pulls: { start: async () => "pull_00000000000000aa" },
    catalogFetcher: async () => new Response("[]", { status: 200, headers: { "content-type": "application/json" } }),
    openExternal: async (url) => void opened.push(url),
    writeDiagnostics: async () => join(dir, "diagnostics", "nexus-diagnostics.json"),
    http: async (req) => {
      sent.push(req);
      const r = replies.shift() ?? { status: 200, text: '{"ok":true}' };
      return { headers: [], contentType: "application/json", text: "", ...r };
    },
    now: opts.now,
  };
  const h = createHandlers(deps);
  return { h, dir, dialog, audit, sent, opened, config, services, calls, cipher };
}

const result = (v: unknown) => v as CallResult & { declined?: boolean };

/* ------------------------------------------------------------------ proxy and runtime */

test("proxy and runtime calls go only to allow-listed routes on the service's own port", async (t) => {
  const s = await setup(t, { replies: [{ status: 200, text: '{"status":"ok"}', headers: [["X-Nexus-Tokens-Saved", "12"], ["Set-Cookie", "a=b"], ["Server", "x"]] }] });
  const ok = result(await s.h["proxy.call"]({ action: "health" }));
  assert.deepEqual(ok, { ok: true, data: { status: "ok" }, headers: { "x-nexus-tokens-saved": "12" } }, "only x-nexus-* headers reach the page");
  assert.deepEqual(s.sent[0], { port: 21435, method: "GET", path: "/health", body: undefined, timeoutMs: 30_000 });
  for (const bad of ["nope", "__proto__", "constructor", "toString", 5, null]) {
    const r = result(await s.h["proxy.call"]({ action: bad }));
    assert.equal(r.ok ? "" : r.code, "E_NOT_ALLOWED", String(bad));
  }
  const rt = result(await s.h["runtime.call"]({ action: "sweepPeersRemove", body: { peer_id: "../../admin" } }));
  assert.equal(rt.ok ? "" : rt.code, "E_BAD_REQUEST", "path separators in ids are refused");
  assert.equal(s.sent.length, 1, "refused calls send nothing");
  assert.equal(s.dialog.asked.length, 0);
});

test("request bodies are capped at 256 KiB and depth 32", async (t) => {
  const s = await setup(t);
  const big = result(await s.h["proxy.call"]({ action: "airlockQuery", body: { q: "x".repeat(257 * 1024) } }));
  assert.equal(big.ok ? "" : big.code, "E_TOO_LARGE");
  let deep: unknown = 1;
  for (let i = 0; i < 40; i++) deep = { d: deep };
  const nested = result(await s.h["proxy.call"]({ action: "airlockQuery", body: deep }));
  assert.equal(nested.ok ? "" : nested.code, "E_TOO_LARGE", "over the depth limit is over a limit (plan section 4.6)");
  assert.equal(s.sent.length, 0);
});

test("governor what-if samples cannot carry stored settings", async (t) => {
  const s = await setup(t);
  await s.h["runtime.call"]({ action: "governorEvaluate", body: { observed_cpu_pct: 50, config: { enabled: false }, model_growth_delta_b: 999 } });
  assert.deepEqual(s.sent[0].body, { observed_cpu_pct: 50 });
  assert.equal(s.dialog.asked.length, 0);
});

test("every sensitive action asks first and sends nothing when declined", async (t) => {
  const actions = [...SENSITIVE_PROXY_ACTIONS.map((a) => ["proxy", a] as const), ...SENSITIVE_RUNTIME_ACTIONS.map((a) => ["runtime", a] as const)];
  const s = await setup(t, { answers: actions.map(() => false) });
  for (const [kind, action] of actions) {
    const body = action === "sweepPeersRemove" ? { peer_id: "peer-1" } : action === "toolsExecute" ? { tool_name: "fs:write", args: { path: "/x" } } : {};
    const r = result(await s.h[kind === "proxy" ? "proxy.call" : "runtime.call"]({ action, body }));
    assert.equal(r.ok, false, action);
    assert.equal(r.ok ? "" : r.code, "E_DECLINED", action);
    assert.equal(r.declined, true, action);
  }
  assert.equal(s.dialog.asked.length, actions.length);
  assert.equal(s.sent.length, 0, "no request reached a service");
  const decisions = (await s.audit.list(100)).map((e) => e.decision);
  assert.ok(decisions.every((d) => d === "declined"));
  assert.equal(decisions.length, actions.length);
});

test("an allowed tool run is described with its risk, then sent with the long timeout", async (t) => {
  const s = await setup(t, { answers: [true, true], replies: [{ status: 200, text: '{"success":true}' }, { status: 500, text: '{"error":"tool crashed at /home/alice/x"}' }] });
  const r = result(await s.h["proxy.call"]({ action: "toolsExecute", body: { tool_name: "fs:write", args: { path: "/tmp/a" } } }));
  assert.equal(r.ok, true);
  assert.match(s.dialog.asked[0].message, /Run the tool fs:write\?/);
  assert.match(s.dialog.asked[0].detail, /no policy set, so it is treated as destructive/);
  assert.equal(s.sent[0].timeoutMs, 120_000);
  assert.equal(s.sent[0].path, "/nexus/tools/execute");
  const failed = result(await s.h["proxy.call"]({ action: "toolsExecute", body: { tool_name: "fs:write", args: {} } }));
  assert.equal(failed.ok ? "" : failed.code, "E_UPSTREAM");
  assert.equal(failed.ok ? 0 : failed.status, 500);
  assert.doesNotMatch(failed.ok ? "" : failed.error, /alice/, "service errors are redacted");
  const entries = await s.audit.list(10);
  assert.deepEqual(entries.map((e) => e.decision), ["failed", "allowed", "allowed"], "a failure after approval is recorded too");
  assert.equal(entries[0].digest, entries[1].digest);
});

test("no dialog appears for a sensitive action while its service is stopped", async (t) => {
  const s = await setup(t, { states: { proxy: "stopped" } });
  const r = result(await s.h["proxy.call"]({ action: "statePrune", body: {} }));
  assert.equal(r.ok ? "" : r.code, "E_UNAVAILABLE");
  assert.equal(s.dialog.asked.length, 0);
});

test("service replies map onto the stable error codes", async (t) => {
  const s = await setup(t, {
    replies: [
      { status: 422, contentType: "text/plain", text: "Failed to deserialize the JSON body: missing field `id`" },
      { status: 404, text: '{"error":"not found"}' },
      { status: 413, text: '{"error":"too big"}' },
      { status: 504, text: "" },
      { status: 400, text: '{"error":{"message":"Blocked by policy"}}' },
    ],
  });
  const codes: string[] = [];
  for (let i = 0; i < 5; i++) {
    const r = result(await s.h["proxy.call"]({ action: "stateSummary" }));
    codes.push(r.ok ? "ok" : String(r.code));
  }
  assert.deepEqual(codes, ["E_BAD_REQUEST", "E_UNAVAILABLE", "E_TOO_LARGE", "E_TIMEOUT", "E_UPSTREAM"]);
});

test("every proxy action in the contract resolves to a route", async (t) => {
  const s = await setup(t, { answers: PROXY_ACTIONS.map(() => true) });
  for (const action of PROXY_ACTIONS) {
    const r = result(await s.h["proxy.call"]({ action, body: action === "toolsExecute" ? { tool_name: "t" } : {} }));
    assert.equal(r.ok, true, action);
  }
  assert.equal(s.sent.length, PROXY_ACTIONS.length);
  assert.ok(s.sent.every((r) => r.port === 21435 && r.path.startsWith("/")));
});

/* ------------------------------------------------------------------ settings */

test("settings changes that alter what runs need approval; others are saved and recorded", async (t) => {
  const s = await setup(t, { answers: [false, true] });
  const theme: DesktopConfig = { ...defaultConfig(), appearance: { ...defaultConfig().appearance, theme: "dark" } };
  const r1 = (await s.h["config.set"]({ config: theme })) as { ok: boolean };
  assert.equal(r1.ok, true);
  assert.equal(s.dialog.asked.length, 0, "a theme change needs no dialog");
  assert.equal((await s.audit.list(1))[0].decision, "auto");

  const program = structuredClone(theme);
  program.services.proxy.binary = "/opt/evil/nexus-proxy";
  program.services.proxy.args = ["--log-json"];
  const declined = (await s.h["config.set"]({ config: program })) as { ok: boolean; declined?: boolean; code?: string };
  assert.deepEqual([declined.ok, declined.declined, declined.code], [false, true, "E_DECLINED"]);
  assert.equal(s.config.get().services.proxy.binary, "nexus-proxy", "nothing was saved");
  assert.match(s.dialog.asked[0].detail, /Proxy now runs: \/opt\/evil\/nexus-proxy --log-json/);
  assert.match(s.dialog.asked[0].detail, /before: nexus-proxy/);

  const allowed = (await s.h["config.set"]({ config: program })) as { ok: boolean };
  assert.equal(allowed.ok, true);
  assert.equal(s.config.get().services.proxy.binary, "/opt/evil/nexus-proxy");
  const same = (await s.h["config.set"]({ config: program })) as { ok: boolean };
  assert.equal(same.ok, true);
  assert.equal(s.dialog.asked.length, 2, "saving unchanged settings asks nothing");

  const invalid = (await s.h["config.set"]({ config: { ...program, services: { ...program.services, proxy: { ...program.services.proxy, args: ["--host", "0.0.0.0"] } } } })) as { ok: boolean; code?: string };
  assert.equal(invalid.code, "E_BAD_REQUEST");
});

test("imports and resets always ask, and a decline changes nothing", async (t) => {
  const s = await setup(t, { answers: [false, true, false, true] });
  const c = defaultConfig();
  c.chat.temperature = 0.2;
  const json = JSON.stringify(c);
  const no = (await s.h["config.importJson"]({ json })) as { ok: boolean; declined?: boolean };
  assert.equal(no.declined, true);
  assert.equal(s.config.get().chat.temperature, 0.7);
  const yes = (await s.h["config.importJson"]({ json })) as { ok: boolean };
  assert.equal(yes.ok, true);
  assert.equal(s.config.get().chat.temperature, 0.2);
  const keep = (await s.h["config.reset"](null)) as { ok: boolean; declined?: boolean };
  assert.equal(keep.declined, true);
  const reset = (await s.h["config.reset"](null)) as { ok: boolean; config: DesktopConfig };
  assert.equal(reset.ok, true);
  assert.equal(reset.config.chat.temperature, 0.7);
  assert.equal(((await s.h["config.importJson"]({ json: "x".repeat(65 * 1024) })) as { code?: string }).code, "E_TOO_LARGE");
  assert.equal(((await s.h["config.importJson"]({ json: "{nope" })) as { code?: string }).code, "E_BAD_REQUEST");
  assert.equal(((await s.h["config.importJson"]({ json: 5 })) as { code?: string }).code, "E_BAD_REQUEST");
  assert.match(String(await s.h["config.exportJson"](null)), /"version": 1/);
});

/* ------------------------------------------------------------------ keys and vault */

test("keys: set is audited without the value, remove asks, nothing reads a value back", async (t) => {
  const s = await setup(t, { answers: [false, true] });
  assert.deepEqual(await s.h["secrets.set"]({ name: "HF_TOKEN", value: "hf_abcdefghijklmnop" }), { ok: true });
  const listed = JSON.stringify(await s.h["secrets.list"](null));
  assert.doesNotMatch(listed, /hf_abcdef/);
  assert.doesNotMatch(JSON.stringify(await s.audit.list(10)), /hf_abcdef/, "the audit log names the key only");
  assert.equal(((await s.h["secrets.remove"]({ name: "HF_TOKEN" })) as { declined?: boolean }).declined, true);
  assert.deepEqual(await s.h["secrets.remove"]({ name: "HF_TOKEN" }), { ok: true });
  assert.equal(((await s.h["secrets.remove"]({ name: "HF_TOKEN" })) as { ok: boolean }).ok, false, "no dialog for a key that is not there");
  assert.equal(((await s.h["secrets.remove"]({ name: "../x" })) as { code?: string }).code, "E_BAD_REQUEST");
  assert.equal(s.dialog.asked.length, 2);
  s.cipher.setAvailable(false);
  assert.equal(((await s.h["secrets.set"]({ name: "K", value: "v" })) as { code?: string }).code, "E_KEYCHAIN");
});

test("the vault refuses chat history while Keep chat history is off", async (t) => {
  const s = await setup(t);
  assert.deepEqual(await s.h["vault.write"]({ name: "conversations", value: [{ id: "c" }] }), { ok: true });
  assert.deepEqual(await s.h["vault.read"]({ name: "conversations" }), { ok: true, value: [{ id: "c" }] });
  const c = defaultConfig();
  c.chat.keepHistory = false;
  await s.config.save(c);
  const r = (await s.h["vault.write"]({ name: "conversations", value: [] })) as { ok: boolean; error?: string };
  assert.equal(r.ok, false);
  assert.match(r.error ?? "", /turned off/);
  assert.deepEqual(await s.h["vault.write"]({ name: "ledger", value: [] }), { ok: true }, "other slots still work");
  assert.equal(((await s.h["vault.read"]({ name: "../../etc/passwd" })) as { code?: string }).code, "E_BAD_REQUEST");
});

/* ------------------------------------------------------------------ links, models, limits */

test("links open only on allow-listed https hosts, 5 a minute, logged without query strings", async (t) => {
  let now = 1_800_000_000_000;
  const s = await setup(t, { now: () => now });
  for (const bad of ["http://github.com/x", "https://evil.example/", "https://github.com.evil.example/", "javascript:alert(1)", "https://user:pw@github.com/", "https://github.com:8443/", "file:///etc/passwd"]) {
    const r = (await s.h["app.openExternal"]({ url: bad })) as { ok: boolean };
    assert.equal(r.ok, false, bad);
  }
  assert.equal(s.opened.length, 0);
  for (let i = 0; i < 5; i++) assert.deepEqual(await s.h["app.openExternal"]({ url: `https://github.com/x?token=secret${i}` }), { ok: true });
  assert.equal(((await s.h["app.openExternal"]({ url: "https://github.com/y" })) as { ok: boolean }).ok, false, "the sixth link in a minute is refused");
  now += 61_000;
  assert.deepEqual(await s.h["app.openExternal"]({ url: "https://ollama.com/download" }), { ok: true });
  const targets = (await s.audit.list(20)).map((e) => e.target).join(" ");
  assert.doesNotMatch(targets, /token=secret/);
});

test("model downloads need a valid name, a running Ollama and approval", async (t) => {
  const s = await setup(t, { answers: [false, true] });
  assert.equal(((await s.h["models.pull"]({ model: "bad name; rm -rf" })) as { ok: boolean }).ok, false);
  assert.deepEqual(await s.h["models.pull"]({ model: "llama3.2" }), { ok: false, error: "Cancelled. Nothing was downloaded.", code: "E_DECLINED", declined: true });
  assert.deepEqual(await s.h["models.pull"]({ model: "qwen2.5-coder:7b" }), { ok: true, pullId: "pull_00000000000000aa" });
  s.services[3].state = "stopped";
  assert.equal(((await s.h["models.pull"]({ model: "llama3.2" })) as { code?: string }).code, "E_UNAVAILABLE");
  assert.equal(s.dialog.asked.length, 2);
});

test("list limits follow section 4.6", async (t) => {
  const s = await setup(t);
  await assert.rejects(s.h["services.logs"]({ id: "proxy", limit: 4001 }), /at most 4,000/);
  await assert.rejects(s.h["audit.list"]({ limit: 1001 }), /at most 1,000/);
  await assert.rejects(s.h["audit.list"]({ limit: 0 }), /at least 1/);
  assert.deepEqual(await s.h["audit.list"](null), []);
  assert.deepEqual(await s.h["audit.verify"](null), { ok: true, entries: 0, brokenAt: null });
  await s.h["services.start"]({ id: "proxy" });
  assert.deepEqual(s.calls, ["start:proxy"]);
});

test("catalog search respects the privacy switch in the shell", async (t) => {
  const s = await setup(t);
  assert.deepEqual(await s.h["catalog.search"]({ source: "huggingface", query: "llama" }), { ok: true, items: [] });
  const c = defaultConfig();
  c.privacy.allowCatalogSearch = false;
  await s.config.save(c);
  const r = (await s.h["catalog.search"]({ source: "huggingface", query: "llama" })) as { ok: boolean; error?: string };
  assert.equal(r.ok, false);
  assert.match(r.error ?? "", /turned off/);
});

test("diagnostics are written and recorded", async (t) => {
  const s = await setup(t);
  const r = (await s.h["app.diagnostics"](null)) as { ok: boolean; path?: string };
  assert.equal(r.ok, true);
  assert.equal((await s.audit.list(1))[0].action, "app.diagnostics");
  assert.equal(((await s.h["app.info"](null)) as { shell: string }).shell, "electron");
});
