/**
 * File: claude-ui/tests/config.test.ts
 * Purpose: Unit tests for the desktop settings validator (src/shared/config.ts), the one gate every settings
 *          write, import and renderer request passes through in both shells.
 * Inputs: hand-written good and malicious configs. Outputs: node:test results.
 * Security: covers the controls the validator promises: allow-list validation and dropped unknown keys (CWE-20),
 *           no shell metacharacters or `..` in program paths (CWE-78, CWE-22), reserved launch flags that keep
 *           services on 127.0.0.1 (NIST SC-7), unprivileged unique ports, no plain-text credentials (CWE-798),
 *           fail-closed tool risk levels, control-character rejection (CWE-117) and the import size cap (CWE-400).
 * Dependencies: node:test, node:assert (built in); run with `npm test` (tsx).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { BINARY_PATTERN, MAX_CONFIG_BYTES, checkModelLibraryDir, RESERVED_FLAGS, TUNING_FIELDS, defaultConfig, parseConfigJson, validateConfig } from "../src/shared/config.ts";

/** Validates `input` and returns the error text, failing the test if it was accepted. */
function rejects(input: unknown): string {
  const r = validateConfig(input);
  assert.equal(r.ok, false, `expected rejection of ${JSON.stringify(input).slice(0, 200)}`);
  return r.ok ? "" : r.error;
}

/** Validates `input`, failing the test if it was rejected. */
function accepts(input: unknown) {
  const r = validateConfig(input);
  assert.ok(r.ok, r.ok ? "" : r.error);
  return r.config;
}

test("the default config is valid and round-trips unchanged", () => {
  const d = defaultConfig();
  assert.deepEqual(accepts(d), d);
  assert.deepEqual(accepts({}), d, "an empty object means all defaults");
});

test("defaults keep risky features off and the gateway on the app's own Node", () => {
  const d = defaultConfig();
  assert.equal(d.services.gateway.enabled, false);
  assert.equal(d.services.gateway.binary, "node");
  assert.equal(d.privacy.allowUpdateChecks, false);
  assert.equal(d.privacy.allowMatureModels, false, "mature models are off until the person turns them on (D10)");
  assert.deepEqual(d.mcp, { servers: [], allowedTools: [], toolPolicies: {} });
  for (const port of [d.services.proxy.port, d.services.runtime.port, d.services.gateway.port, d.services.ollama.port]) {
    assert.ok(port >= 1024, "unprivileged ports only");
  }
});

test("unknown keys are dropped, at the top level and inside sections", () => {
  const c = accepts({ evil: true, services: { proxy: { port: 12000, shell: "/bin/sh" } }, chat: { systemPromptFile: "/etc/passwd" } });
  assert.equal("evil" in c, false);
  assert.equal("shell" in c.services.proxy, false);
  assert.equal("systemPromptFile" in c.chat, false);
  assert.equal(c.services.proxy.port, 12000);
});

test("non-object input and a wrong version are refused", () => {
  for (const bad of [null, 1, "x", [], true]) assert.match(rejects(bad), /^config:/);
  assert.match(rejects({ version: 2 }), /^version:/);
});

test("program names: bare names and absolute paths only, no shell metacharacters or ..", () => {
  for (const ok of ["nexus-proxy", "nexus_proxy.exe", "/usr/local/bin/nexus-proxy", "C:\\Program Files\\NEXUS\\nexus-proxy.exe", "D:/tools/nexus-proxy.exe"]) {
    assert.equal(accepts({ services: { proxy: { binary: ok } } }).services.proxy.binary, ok);
  }
  for (const bad of ["nexus-proxy; rm -rf ~", "$(curl evil)", "bin/nexus-proxy", "./nexus-proxy", "/opt/../../bin/sh", "C:\\x\\..\\..\\cmd.exe", "nexus`id`", "a|b", "/tmp/x>y", "", "a b"]) {
    assert.match(rejects({ services: { proxy: { binary: bad } } }), /services\.proxy\.binary/, bad);
  }
  assert.equal(BINARY_PATTERN.test("x".repeat(65)), false, "bare names are at most 64 characters");
});

test("reserved launch flags cannot be added as arguments, including --flag=value", () => {
  for (const [service, flags] of Object.entries(RESERVED_FLAGS)) {
    for (const flag of flags) {
      assert.match(rejects({ services: { [service]: { args: [flag, "x"] } } }), /is set by NEXUS Desktop itself/);
      assert.match(rejects({ services: { [service]: { args: [`${flag}=0.0.0.0`] } } }), /is set by NEXUS Desktop itself/);
    }
  }
  assert.deepEqual(accepts({ services: { proxy: { args: ["--log-json", "--token-budget", "4096"] } } }).services.proxy.args, ["--log-json", "--token-budget", "4096"]);
});

test("arguments are bounded and free of control characters", () => {
  assert.match(rejects({ services: { proxy: { args: Array(33).fill("--x") } } }), /at most 32/);
  assert.match(rejects({ services: { proxy: { args: ["x".repeat(513)] } } }), /up to 512/);
  assert.match(rejects({ services: { proxy: { args: ["--a\n--host=0.0.0.0"] } } }), /control characters/);
  assert.match(rejects({ services: { proxy: { args: "--log-json" } } }), /list/);
});

test("ports must be unprivileged and unique", () => {
  assert.match(rejects({ services: { proxy: { port: 80 } } }), /1024-65535/);
  assert.match(rejects({ services: { proxy: { port: 70000 } } }), /1024-65535/);
  assert.match(rejects({ services: { proxy: { port: 11435.5 } } }), /whole number/);
  assert.match(rejects({ services: { runtime: { port: 11435 } } }), /own port/);
  assert.match(rejects({ services: { ollama: { port: 11437 } } }), /own port/);
});

test("credentials in MCP server env must be keychain references", () => {
  const server = (env: Record<string, string>) => ({ mcp: { servers: [{ name: "gh", type: "stdio", command: "npx", args: ["-y", "x"], env }] } });
  // Fake token assembled at run time so secret scanners do not flag it.
  assert.match(rejects(server({ GITHUB_TOKEN: "ghp" + "_" + "abcdefghijklmnopqrstuvwxyz0123456789" })), /looks like a credential/);
  assert.match(rejects(server({ OPENAI_API_KEY: "sk-123" })), /looks like a credential/);
  assert.match(rejects(server({ DB_PASSWORD: "hunter2" })), /looks like a credential/);
  const ok = accepts(server({ GITHUB_TOKEN: "${secret:GITHUB_TOKEN}", LOG_LEVEL: "info" }));
  assert.deepEqual(ok.mcp.servers[0], { name: "gh", type: "stdio", command: "npx", args: ["-y", "x"], env: { GITHUB_TOKEN: "${secret:GITHUB_TOKEN}", LOG_LEVEL: "info" } });
  assert.match(rejects(server({ "BAD-NAME": "x" })), /invalid variable name/);
});

test("SSE servers need http(s) without credentials", () => {
  const sse = (url: string) => ({ mcp: { servers: [{ name: "remote", type: "sse", url }] } });
  assert.equal(accepts(sse("http://127.0.0.1:9000/sse")).mcp.servers[0].type, "sse");
  for (const bad of ["https://user:pw@example.com/sse", "ftp://example.com", "file:///etc/passwd", "not a url"]) assert.match(rejects(sse(bad)), /mcp\.servers\[0\]\.url/);
  assert.match(rejects({ mcp: { servers: [{ name: "x", type: "websocket" }] } }), /stdio or sse/);
});

test("server names are unique and allowed tools must name a configured server", () => {
  const s = { name: "fs", type: "stdio", command: "npx" };
  assert.match(rejects({ mcp: { servers: [s, { ...s, name: "FS" }] } }), /unique/);
  assert.match(rejects({ mcp: { servers: [s], allowedTools: ["git:status"] } }), /not configured/);
  assert.match(rejects({ mcp: { servers: [s], allowedTools: ["fs:read", "fs:read"] } }), /unique/);
  assert.match(rejects({ mcp: { servers: [s], allowedTools: ["read"] } }), /server:tool/);
});

test("allowed tools without a risk level fail closed to destructive", () => {
  const c = accepts({ mcp: { servers: [{ name: "fs", type: "stdio", command: "npx" }], allowedTools: ["fs:read_file", "fs:write_file"], toolPolicies: { "fs:read_file": "readonly", "other:tool": "readonly" } } });
  assert.deepEqual(c.mcp.toolPolicies, { "fs:read_file": "readonly", "fs:write_file": "destructive" }, "policies for tools that are not allowed are dropped");
  assert.match(rejects({ mcp: { servers: [{ name: "fs", type: "stdio", command: "npx" }], allowedTools: ["fs:x"], toolPolicies: { "fs:x": "harmless" } } }), /one of readonly, write, destructive/);
});

test("model folders are absolute, de-duplicated and capped", () => {
  assert.deepEqual(accepts({ modelRoots: ["/models", "/models", " ", "~/llm", "C:\\models"] }).modelRoots, ["/models", "~/llm", "C:\\models"]);
  assert.match(rejects({ modelRoots: ["models"] }), /absolute folder path/);
  assert.match(rejects({ modelRoots: ["../models"] }), /absolute folder path/);
  assert.match(rejects({ modelRoots: Array.from({ length: 17 }, (_, i) => `/m${i}`) }), /at most 16/);
});

test("text settings refuse control characters and bad formats", () => {
  assert.match(rejects({ chat: { defaultModel: "llama3\u0000" } }), /control characters/);
  assert.match(rejects({ chat: { defaultModel: "llama 3; rm" } }), /invalid format/);
  assert.equal(accepts({ chat: { defaultModel: "hf.co/org/model:Q4_K_M" } }).chat.defaultModel, "hf.co/org/model:Q4_K_M");
  assert.match(rejects({ chat: { temperature: 3 } }), /0-2/);
  assert.match(rejects({ appearance: { theme: "neon" } }), /system, light, dark/);
});

test("the global shortcut accepts accelerators only", () => {
  assert.equal(accepts({ shortcuts: { quickAsk: "CommandOrControl+Shift+Space" } }).shortcuts.quickAsk, "CommandOrControl+Shift+Space");
  assert.equal(accepts({ shortcuts: { quickAsk: null } }).shortcuts.quickAsk, null);
  for (const bad of ["Space", "Ctrl+Shift+Alt+Meta+K", "Ctrl+Enter", "Ctrl+Shift+F13"]) assert.match(rejects({ shortcuts: { quickAsk: bad } }), /shortcuts\.quickAsk/, bad);
});

test("live tuning keeps known keys within the proxy's own ranges", () => {
  const c = accepts({ tuning: { token_budget: 4096, semantic_cache_threshold: 0.9, quality_tier: "high", system_instructions_override: "   ", unknown_key: 1 } });
  assert.deepEqual(c.tuning, { token_budget: 4096, semantic_cache_threshold: 0.9, quality_tier: "high", system_instructions_override: null });
  for (const f of TUNING_FIELDS) {
    if (f.kind === "int" || f.kind === "number") {
      assert.match(rejects({ tuning: { [f.key]: f.max + 1 } }), new RegExp(`tuning\\.${f.key}`));
      assert.match(rejects({ tuning: { [f.key]: f.min - 1 } }), new RegExp(`tuning\\.${f.key}`));
    }
    if (f.kind === "enum") assert.match(rejects({ tuning: { [f.key]: "nope" } }), new RegExp(`tuning\\.${f.key}`));
  }
  assert.equal(accepts({ tuning: { system_instructions_override: "Line 1\n\tLine 2" } }).tuning.system_instructions_override, "Line 1\n\tLine 2");
  assert.match(rejects({ tuning: { system_instructions_override: "a\u0000b" } }), /control characters/);
});

test("parseConfigJson caps size before parsing and reports bad JSON plainly", () => {
  assert.match((parseConfigJson("x".repeat(MAX_CONFIG_BYTES + 1)) as { error: string }).error, /larger than 64 KiB/);
  assert.match((parseConfigJson("{not json") as { error: string }).error, /not valid JSON/);
  assert.equal(parseConfigJson(JSON.stringify(defaultConfig())).ok, true);
  // A prototype-pollution attempt is just an unknown key.
  const r = parseConfigJson('{"__proto__": {"polluted": true}, "constructor": {"prototype": {"x": 1}}}');
  assert.equal(r.ok, true);
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
});

test("modelLibraryDir: an absolute folder or left out (PC finding 2026-12-13)", () => {
  const ok = validateConfig({ modelLibraryDir: "A:\\nexus-models" });
  assert.ok(ok.ok);
  if (ok.ok) {
    assert.equal(ok.config.modelLibraryDir, "A:\\nexus-models");
    assert.equal(Object.keys(ok.config).at(-1), "modelLibraryDir", "written after tuning, as the Rust shell does");
  }
  const empty = validateConfig({ modelLibraryDir: "" });
  assert.ok(empty.ok && !("modelLibraryDir" in empty.config), "empty means the default and is left out");
  assert.ok(!("modelLibraryDir" in defaultConfig()));
  for (const bad of ["models", "/a/../b", "~/x", "/a\u202eb", 5, "/".repeat(1025)]) {
    assert.equal(validateConfig({ modelLibraryDir: bad }).ok, false, String(bad));
  }
  assert.deepEqual(checkModelLibraryDir("/mnt/a"), { ok: true, path: "/mnt/a" });
});

test("hfMirror and hfMirrorTrustHashes validate per NTI-126 / NTI-137 policy", () => {
  const ok = accepts({ hfMirror: "https://hf-mirror.com/", hfMirrorTrustHashes: true });
  assert.equal(ok.hfMirror, "https://hf-mirror.com");
  assert.equal(ok.hfMirrorTrustHashes, true);

  const empty = accepts({ hfMirror: "   " });
  assert.equal("hfMirror" in empty, false);
  assert.equal("hfMirrorTrustHashes" in empty, false);

  for (const bad of [
    "http://hf-mirror.com",
    "https://127.0.0.1",
    "https://localhost",
    "https://huggingface.co",
    "https://lmstudio.ai",
    "https://user:pw@hf-mirror.com",
    "https://hf-mirror.com?x=1",
  ]) {
    assert.match(rejects({ hfMirror: bad }), /^hfMirror:/, bad);
  }
});
