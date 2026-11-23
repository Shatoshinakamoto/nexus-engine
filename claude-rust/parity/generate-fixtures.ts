/**
 * File: claude-rust/parity/generate-fixtures.ts
 * Purpose: Writes `fixtures.json`: inputs and the answers the TypeScript code gives for them (claude-ui
 *          `src/shared/*`, claude-electron `src/main/{describe,approvals,errors,spawn,limits}.ts`). The Rust test
 *          `claude-rust/core/tests/parity.rs` feeds the same inputs to claude-rust-core and must get the same
 *          answers, so the two desktop variants accept, refuse, describe and hash every request identically.
 * Inputs: the TypeScript modules above; a fixed PRNG seed (the output is deterministic).
 * Outputs: claude-rust/parity/fixtures.json, or with `--check` exit code 1 when the committed file is out of date.
 * Usage: claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts [--check]
 * Security: the parity test is the control that keeps the Rust variant's allow-lists, validators, approval texts
 *           and digests from drifting away from the reviewed TypeScript ones (CWE-436 interpretation conflict,
 *           CWE-347 consent bound to the exact request, NIST SA-11 developer testing). Inputs include hostile
 *           strings: control, bidi and separator characters, astral characters cut by length caps, prototype
 *           keys, credentials, path traversal. No secrets: every token-like string here is made up.
 * Dependencies: Node.js 22+, tsx (from claude-ui's lockfile); no packages of its own.
 */

import { createHash } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { BRIDGE_METHODS } from "../../claude-ui/src/bridge/methods.ts";
import {
  MAX_VAULT_BYTES,
  PROXY_ACTIONS,
  RUNTIME_ACTIONS,
  SENSITIVE_PROXY_ACTIONS,
  SENSITIVE_RUNTIME_ACTIONS,
  VAULT_NAMES,
  type DesktopConfig,
  type ProxyAction,
  type RuntimeAction,
} from "../../claude-ui/src/bridge/types.ts";
import { chainEntry, cleanField, requestDigest, verifyChain } from "../../claude-ui/src/shared/audit.ts";
import { canonicalJson } from "../../claude-ui/src/shared/canonical.ts";
import { assertCatalogUrl, catalogRequest, installedNames, normalizeCatalog, OLLAMA_PULL_REF } from "../../claude-ui/src/shared/catalog.ts";
import { configChanges } from "../../claude-ui/src/shared/config-diff.ts";
import { defaultConfig, parseConfigJson, TUNING_FIELDS, validateConfig } from "../../claude-ui/src/shared/config.ts";
import { STRICT_CSP } from "../../claude-ui/src/shared/csp.ts";
import { GOVERNOR_SAMPLE_KEYS, PROXY_ENDPOINTS, resolveEndpoint, RUNTIME_ENDPOINTS } from "../../claude-ui/src/shared/endpoints.ts";
import { buildLaunchPlan } from "../../claude-ui/src/shared/launch.ts";
import { EXTERNAL_HOSTS, isAllowedExternal, LINKS } from "../../claude-ui/src/shared/links.ts";
import { redact } from "../../claude-ui/src/shared/redact.ts";
import { chunkStats, chunkText, filterNexusHeaders, NdjsonDecoder, parseReceipt } from "../../claude-ui/src/shared/stream.ts";
import { quote } from "../../claude-electron/src/main/approvals.ts";
import {
  describeConfigSave,
  describeImport,
  describeProxy,
  describePull,
  describeReset,
  describeRuntime,
  describeSecretRemove,
} from "../../claude-electron/src/main/describe.ts";
import { cleanText } from "../../claude-electron/src/main/errors.ts";
import * as limits from "../../claude-electron/src/main/limits.ts";
import { childEnv, noProxyWithLoopback } from "../../claude-electron/src/main/spawn.ts";

const sha256 = (text: string) => createHash("sha256").update(text, "utf8").digest("hex");

// ---------------------------------------------------------------------------------------------------------------
// Deterministic random inputs (mulberry32). The seed is fixed so the file only changes when the TypeScript does.
// ---------------------------------------------------------------------------------------------------------------
let seed = 0x6e657875; // "nexu"
function rand(): number {
  seed = (seed + 0x6d2b79f5) | 0;
  let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
  t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
  return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
}
const int = (n: number) => Math.floor(rand() * n);
const pick = <T>(xs: readonly T[]): T => xs[int(xs.length)];
const chance = (p: number) => rand() < p;

/** Pieces hostile strings are made of: controls, separators, bidi, BOM, astral characters, look-alikes. */
const PIECES = [
  "a", "Z", "q", "0", "7", "_", "-", ".", "/", "\\", ":", "@", " ", "  ", "\t", "\n", "\r\n", "\u0000", "\u0007",
  "\u001b", "\u001f", "\u007f", "\u0085", "\u009f", "\u00a0", "\u2028", "\u2029", "\u202a", "\u202e", "\u2066",
  "\u2069", "\ufeff", "\u3000", "\u1680", "é", "ü", "ß", "漢", "😀", "\u{10000}", "\uffff", "\u212a", "\u017f",
  "İ", "$", ";", "|", "`", "'", "\"", "..", "~", "=", ",", "%", "+", "*", "(", ")", "!", "#", "&", "?", "<", ">",
  "x", "sk-", "hf_", "token=", "Bearer ", "@example.com", "/home/", "C:\\Users\\", "192.168.", "10.", "172.16.",
  "abcdefghijklmnop", "0123456789", "ABCDEFGHIJKLMNOPQRST",
] as const;
function rstr(maxPieces = 12): string {
  let s = "";
  const n = int(maxPieces + 1);
  for (let i = 0; i < n; i++) s += pick(PIECES);
  return s;
}
const NUMBERS = [0, 1, -1, 0.5, 0.7, 2, 3, 1.5, 7.9, 1e3, 11435, 11436, 65535, 65536, 1023, 1024, 0.1 + 0.2, 1e21, 1e-7, -0.000001, 123456789.125, 2 ** 53, 2 ** 53 + 2, 86_400_000, 86_400_001, 4096, 50, 49, 0.49999999999999994, 2.5, -2.5];
function rnum(): number {
  if (chance(0.6)) return pick(NUMBERS);
  if (chance(0.5)) return int(70000) - 1000;
  // A random double from random bits (finite only).
  const buf = new DataView(new ArrayBuffer(8));
  buf.setUint32(0, int(2 ** 32));
  buf.setUint32(4, int(2 ** 32));
  const x = buf.getFloat64(0);
  return Number.isFinite(x) ? x : 1;
}
function anyValue(depth = 0): unknown {
  const r = int(depth > 2 ? 4 : 7);
  if (r === 0) return null;
  if (r === 1) return chance(0.5);
  if (r === 2) return rnum();
  if (r === 3) return rstr();
  if (r === 4) return Array.from({ length: int(4) }, () => anyValue(depth + 1));
  const o: Record<string, unknown> = {};
  for (let i = int(4); i > 0; i--) o[chance(0.2) ? String(int(5)) : rstr(3)] = anyValue(depth + 1);
  return o;
}

// ---------------------------------------------------------------------------------------------------------------
// Settings inputs: partial documents (validateConfig fills the defaults), mostly valid, some deliberately not.
// ---------------------------------------------------------------------------------------------------------------
const BINARIES = ["nexus-proxy", "nexus-runtime", "node", "/opt/nexus/bin/nexus-proxy", "C:\\Program Files\\NEXUS\\nexus-proxy.exe", "../evil", "/a/../b", "a b", "rm;x", "", "x".repeat(65), "/usr/bin/env"];
const ARGS = ["--verbose", "--log-level=debug", "--host", "--port=1", "--db-path", "--models-dir=/x", "--mock-ollama", "--threads", "8", "a\u0000b", "x".repeat(513)];
const ROOTS = ["/models", "~/models", "~", "C:\\models", "relative/x", " /padded ", "", "/models", "\ufeff/bom"];
const SHORTCUTS = ["CommandOrControl+Shift+Space", "Alt+F12", "Ctrl+K", "Shift+F13", "Space", "Meta+Alt+Shift+Ctrl+A", "CmdOrCtrl+é"];
const MODELS = ["llama3.2", "qwen2.5:7b", "library/mistral:latest", "bad model", "", "a".repeat(257)];
const TOOLS = ["fs:read_file", "fs:write_file", "gh:issues.list", "FS:Read_File", "nope:x", "bad", "fs:"];
const RISKS = ["readonly", "write", "destructive", "admin", 3];

function serverInput(i: number): unknown {
  const name = pick(["fs", "gh", "git", "FS", "bad name", "", "x".repeat(65), `s${i}`]);
  if (chance(0.15)) return anyValue(1);
  if (chance(0.4)) return { name, type: "sse", url: pick(["http://127.0.0.1:9000/sse", "https://mcp.example/sse", "ftp://x", "http://u:p@h/", "not a url", "http://:@h/"]) };
  const env: Record<string, unknown> = {};
  for (let k = int(4); k > 0; k--) {
    env[pick(["HOME_DIR", "GITHUB_TOKEN", "API_KEY", "LOG_LEVEL", "1BAD", "_X", "Auth_Mode", "0"])] = pick(["info", "${secret:gh}", "${secret:bad name}", "plain-secret", rstr(3), 5]);
  }
  return { name, type: pick(["stdio", "stdio", "stdio", "ws"]), command: pick(["npx", "", "  ", "/usr/bin/node", rstr(2)]), args: chance(0.8) ? [pick(ARGS), pick(["-y", "@scope/pkg"])] : pick(["x", 5]), env: chance(0.9) ? env : "no" };
}

function partialConfig(invalid: number): Record<string, unknown> {
  const c: Record<string, unknown> = {};
  const services: Record<string, unknown> = {};
  for (const id of ["proxy", "runtime", "gateway"]) {
    if (!chance(0.5)) continue;
    const s: Record<string, unknown> = {};
    if (chance(0.3)) s.enabled = chance(0.5);
    if (chance(0.3)) s.autoStart = chance(0.5);
    if (chance(0.3)) s.binary = pick(BINARIES);
    if (chance(0.3)) s.port = pick([11435, 11436, 11437, 12000 + int(100), 1023, 70000, 1.5]);
    if (chance(0.3)) s.args = Array.from({ length: int(3) }, () => pick(ARGS));
    services[id] = s;
  }
  if (chance(0.2)) services.ollama = { port: pick([11434, 11435, 9999, 0]) };
  if (Object.keys(services).length) c.services = services;
  if (chance(0.2)) c.mockUpstream = chance(0.5);
  if (chance(0.2)) c.modelRoots = Array.from({ length: int(4) }, () => pick(ROOTS));
  if (chance(0.2)) c.appearance = { theme: pick(["system", "light", "dark", "blue"]), density: pick(["comfortable", "compact"]), reduceMotion: chance(0.5) };
  if (chance(0.3)) c.chat = { defaultModel: pick(MODELS), temperature: pick([0, 0.7, 1, 2, 1.25, 2.5, -1]), showReceipts: chance(0.5), keepHistory: chance(0.5) };
  if (chance(0.2)) c.privacy = { allowCatalogSearch: chance(0.5), allowUpdateChecks: chance(0.5) };
  if (chance(0.15)) c.shortcuts = { quickAsk: chance(0.3) ? null : pick(SHORTCUTS) };
  if (chance(0.35)) {
    const servers = Array.from({ length: int(3) }, (_, i) => serverInput(i));
    const names = servers.map((s) => (s && typeof s === "object" && "name" in s ? String((s as { name: unknown }).name) : "x"));
    const tools = Array.from({ length: int(4) }, () => (chance(0.7) && names.length ? `${pick(names)}:${pick(["read", "write_file", "issues.list"])}` : pick(TOOLS)));
    const policies: Record<string, unknown> = {};
    for (const t of tools) if (chance(0.7)) policies[t] = pick(RISKS);
    c.mcp = { servers, allowedTools: tools, toolPolicies: policies };
  }
  if (chance(0.3)) {
    const t: Record<string, unknown> = {};
    for (const f of TUNING_FIELDS) {
      if (!chance(0.25)) continue;
      if (f.kind === "int") t[f.key] = chance(0.8) ? f.min + int(f.max - f.min + 1) : pick([f.min - 1, f.max + 1, 1.5, "8"]);
      else if (f.kind === "number") t[f.key] = chance(0.8) ? pick([0.5, 0.85, 1, 0.73]) : pick([0.2, 1.1, "0.9"]);
      else if (f.kind === "bool") t[f.key] = chance(0.9) ? chance(0.5) : "yes";
      else if (f.kind === "enum") t[f.key] = chance(0.9) ? pick(f.options) : "turbo";
      else t[f.key] = pick([null, "", "   ", "Be brief.", "line one\nline two", "tab\tok", "bad\u0000", "x".repeat(41), "é".repeat(50)]);
    }
    t.unknown_key = 1;
    c.tuning = t;
  }
  // Deliberate damage: replace a random section with a random value.
  for (let i = 0; i < invalid; i++) {
    const key = pick(["version", "services", "mockUpstream", "modelRoots", "appearance", "chat", "privacy", "shortcuts", "mcp", "tuning"]);
    c[key] = key === "version" ? pick([1, 2, "1", 1.0]) : anyValue(1);
  }
  return c;
}

// ---------------------------------------------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------------------------------------------
const out: Record<string, unknown> = {
  generatedBy: "claude-rust/parity/generate-fixtures.ts",
  note: "Generated. Do not edit by hand: run `claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts`.",
};

// Lists and constants.
const regexLimits: Record<string, string> = {};
const numberLimits: Record<string, number> = {};
for (const [k, v] of Object.entries(limits)) {
  if (typeof v === "number") numberLimits[k] = v;
  else if (v instanceof RegExp) regexLimits[k] = v.source;
}
out.lists = {
  bridgeMethods: BRIDGE_METHODS,
  proxyActions: PROXY_ACTIONS,
  runtimeActions: RUNTIME_ACTIONS,
  sensitiveProxyActions: SENSITIVE_PROXY_ACTIONS,
  sensitiveRuntimeActions: SENSITIVE_RUNTIME_ACTIONS,
  vaultNames: VAULT_NAMES,
  maxVaultBytes: MAX_VAULT_BYTES,
  externalHosts: EXTERNAL_HOSTS,
  links: LINKS,
  csp: STRICT_CSP,
  governorSampleKeys: GOVERNOR_SAMPLE_KEYS,
  proxyEndpointNames: Object.keys(PROXY_ENDPOINTS),
  runtimeEndpointNames: Object.keys(RUNTIME_ENDPOINTS),
  tuningFields: TUNING_FIELDS.map((f) => ({ key: f.key, kind: f.kind, ...("min" in f ? { min: f.min, max: f.max } : {}), ...("options" in f ? { options: f.options } : {}), ...(f.kind === "text" ? { max: f.max } : {}) })),
  numberLimits,
  methodPayloadBytes: limits.METHOD_PAYLOAD_BYTES,
  regexLimits,
  defaultConfig: defaultConfig(),
};

// Number formatting and conversion.
const numberCases = [...NUMBERS, ...Array.from({ length: 300 }, rnum), 5e-324, 1.7976931348623157e308, 1e-6, 1.234e-6, 123e18, 1e100];
out.numberToString = numberCases.map((x) => ({ x, s: String(x) }));
const NUMBER_STRINGS = ["", " ", " 12 ", "0x1F", "0X1f", "0o17", "0b101", "-0x10", "1e3", "1E-2", ".5", "5.", ".", "+.5e1", "-Infinity", "Infinity", "inf", "NaN", "1_000", "12abc", "\ufeff7\ufeff", "\u00857", "0x", "1e", "--1", "00012", "1.2.3"];
out.stringToNumber = [...NUMBER_STRINGS, ...Array.from({ length: 40 }, () => rstr(3))].map((s) => {
  const n = Number(s);
  return { s, n: Number.isNaN(n) ? "NaN" : n === Infinity ? "Infinity" : n === -Infinity ? "-Infinity" : n };
});

// JSON.stringify of documents given as text (so key order is the text's order, as the Rust parser sees it).
const JSON_TEXTS = ['{"b":1,"2":2,"a":3,"1":4}', '{"10":1,"9":2,"01":3,"4294967295":4,"4294967294":5,"-1":6}', '[1.0,2.50,1e21,1e-7,-0,0.1]', '{"s":"q\\"\\\\\\u0001\\b\\f\\n\\r\\t\\u007f\\u2028é😀"}', '{"a":{"z":1,"y":[{"3":0,"x":0}]}}', '{"a":1,"a":2,"b":3}'];
out.jsonStringify = [...JSON_TEXTS, ...Array.from({ length: 60 }, () => JSON.stringify(anyValue()))].map((text) => ({ text, output: JSON.stringify(JSON.parse(text)) }));

// Canonical JSON and digests.
let deep: unknown = 1;
for (let i = 0; i < 33; i++) deep = [deep];
out.canonical = [...JSON_TEXTS, JSON.stringify(deep), JSON.stringify((deep as unknown[])[0]), ...Array.from({ length: 60 }, () => JSON.stringify(anyValue()))].map((text) => {
  try {
    return { text, output: canonicalJson(JSON.parse(text)) };
  } catch (e) {
    return { text, error: (e as Error).message };
  }
});
out.requestDigest = await Promise.all(
  Array.from({ length: 40 }, async () => {
    const action = pick(["proxy.toolsExecute", "config.set", "models.pull", rstr(2)]);
    const body = chance(0.2) ? undefined : anyValue();
    return { action, body: body === undefined ? null : body, missing: body === undefined, digest: await requestDigest(action, body, sha256) };
  }),
);

// Text cleaning.
const SECRETY = [
  "Authorization: Bearer abcdefgh1234", "authorization=basic QWxhZGRpbjpvcGVu", "AUTHORIZATION :  BEARER x", "key sk-ant-0123456789abcdefXYZ end",
  "sk-0123456789abcdef", "hf_0123456789abcdefgh", "ghp_0123456789abcdefghijkl", "xoxb-0123456789", "AKIA0123456789ABCDEF", "AKIA0123456789ABCDE",
  "api_key=abcd", "API-KEY: 'abcdefg'", "Token = \"qwerty\";", "password:hunter2", "passwd=x", "secret=abc", "secret=abcd,next",
  "mail a.b@example.org now", "x@y.co", "é@exampl.com", "user@sub.domain.example.museum", "/home/alice/x", "/Users/bob", "C:\\Users\\carol\\x",
  "at 192.168.1.20:80", "10.0.0.1", "172.31.255.255", "172.32.0.1", "1192.168.1.1", "token\u212a=abc", "api_\u212aey=abcdef", "ſecret=abcd",
];
out.redact = [...SECRETY, ...Array.from({ length: 150 }, () => rstr(8) + pick(SECRETY) + rstr(4))].map((s) => ({ s, output: redact(s) }));
out.cleanText = [...SECRETY, ...Array.from({ length: 120 }, () => rstr(14))].map((s) => {
  const max = pick([300, 10, 5, 1, 40]);
  return { s, max, output: cleanText(s, max) };
});
out.cleanField = Array.from({ length: 60 }, () => rstr(20)).concat(["x".repeat(499) + "😀", "\u0001\u0002a\u007f"]).map((s) => ({ s, output: cleanField(s) }));
out.quote = Array.from({ length: 150 }, () => (chance(0.6) ? rstr(14) : anyValue())).map((v) => {
  const max = pick([120, 80, 12, 5, 2, 1]);
  return { value: v, max, output: quote(v, max) };
});

// Links.
const URLS = [
  "https://github.com/x", "https://GitHub.com/x", "http://github.com/x", "https://github.com@evil.example/", "https://github.com.evil.example/",
  "https://github.com:443/x", "https://github.com:444/", "https://a:b@github.com/", "https://:@github.com/", "https://github.com/\tx", "https://github.com/ x",
  "https://api.github.com/", "https://ollama.com", "https://nodejs.org/en/download", "https://huggingface.co/org/m?x=1#y", "javascript:alert(1)",
  "https://xn--github-xyz.com/", "https://github.com./", "HTTPS://GITHUB.COM/", "https://github.com\\@evil.example", "https://github.com%2f@evil",
  "https://[::1]/", "https://127.0.0.1/", "", "https://github.com/" + "a".repeat(2030), "https://github.com/" + "a".repeat(2031), "https://gith\u00fcb.com/",
  "https://ollama.com/library/llama3.2", "file:///etc/passwd", "https:github.com", "https:/github.com/x", "https://github.com\u3000/",
];
out.links = URLS.map((url) => ({ url, allowed: isAllowedExternal(url) }));

// Settings validation.
const configInputs: unknown[] = [
  {}, [], null, "x", 5, { version: 1 }, { version: 2 }, { version: "1" }, defaultConfig(),
  { services: { proxy: { port: 80 } } }, { services: { proxy: { args: ["--port=1"] } } }, { services: { proxy: { binary: "../x" } } },
  { services: { runtime: { port: 11435 } } }, { services: null }, { services: { ollama: null } }, { services: { proxy: [] } },
  { chat: { temperature: 3 } }, { tuning: { semantic_cache_threshold: 0.2 } }, { modelRoots: ["/a", " /a ", "", "~"] }, { modelRoots: "x" },
  { mcp: { servers: [{ name: "g", type: "stdio", command: "x", env: { API_KEY: "plain" } }] } },
  { mcp: { servers: [{ name: "fs", type: "sse", url: "http://127.0.0.1:1/sse" }], allowedTools: ["fs:read"] } },
  { mcp: { servers: [{ name: "fs", type: "sse", url: "http://127.0.0.1:1/sse" }, { name: "FS", type: "sse", url: "http://x/" }] } },
  { mcp: { servers: [], allowedTools: ["fs:read"] } }, { mcp: { servers: [{ name: "fs", type: "sse", url: "http://h/" }], allowedTools: ["fs:a", "FS:A"] } },
  { mcp: { servers: [{ name: "e", type: "stdio", command: "x", env: { "1": "a", B: "b", "0": 5 } }] } },
  { shortcuts: { quickAsk: "CommandOrControl+Shift+Space" } }, { shortcuts: { quickAsk: "Space" } }, { tuning: { system_instructions_override: "  " } },
  { tuning: { system_instructions_override: "a\u000bb" } }, { tuning: { token_budget: 64.0, readonly_cache_ttl_ms: 86400000 } },
];
for (let i = 0; i < 220; i++) configInputs.push(partialConfig(chance(0.25) ? 1 : 0));
out.validateConfig = configInputs.map((input) => {
  const r = validateConfig(input);
  return r.ok ? { input, ok: true, config: r.config } : { input, ok: false, error: r.error };
});
out.parseConfigJson = ["{", "", "null", '{"version":1}', "[]", '{"a":1}  ', `{"pad":"${"x".repeat(64 * 1024)}"}`, `{"pad":"${"x".repeat(64 * 1024 - 10)}"}`, '\ufeff{}', '{"chat":{"temperature":1e400}}'].map((text) => {
  const r = parseConfigJson(text);
  return r.ok ? { text, ok: true, config: r.config } : { text, ok: false, error: r.error };
});

const validConfigs: DesktopConfig[] = [defaultConfig()];
for (let i = 0; validConfigs.length < 70 && i < 2000; i++) {
  const r = validateConfig(partialConfig(0));
  if (r.ok) validConfigs.push(r.config);
}
// Inputs of valid configs are stored as their full validated JSON, so Rust validates exactly the same document.
const pairs = Array.from({ length: 90 }, () => [pick(validConfigs), pick(validConfigs)] as const);
out.configChanges = pairs.map(([prev, next]) => ({ prev, next, changes: configChanges(prev, next) }));

// Endpoints.
const BODY_SAMPLES: unknown[] = [
  undefined, null, {}, [], "x", { session_id: "abc" }, { session_id: " a b/c?d " }, { session_id: 42 }, { session_id: null }, { session_id: "" },
  { session_id: "😀".repeat(300) }, { session_id: "x".repeat(511) + "😀" }, { limit: "12" }, { limit: 0 }, { limit: 1e9 }, { limit: [7] }, { limit: "0x10" },
  { limit: true }, { limit: null }, { limit: "abc" }, { q: "find files", top_k: 99 }, { q: "é&x=1#", top_k: "3.9" }, { peer_id: "peer-1" },
  { peer_id: "../x" }, { peer_id: "a/b" }, { peer_id: " p.2 " }, { peer_id: 7 }, { apply: true, x: 1 }, { "2": 1, apply: "no", "1": 0 },
  { config: { a: 1 }, prompt: "p", observed_cpu_pct: 50, model_growth_delta_b: 9 }, { tool_name: "fs:write_file", args: { path: "/tmp/x" } },
];
const endpointCases: unknown[] = [];
const resolve = (table: "proxy" | "runtime", action: unknown, body: unknown) => {
  try {
    const call = table === "proxy" ? resolveEndpoint(PROXY_ENDPOINTS, action, body ?? null) : resolveEndpoint(RUNTIME_ENDPOINTS, action, body ?? null);
    return { call };
  } catch (e) {
    return { error: (e as Error).message };
  }
};
for (const table of ["proxy", "runtime"] as const) {
  const names = table === "proxy" ? PROXY_ACTIONS : RUNTIME_ACTIONS;
  for (const action of names) {
    for (let i = 0; i < 4; i++) {
      const body = pick(BODY_SAMPLES);
      endpointCases.push({ table, action, body: body === undefined ? null : body, ...resolve(table, action, body) });
    }
  }
  for (const action of ["__proto__", "constructor", "toString", "HEALTH", "", 5, null, ["health"], { a: 1 }, "x".repeat(80)]) {
    endpointCases.push({ table, action, body: null, ...resolve(table, action, null) });
  }
}
endpointCases.push({ table: "proxy", missingAction: true, body: null, ...resolve("proxy", undefined, null) });
out.endpoints = endpointCases;

// Approval wording.
const describeCases: unknown[] = [];
const PROXY_BODIES = [
  {}, { id: "mem-1", session_id: "s1" }, { id: 5 }, { id: "a\u202eb\u2028c" }, { session_id: "" }, { session_id: "s".repeat(100) },
  { tool_name: "fs:write_file", args: { path: "/tmp/x", content: "x".repeat(300) } }, { tool_name: "gh:issues.list" }, { tool_name: ["fs", "x"] },
  { steps: [{ tool_name: "fs:read" }, { tool_name: "fs:write_file" }, "x", { tool_name: 5 }] }, { steps: Array.from({ length: 11 }, (_, i) => ({ tool_name: `fs:t${i}` })) },
  { steps: [{ tool_name: "a" }] }, { system_instructions_override: "Be terse.", failure_loop_guard: false, top_k_tools: 7 },
  { system_instructions_override: null, strict_schema_validation: true }, Object.fromEntries(Array.from({ length: 10 }, (_, i) => [`k${i}`, i])),
  { "3": "x", b: { deep: [1, 2] }, "1": false },
];
const RUNTIME_BODIES = [
  {}, { id: "pii", enabled: true }, { id: "pii", enabled: "true" }, { profile_id: "strict" }, { model_id: "m", enabled: false, target_cpu_pct: 80, target_gpu_pct: 70.5, target_ram_mb: 16384, allow_p2p_sweep_offload: true },
  { model_id: { x: 1 } }, { peer_id: "p1", display_name: "Lab box", endpoint_url: "http://10.0.0.5:9000", trust_tier: "trusted" },
  { peer_id: "p2", endpoint_url: "HTTP://x" }, { peer_id: "p3", endpoint_url: "https://peer.example" }, { endpoint_url: ["http:x"] },
  { peer_id: "peer-1" }, { mode: "balanced", tier: "high" },
];
const cfgWithPolicies = validateConfig({ mcp: { servers: [{ name: "fs", type: "sse", url: "http://127.0.0.1:1/sse" }], allowedTools: ["fs:read", "fs:write_file"], toolPolicies: { "fs:read": "readonly", "fs:write_file": "write" } } });
const policyConfig = cfgWithPolicies.ok ? cfgWithPolicies.config : defaultConfig();
for (const action of SENSITIVE_PROXY_ACTIONS) {
  for (const body of PROXY_BODIES) {
    if (!chance(0.5)) continue;
    const call = resolveEndpoint(PROXY_ENDPOINTS, action, body);
    const config = chance(0.5) ? policyConfig : defaultConfig();
    describeCases.push({ kind: "proxy", action, body, configIsPolicy: config === policyConfig, request: describeProxy(action as ProxyAction, call, config) });
  }
}
for (const action of SENSITIVE_RUNTIME_ACTIONS) {
  for (const body of RUNTIME_BODIES) {
    if (!chance(0.6)) continue;
    let call;
    try {
      call = resolveEndpoint(RUNTIME_ENDPOINTS, action, body);
    } catch {
      continue;
    }
    describeCases.push({ kind: "runtime", action, body, request: describeRuntime(action as RuntimeAction, call) });
  }
}
for (const [prev, next] of pairs.slice(0, 40)) {
  const changes = configChanges(prev, next);
  const action = chance(0.5) ? "config.set" : "config.importJson";
  describeCases.push({ kind: "configSave", action, prev, next, request: describeConfigSave(prev, next, changes, action) });
  describeCases.push({ kind: "import", prev, next, request: describeImport(changes, next) });
}
describeCases.push({ kind: "reset", request: describeReset() });
for (const name of ["gh", "API_KEY", "a.b-c_d", "x".repeat(64)]) describeCases.push({ kind: "secretRemove", name, request: describeSecretRemove(name) });
for (const model of ["llama3.2", "qwen2.5:7b", "x".repeat(130)]) describeCases.push({ kind: "pull", model, request: describePull(model) });
out.describe = describeCases;
out.policyConfig = policyConfig;

// Launch plans.
const launchCases: unknown[] = [];
const PATHS = [
  { dataDir: "/data/nexus/", sep: "/" as const },
  { dataDir: "C:\\Users\\x\\AppData\\Roaming\\dev.nexusengine.claude-rust\\", sep: "\\" as const, gatewayScript: "C:\\Program Files\\NEXUS\\gateway\\gateway.js", nodePath: "C:\\Program Files\\nodejs\\node.exe" },
  { dataDir: "/" },
];
const gatewayConfigs = [
  { services: { gateway: { enabled: true } }, mcp: { servers: [{ name: "gh", type: "stdio", command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_TOKEN: "${secret:gh}", LOG_LEVEL: "info" } }, { name: "web", type: "sse", url: "http://127.0.0.1:9100/sse" }], allowedTools: ["gh:issues", "web:fetch"], toolPolicies: { "gh:issues": "readonly" } } },
  { services: { gateway: { enabled: true, args: ["--trace"] }, proxy: { args: ["--verbose"] } }, mockUpstream: false, modelRoots: ["/models", "/more"], mcp: { servers: [{ name: "fs", type: "stdio", command: "node", env: { AUTH_TOKEN: "${secret:missing}" } }], allowedTools: ["fs:read"] } },
  { services: { gateway: { enabled: true } } },
];
const SECRET_VALUES: Record<string, string> = { gh: "ghp_made_up_for_tests_only_0000", other: "x" };
for (const input of [...gatewayConfigs, ...validConfigs.slice(0, 25)]) {
  const r = validateConfig(input);
  if (!r.ok) continue;
  for (const service of ["proxy", "runtime", "gateway"] as const) {
    const paths = pick(PATHS);
    const preview = chance(0.5);
    const token = pick(["t".repeat(64), "short", "ü".repeat(16), undefined]);
    const result = buildLaunchPlan(r.config, service, paths, preview ? {} : { gatewayToken: token, resolveSecret: (n) => SECRET_VALUES[n] ?? null }, preview);
    launchCases.push({ config: r.config, service, paths, preview, token: token ?? null, result });
  }
}
out.launch = launchCases;
out.secretValues = SECRET_VALUES;

// Streams.
const STREAM_LINES = ['{"message":{"content":"Hel"}}', '{"message":{"content":"lo"},"done":false}', 'data: {"choices":[{"delta":{"content":"x"}}]}', "data: [DONE]", "[1,2]", "null", "not json", '{"response":"r"}', '{"done":true,"prompt_eval_count":12,"eval_count":7,"total_duration":1234567890}', "", "   ", '\ufeff{"a":1}'];
out.ndjson = Array.from({ length: 40 }, () => {
  const text = Array.from({ length: 1 + int(6) }, () => pick(STREAM_LINES)).join("\n") + (chance(0.5) ? "\n" : "");
  const chunks: string[] = [];
  for (let i = 0; i < text.length; ) {
    const n = 1 + int(25);
    chunks.push(text.slice(i, i + n));
    i += n;
  }
  const d = new NdjsonDecoder();
  const pushes = chunks.map((c) => {
    try {
      return { objects: d.push(c) };
    } catch (e) {
      return { error: (e as Error).message };
    }
  });
  return { chunks, pushes, flush: d.flush() };
}).filter((c) => !c.chunks.some((x) => /[\ud800-\udfff]/.test(x.at(-1) ?? "")));
out.chunks = [...STREAM_LINES.filter((l) => l.startsWith("{")), ...Array.from({ length: 30 }, () => JSON.stringify(anyValue()))].map((text) => {
  const v = JSON.parse(text);
  if (!v || typeof v !== "object" || Array.isArray(v)) return null;
  return { text, chunkText: chunkText(v), chunkStats: chunkStats(v) };
}).filter(Boolean);
const HEADER_SETS: [string, string][][] = [
  [["X-Nexus-Original-Tokens", "1000"], ["x-nexus-packed-tokens", " 250 "], ["cookie", "s"]],
  [["x-nexus-original-tokens", "0"], ["x-nexus-tokens-saved", "5"]],
  [["x-nexus-original-tokens", "3"], ["x-nexus-packed-tokens", "1"], ["x-nexus-prefix-hash", "abc123"], ["x-nexus-execution-mode", "standard proxy:v1"], ["x-nexus-vision-images-deduped", "2"]],
  [["x-nexus-original-tokens", "1e3"], ["x-nexus-prefix-hash", "bad hash!"], ["x-nexus-execution-mode", "x".repeat(65)]],
  [["x-nexus-original-tokens", "7"], ["x-nexus-packed-tokens", "9"]],
  [["x-nexus-original-tokens", "3"], ["x-nexus-tokens-saved", "1"]],
  Array.from({ length: 40 }, (_, i) => [`x-nexus-h${i}`, "v".repeat(300)] as [string, string]),
  [["x-nexus-" + "n".repeat(60), "long name"], ["X-NEXUS-A", "1"], ["x-nexus-a", "2"]],
];
out.headers = HEADER_SETS.map((entries) => {
  const filtered = filterNexusHeaders(entries);
  return { entries, filtered, receipt: parseReceipt(filtered) };
});

// Catalog.
out.catalogRequest = [["huggingface", "  llama 3 "], ["huggingface", "é&x"], ["huggingface", 5], ["huggingface", "😀".repeat(60)], ["ollama", "x"], ["other", "x"], [null, "x"]].map(([source, query]) => {
  try {
    return { source, query, request: catalogRequest(source, query) };
  } catch (e) {
    return { source, query, error: (e as Error).message };
  }
});
out.catalogUrls = ["https://huggingface.co/api/models?x=1", "https://huggingface.co:8443/x", "http://huggingface.co/x", "https://evil.example/x", "https://u@huggingface.co/", "not a url", "https://ollama.com/x"].flatMap((url) =>
  ["huggingface", "ollama"].map((source) => {
    try {
      assertCatalogUrl(source as "huggingface", url);
      return { source, url, ok: true };
    } catch (e) {
      return { source, url, ok: false, error: (e as Error).message };
    }
  }),
);
const HF_ROWS = [
  { id: "org/model", pipeline_tag: "text-generation", tags: ["gguf", 3, "en", "a", "b", "c", "d", "e"], downloads: 12.7, lastModified: "2026-11-01T00:00:00.000Z" },
  { modelId: "Org-2/Model.v1", downloads: -1 }, { id: null, modelId: "x/y" }, { id: "bad id" }, { id: "a".repeat(97) + "/b" }, 5, null, [],
  { id: "o/m", pipeline_tag: "x".repeat(50), tags: ["t".repeat(400)] },
];
const OLLAMA_ROWS = [{ name: "Llama3.2", description: "d", pulls: 1e6, updated_at: "yesterday" }, { name: "ns/Model", downloads: 5 }, { id: "\u212area" }, { name: "bad name" }, { name: "a/b/c" }];
out.normalizeCatalog = [
  ["huggingface", HF_ROWS], ["huggingface", { models: HF_ROWS }], ["huggingface", { models: 5 }], ["huggingface", null], ["ollama", OLLAMA_ROWS],
  ["ollama", { models: OLLAMA_ROWS }], ["huggingface", Array.from({ length: 60 }, (_, i) => ({ id: `o/m${i}` }))],
].map(([source, body]) => ({ source, body, items: normalizeCatalog(source as "huggingface", body) }));
out.installedNames = [{ models: [{ name: "llama3.2:latest" }, { name: "qwen:7b" }, { name: 5 }, null, { name: "plain" }] }, { models: "x" }, [], null].map((tags) => ({ tags, names: [...installedNames(tags)].sort() }));
out.pullRefs = ["llama3.2", "llama3.2:latest", "ns/model:Q4_K_M", "Llama", "a/b/c", ":x", "a:" + "t".repeat(65), "x".repeat(64), "x".repeat(65)].map((ref) => ({ ref, ok: OLLAMA_PULL_REF.test(ref) }));

// Service environment.
out.noProxy = [[" corp.example, LOCALHOST", undefined], ["", "a,,b , A"], [undefined, undefined], ["127.0.0.1,::1", "LocalHost"], ["\ufeffx\ufeff,\u0085y", "İ"]].map((lists) => ({ lists: lists.map((l) => l ?? null), output: noProxyWithLoopback(lists) }));
// Every case runs under both POSIX and Windows rules, named explicitly, so the file is the same whichever system
// generates it (childEnv's default follows process.platform; found by the Windows run, 2026-11-23).
const CHILD_ENV_CASES = [
  { base: { PATH: "/usr/bin", NODE_OPTIONS: "--require x", NEXUS_DB_PATH: "/tmp/evil", ELECTRON_RUN_AS_NODE: "1", no_proxy: "corp", HTTP_PROXY: "http://proxy:3128" }, plan: [{ name: "NEXUS_DB_PATH", value: "/data/db", secret: false }] },
  { base: { NO_PROXY: "a", no_proxy: "b" }, plan: [{ name: "NO_PROXY", value: "c", secret: false }] },
  { base: {}, plan: [] },
  // Spellings Windows treats as the same variable; "\u0131" is the dotless i, whose upper case is I.
  { base: { node_options: "--require x", "NODE_OPT\u0131ONS": "-r y", Nexus_Db_Path: "/tmp/evil", electron_run_as_node: "1", Path: "C:\\bin", No_Proxy: "corp" }, plan: [{ name: "NEXUS_DB_PATH", value: "/data/db", secret: false }] },
  { base: { hf_token: "inherited", HF_TOKEN: "upper", nO_pRoXy: "x" }, plan: [{ name: "HF_TOKEN", value: "plan", secret: false }] },
  { base: { no_proxy: "b" }, plan: [{ name: "NO_PROXY", value: "c", secret: false }] },
];
out.childEnv = [false, true].flatMap((windows) =>
  CHILD_ENV_CASES.map(({ base, plan }) => ({ windows, base, plan, env: childEnv(base, { service: "proxy", program: "x", args: [], env: plan, cwd: "/", port: 1, healthUrl: "" }, windows) })),
);

// Activity-log chain.
const auditEntries = [];
let last = null;
for (let i = 0; i < 6; i++) {
  last = await chainEntry(last, { action: pick(["proxy.toolsExecute", rstr(4)]), target: rstr(8), decision: pick(["allowed", "declined", "expired", "auto", "failed"]) as "allowed", detail: rstr(10), digest: sha256(String(i)) }, sha256, 1_732_000_000_000 + pick([0, -5, 1000, 0.5]) * i);
  auditEntries.push(last);
}
const tampered = auditEntries.map((e, i) => (i === 3 ? { ...e, detail: e.detail + "!" } : e));
const rotated = auditEntries.slice(2);
const gap = auditEntries.filter((_, i) => i !== 2);
out.audit = {
  entries: auditEntries,
  checks: [
    { name: "intact", entries: auditEntries, result: await verifyChain(auditEntries, sha256) },
    { name: "reversed", entries: [...auditEntries].reverse(), result: await verifyChain([...auditEntries].reverse(), sha256) },
    { name: "tampered", entries: tampered, result: await verifyChain(tampered, sha256) },
    { name: "rotated", entries: rotated, result: await verifyChain(rotated, sha256) },
    { name: "gap", entries: gap, result: await verifyChain(gap, sha256) },
    { name: "empty", entries: [], result: await verifyChain([], sha256) },
  ],
  hashes: auditEntries.map((e) => sha256(canonicalJson(e))),
};

// ---------------------------------------------------------------------------------------------------------------
// Write or check.
// ---------------------------------------------------------------------------------------------------------------
const here = dirname(fileURLToPath(import.meta.url));
const target = join(here, "fixtures.json");
// One section per line: small enough to commit, and a change in one module shows up as a change of its line.
// Lone surrogates (left when a length cap cuts a surrogate pair) are written as U+FFFD: that is what the
// JavaScript string becomes once it is encoded as UTF-8 for IPC or a file, and what the Rust code produces.
const wellFormed = (_key: string, v: unknown) => (typeof v === "string" ? v.toWellFormed() : v);
// SECURITY: invisible and reordering characters (bidi controls, zero-width characters, line and paragraph
// separators, the BOM) appear only inside JSON strings, and are written there as \u escapes. JSON.parse reads
// them back as the same characters, so the test inputs are unchanged, but the committed file holds no character
// that could hide or reorder text in an editor or a review (CWE-451, "Trojan Source").
const HIDDEN = /[\u200b-\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g;
const visible = (s: string) => s.replace(HIDDEN, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
const text = visible(`{\n${Object.entries(out).map(([k, v]) => `${JSON.stringify(k)}: ${JSON.stringify(v, wellFormed)}`).join(",\n")}\n}\n`);
if (process.argv.includes("--check")) {
  let current = "";
  try {
    current = readFileSync(target, "utf8");
  } catch {
    // Missing file: reported below.
  }
  if (current !== text) {
    console.error("parity: fixtures.json is out of date; run claude-ui/node_modules/.bin/tsx claude-rust/parity/generate-fixtures.ts");
    process.exit(1);
  }
  console.log("parity: fixtures.json is up to date");
} else {
  writeFileSync(target, text);
  console.log(`parity: wrote ${target} (${Buffer.byteLength(text)} bytes)`);
}
