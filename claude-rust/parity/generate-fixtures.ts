/**
 * File: claude-rust/parity/generate-fixtures.ts
 * Purpose: Writes `fixtures.json`: inputs and the answers the TypeScript code gives for them (claude-ui
 *          `src/shared/*` including the first-run wizard's `setup.ts` and `studio-import.ts`). The Rust test
 *          `claude-rust/core/tests/parity.rs` feeds the same inputs to claude-rust-core and must get the same
 *          answers, so the Rust core and the window's TypeScript previews accept, refuse, describe and hash every
 *          request identically. The answers of the removed Electron shell's main-process modules (approval
 *          quoting, approval wording, error cleaning, limits, the service environment) are replayed from
 *          `frozen-electron.json` (plan section 11.2 step N5): each replayed input is checked against the input
 *          generated here, so a change on the TypeScript side cannot silently pair an old answer with a new input.
 * Inputs: the TypeScript modules above, frozen-electron.json; a fixed PRNG seed (the output is deterministic).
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
} from "../../claude-ui/src/bridge/types.ts";
import { layoutDialogDetail } from "../../claude-ui/src/shared/approval-pages.ts";
import { chainEntry, cleanField, requestDigest, verifyChain } from "../../claude-ui/src/shared/audit.ts";
import { canonicalJson } from "../../claude-ui/src/shared/canonical.ts";
import { assertCatalogUrl, catalogRequest, installedNames, normalizeCatalog, OLLAMA_PULL_REF } from "../../claude-ui/src/shared/catalog.ts";
import { configChanges } from "../../claude-ui/src/shared/config-diff.ts";
import { checkEngineStatePath, defaultConfig, parseConfigJson, TUNING_FIELDS, validateConfig } from "../../claude-ui/src/shared/config.ts";
import { STRICT_CSP } from "../../claude-ui/src/shared/csp.ts";
import { GOVERNOR_SAMPLE_KEYS, PROXY_ENDPOINTS, resolveEndpoint, RUNTIME_ENDPOINTS } from "../../claude-ui/src/shared/endpoints.ts";
import { buildLaunchPlan } from "../../claude-ui/src/shared/launch.ts";
import { EXTERNAL_HOSTS, isAllowedExternal, LINKS } from "../../claude-ui/src/shared/links.ts";
import { parseP2pJoin, describeP2pJoin } from "../../claude-ui/src/shared/p2p-join.ts";
import { redact } from "../../claude-ui/src/shared/redact.ts";
import {
  approxSize,
  candidatePaths,
  checkFolder,
  checkProgramPath,
  downloadBytes,
  isHiddenOrControl,
  isProgramPath,
  joinPath,
  MAX_FOLDER_CHARS,
  MAX_OLLAMA_MODELS,
  MAX_PATH_ENTRIES,
  MAX_VERSION_OUTPUT,
  MODEL_DOWNLOAD_BYTES,
  parseOllamaTags,
  parseOllamaVersion,
  parseVersionOutput,
  PROGRAM_NAMES,
  searchPathEntries,
  SETUP_SERVICES,
  SUGGESTED_MODEL,
} from "../../claude-ui/src/shared/setup.ts";
import { chunkStats, chunkText, filterNexusHeaders, NdjsonDecoder, parseReceipt } from "../../claude-ui/src/shared/stream.ts";
import {
  MAX_STUDIO_SETTINGS_BYTES,
  mapOtherVariant,
  mapStudioSettings,
  OTHER_VARIANT_LEFT_OUT,
  parseStudioJson,
  STUDIO_KEYS,
  studioPaths,
} from "../../claude-ui/src/shared/studio-import.ts";
import { isDeepStrictEqual } from "node:util";

/** Frozen answers of the removed Electron main-process modules (see the file header). */
const frozen = JSON.parse(readFileSync(new URL("./frozen-electron.json", import.meta.url), "utf8"));

/**
 * Replays one frozen list in order.
 * @param name the list in frozen-electron.json. @param outKey the field that holds the answer.
 * @returns a function that takes the input generated here and returns the frozen answer for it.
 * Security: stops with an error when the input differs from the frozen one or the list runs out, so a stale answer
 * is never written next to a new input (CWE-436; fail closed).
 */
const replayed: [string, () => number, number][] = [];
function replay(name: string, outKey: string) {
  const list: Record<string, unknown>[] = frozen[name];
  let i = 0;
  replayed.push([name, () => i, list.length]);
  return (input: Record<string, unknown>) => {
    const entry = list[i];
    if (!entry) throw new Error(`frozen-electron.json: ${name} has no case ${i}; the generated cases changed, so the Rust core must answer the new ones (see parity.rs)`);
    i += 1;
    const { [outKey]: answer, ...rest } = entry;
    if (!isDeepStrictEqual(JSON.parse(JSON.stringify(rest)), JSON.parse(JSON.stringify(input)))) throw new Error(`frozen-electron.json: ${name} case ${i - 1} has another input than the one generated now`);
    return answer;
  };
}
const frozenCleanText = replay("cleanText", "output");
const frozenQuote = replay("quote", "output");
const frozenDescribeRaw = replay("describe", "request");

/**
 * Config keys added after the Electron answers were frozen, with the default the frozen answers implied.
 * `privacy.allowMatureModels` (2026-12-13, D10 switchable mature-content default): the frozen cases all ran with
 * it off, so it is removed from the input before the frozen comparison and put back (off) into every config the
 * frozen answer carries. A case with the key on would differ from the frozen input and stop the generator.
 */
function dropAddedKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(dropAddedKeys);
  if (!v || typeof v !== "object") return v;
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    if (k === "privacy" && x && typeof x === "object" && (x as Record<string, unknown>).allowMatureModels === false) {
      const { allowMatureModels: _drop, ...rest } = x as Record<string, unknown>;
      out[k] = rest;
    } else out[k] = dropAddedKeys(x);
  }
  return out;
}
function addAddedKeys(v: unknown): unknown {
  if (Array.isArray(v)) return v.map(addAddedKeys);
  if (!v || typeof v !== "object") return v;
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v as Record<string, unknown>)) {
    if (k === "privacy" && x && typeof x === "object" && "allowUpdateChecks" in (x as object) && !("allowMatureModels" in (x as object))) {
      out[k] = { ...(x as Record<string, unknown>), allowMatureModels: false };
    } else out[k] = addAddedKeys(x);
  }
  return out;
}
const frozenDescribe = (input: Record<string, unknown>) =>
  addAddedKeys(frozenDescribeRaw(dropAddedKeys(input) as Record<string, unknown>));
const frozenNoProxy = replay("noProxy", "output");
const frozenChildEnv = replay("childEnv", "env");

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
/** One character from its code point, so this file holds no invisible or reordering character itself. */
const cp = (n: number) => String.fromCodePoint(n);
const ENGINE_PATHS: unknown[] = [
  null, "", "/home/me/.nexus-studio/nexus_state.db", "C:\\Users\\me\\.nexus-studio\\nexus_state.DB", "/x/state.sqlite3", "/x/state.SQLITE",
  "relative.db", "/a/../x.db", "/x/state.json", `/x/${cp(0x202e)}bd.txt`, 5,
];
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
  if (chance(0.15)) c.engineStatePath = pick(ENGINE_PATHS);
  if (chance(0.2)) c.setupDone = chance(0.5);
  if (chance(0.2)) c.modelRoots = Array.from({ length: int(4) }, () => pick(ROOTS));
  if (chance(0.2)) c.appearance = { theme: pick(["system", "light", "dark", "blue"]), density: pick(["comfortable", "compact"]), reduceMotion: chance(0.5) };
  if (chance(0.3)) c.chat = { defaultModel: pick(MODELS), temperature: pick([0, 0.7, 1, 2, 1.25, 2.5, -1]), showReceipts: chance(0.5), keepHistory: chance(0.5) };
  if (chance(0.2)) c.privacy = { allowCatalogSearch: chance(0.5), allowUpdateChecks: chance(0.5), allowMatureModels: false };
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
    const key = pick(["version", "services", "mockUpstream", "engineStatePath", "setupDone", "modelRoots", "appearance", "chat", "privacy", "shortcuts", "mcp", "tuning"]);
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
Object.assign(numberLimits, frozen.limits.numberLimits);
Object.assign(regexLimits, frozen.limits.regexLimits);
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
  // Post-freeze change (2026-11-30): chat.start may carry PNG pictures for a vision model, so its cap rose from
  // 2 MiB + 16 KiB to the window message cap (8 MiB + 64 KiB); the Rust core's chat validator still caps text at 2 MiB
  // and pictures at 6 MiB.
  methodPayloadBytes: { ...frozen.limits.methodPayloadBytes, "chat.start": 8 * 1024 * 1024 + 64 * 1024 },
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
  return { s, max, output: frozenCleanText({ s, max }) };
});
out.cleanField = Array.from({ length: 60 }, () => rstr(20)).concat(["x".repeat(499) + "😀", "\u0001\u0002a\u007f"]).map((s) => ({ s, output: cleanField(s) }));
out.quote = Array.from({ length: 150 }, () => (chance(0.6) ? rstr(14) : anyValue())).map((v) => {
  const max = pick([120, 80, 12, 5, 2, 1]);
  return { value: v, max, output: frozenQuote({ value: v, max }) };
});

// Dialog pages (PR 4c): wrapping at 300 UTF-16 units, pages of 12 lines, at most 8 pages, surrogate pairs kept
// whole, separators and bidi controls cleaned. Characters outside the Basic Multilingual Plane and controls are
// built from code points so this file holds no invisible characters.
const ASTRAL = String.fromCodePoint(0x1f600);
const BIDI = String.fromCharCode(0x202e);
const LINE_SEP = String.fromCharCode(0x2028);
const words = (n: number) => Array.from({ length: n }, (_, i) => `word${i}`).join(" ");
const numbered = (n: number) => Array.from({ length: n }, (_, i) => `line ${i + 1}`);
const DIALOG_DETAILS: string[][] = [
  [], [""], ["short"], ["x".repeat(300)], ["x".repeat(301)], ["x".repeat(299) + ASTRAL], ["x".repeat(298) + ASTRAL + "y"],
  ["x".repeat(597) + ASTRAL + "z"], [words(200)], [`a ${"b".repeat(400)}`], [" ".repeat(400)], [`${"x".repeat(150)} ${"y".repeat(200)}`],
  [`${"x".repeat(149)} ${"y".repeat(200)}`], [`${"x".repeat(300)} ${"y".repeat(10)}`], [`evil${BIDI}line\nnext${LINE_SEP}more`],
  numbered(12), numbered(13), numbered(96), numbered(97), ["x".repeat(300 * 96)], ["x".repeat(300 * 97)],
  [...numbered(90), words(100)], ["  padded  ", "\tTabbed\t", ""],
  ...Array.from({ length: 120 }, () => Array.from({ length: int(20) }, () => (chance(0.3) ? rstr(14).repeat(1 + int(40)) : rstr(14)))),
];
out.dialogLayout = DIALOG_DETAILS.map((detail) => ({ detail, output: layoutDialogDetail(detail) }));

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
  { engineStatePath: "/home/me/state.db" }, { engineStatePath: "" }, { engineStatePath: null }, { engineStatePath: 7 }, { engineStatePath: "state.db" },
  { engineStatePath: `/x.${cp(0x017f)}qlite` }, { engineStatePath: "/x.db", setupDone: true }, { setupDone: "yes" },
];
for (let i = 0; i < 220; i++) configInputs.push(partialConfig(chance(0.25) ? 1 : 0));
out.validateConfig = configInputs.map((input) => {
  const r = validateConfig(input);
  return r.ok ? { input, ok: true, config: r.config } : { input, ok: false, error: r.error };
});
// NTI-86 "Ask me first" (after the Electron freeze; literal inputs only, so the seeded cases above are unchanged):
// names not allowed are dropped, another case counts, the list keeps allowedTools order, an empty list is left out.
const ASK_MCP = {
  servers: [{ name: "fs", type: "sse", url: "http://127.0.0.1:1/sse" }],
  allowedTools: ["fs:read", "fs:write_file", "fs:rm"],
  toolPolicies: { "fs:read": "readonly", "fs:write_file": "write", "fs:rm": "destructive" },
};
const ASK_INPUTS: unknown[] = [
  { mcp: { ...ASK_MCP, approvalTools: ["fs:rm", "fs:write_file", "fs:gone", "FS:READ"] } },
  { mcp: { ...ASK_MCP, approvalTools: [] } },
  { mcp: { ...ASK_MCP, approvalTools: "fs:rm" } },
  { mcp: { ...ASK_MCP, approvalTools: [5] } },
  { mcp: { ...ASK_MCP, approvalTools: ["x".repeat(194)] } },
  { mcp: { ...ASK_MCP, approvalTools: Array.from({ length: 513 }, () => "fs:rm") } },
  { mcp: { ...ASK_MCP, approvalTools: Array.from({ length: 512 }, () => "fs:rm") } },
  { mcp: { approvalTools: ["fs:rm"] } },
];
for (const input of ASK_INPUTS) {
  const r = validateConfig(input);
  out.validateConfig.push(r.ok ? { input, ok: true, config: r.config } : { input, ok: false, error: r.error });
}
out.parseConfigJson = ["{", "", "null", '{"version":1}', "[]", '{"a":1}  ', `{"pad":"${"x".repeat(64 * 1024)}"}`, `{"pad":"${"x".repeat(64 * 1024 - 10)}"}`, '\ufeff{}', '{"chat":{"temperature":1e400}}'].map((text) => {
  const r = parseConfigJson(text);
  return r.ok ? { text, ok: true, config: r.config } : { text, ok: false, error: r.error };
});

// The Electron shell's answers in frozen-electron.json were recorded while `mockUpstream` defaulted to true. The
// default became false on 2026-11-29 (real replies by default, docs/qa/mock-audit-2026-11-29.md), so the configs that
// feed the frozen replays keep the old value explicitly; the new default itself is checked by `defaultConfig` above.
const frozenEraDefault = (): DesktopConfig => ({ ...defaultConfig(), mockUpstream: true });
const validConfigs: DesktopConfig[] = [frozenEraDefault()];
for (let i = 0; validConfigs.length < 70 && i < 2000; i++) {
  const r = validateConfig({ mockUpstream: true, ...(partialConfig(0) as Record<string, unknown>) });
  if (r.ok) validConfigs.push(r.config);
}
// Inputs of valid configs are stored as their full validated JSON, so Rust validates exactly the same document.
const pairs = Array.from({ length: 90 }, () => [pick(validConfigs), pick(validConfigs)] as const);
out.configChanges = pairs.map(([prev, next]) => ({ prev, next, changes: configChanges(prev, next) }));
// NTI-86: turning "Ask me first" on and off (off for a tool that stays allowed is confirmed).
const askOf = (approvalTools: string[]) => {
  const r = validateConfig({ ...frozenEraDefault(), mcp: { ...ASK_MCP, approvalTools } });
  if (!r.ok) throw new Error(r.error);
  return r.config;
};
for (const [a, b] of [[[], ["fs:rm"]], [["fs:rm", "fs:write_file"], ["fs:rm"]], [["fs:rm"], []], [["fs:read"], ["fs:write_file"]]] as const) {
  const prev = askOf([...a]);
  const next = askOf([...b]);
  out.configChanges.push({ prev, next, changes: configChanges(prev, next) });
}
{
  // A tool that leaves the allowed list leaves "Ask me first" too: only "no longer allowed" is listed.
  const prev = askOf(["fs:rm"]);
  const r = validateConfig({ ...frozenEraDefault(), mcp: { ...ASK_MCP, allowedTools: ["fs:read"], approvalTools: ["fs:rm"] } });
  if (!r.ok) throw new Error(r.error);
  out.configChanges.push({ prev, next: r.config, changes: configChanges(prev, r.config) });
}

// Endpoints.
const BODY_SAMPLES: unknown[] = [
  undefined, null, {}, [], "x", { session_id: "abc" }, { session_id: " a b/c?d " }, { session_id: 42 }, { session_id: null }, { session_id: "" },
  { session_id: "😀".repeat(300) }, { session_id: "x".repeat(511) + "😀" }, { limit: "12" }, { limit: 0 }, { limit: 1e9 }, { limit: [7] }, { limit: "0x10" },
  { limit: true }, { limit: null }, { limit: "abc" }, { q: "find files", top_k: 99 }, { q: "é&x=1#", top_k: "3.9" }, { peer_id: "peer-1" },
  { peer_id: "../x" }, { peer_id: "a/b" }, { peer_id: " p.2 " }, { peer_id: 7 }, { apply: true, x: 1 }, { "2": 1, apply: "no", "1": 0 },
  { config: { a: 1 }, prompt: "p", observed_cpu_pct: 50, model_growth_delta_b: 9 }, { tool_name: "fs:write_file", args: { path: "/tmp/x" } },
  // CSH-44/45: every community search filter and the fit calls, well-formed and hostile.
  {
    q: "sql", fits: "mine", licence: "MIT OR Apache-2.0", max_bytes: 4294967296, min_score: 700, min_type_score: "5000", sort: "smallest",
    pq: true, bench_verified: true, with_proof: true, latest: false, publisher: "ab".repeat(32), score_type: "t2t", cid: "bafkreigh2akiscaildcqabsyg3dfr6chu3fgpregiymsck7e7aqa4s52zy", model: "a.gguf",
    from: "bafkreiaya54vyvocu4f6fmz75vtimubcpvoqeuyhxx2cbpo7gqzdyrmdoa", to: "bafkreiep4m5nib5unoks3ccazkjaib2dy47uz4xlquaijc7iudszm52vsq",
  },
  { max_bytes: -5, min_score: "abc", min_type_score: 1e9, pq: "true", bench_verified: 1, with_proof: "true", latest: 0, sort: "a&b=c#", licence: " x/../y ", fits: 7, publisher: null, cid: "a&model=../x", model: ["../x"], from: "a&to=../x#", to: { cid: 1 } },
];
const endpointCases: unknown[] = [];
/** Proxy & runtime actions added after frozen-electron.json was recorded (2026-11-24); their approval wording exists only in the Rust core. */
const POST_FREEZE_ACTIONS: ReadonlySet<string> = new Set([
  // Decepticon autonomous pentest & ecosystem routes (2026-12-18).
  "decepticonStart",
  "decepticonApprove",
  "decepticonReport",
  "autoPlan",
  "autoPlanApply",
  "uaclPolicyGet",
  "uaclPolicySet",
  "decentralizedDiagnosticsGet",
  "jarvisTurn",
  "bandwidthFitGet",
  "privacyBrokerDraft",
  "staffBotsList",
  "staffBotAction",
  // 9router tab (2026-12-06): nexus-router9 under /r9 in nexus-proxy.
  "r9Status",
  "r9ConfigGet",
  "r9ConfigSet",
  "r9Providers",
  "r9Models",
  "r9Test",
  "r9Discover",
  "r9ProviderModels",
  "r9PoolGet",
  "r9PoolPlan",
  "r9PoolApply",
  "r9PoolRelease",
  "r9BenchGet",
  "r9BenchStart",
  "r9BenchStop",
  "dbTelemetryRecent",
  // ARTEX agent-security panel (ARX-10, 2026-12-12): /v1/nexus/artex/* on the proxy; core/src/describe.rs tests the
  // approval wording for the sensitive artexCreateEngagement.
  "artexStatus",
  "artexHealth",
  "artexCreateEngagement",
  "artexFindings",
  "modelWarm",
  "metricsTokens",
  "sessionRootGet",
  "sessionRootSet",
  "p2pProfile",
  "modelExplain",
  "modelFit",
  "modelStores",
  "modelLabelSet",
  "taxonomyGet",
  "generationSchemaGet",
  "offlineGet",
  "offlineSet",
  "backendsGet",
  "compositeCreate",
  "compositeVerify",
  "productionRecordsList",
  "productionRecordCreate",
  "p2pFlowValidate",
  "p2pFlowTraces",
  "cogenticAct",
  "safeguardsEvaluate",
  "autoConfigure",
  "autoConfigureApply",
  "modelsConvert",
  "modelsFuse",
  "jobGet",
  "jobResult",
  "sweepsStart",
  "sweepsStep",
  "quorumsSave",
  "quorumsDelete",
  "stateDiff",
  "stateFork",
  "apiSurface",
  "growthLimitsGet",
  "growthLimitsSet",
  "sweepRun",
  "retrievalSettingsGet",
  "retrievalSettingsSet",
  "retrievalResolve",
  "retrievalModelDefaultsSet",
  "directLoadGet",
  "directLoadSet",
  "directLoadModels",
  "loraTrain",
  "adaptersList",
  "adapterSet",
  "adapterLibrary",
  "adapterLibraryAdd",
  "adapterLibraryRemove",
  "updateInspect",
  "growScan",
  "growStart",
  "passiveGet",
  "passiveSet",
  "passiveRuns",
  "updateVerify",
  "aggregateStart",
  "neuroGet",
  "neuroSet",
  "diagnosticsGet",
  "diagnosticsExport",
  "diagnosticsDelete",
  "storageReports",
  "swarmStatus",
  "swarmSettingsGet",
  "swarmSettingsSet",
  "swarmKill",
  "swarmFetch",
  "swarmPeers",
  "swarmGenerate",
  "shareStatus",
  "shareSeed",
  "shareFetch",
  "shareSearch",
  "shareManifest",
  "shareFit",
  "shareFitHash",
  // CSH-28: the signed test records of an item.
  "shareProof",
  // CSH-47: what a newer version changes.
  "shareChanges",
  "shareInstalled",
  "shareUse",
  "shareStopUse",
  "shareRemove",
  // CSH-54/57/50: trusted publishers, one publisher's page, votes.
  "sharePublishers",
  "sharePublisherSet",
  "sharePublisher",
  "shareVotes",
  "shareVotesAsk",
  "shareVote",
  // CSH-51/52: keeping items available and the space for them.
  "shareKeeps",
  "shareKeep",
  "shareKeepStop",
  "shareKeepers",
  "shareNeeded",
  "shareHelp",
  "shareSpace",
  "shareReport",
  "shareRelated",
  "shareCollection",
  "shareHardware",
  "shareList",
  "benchPick",
  "sharePack",
  "shareIpfsStatus",
  "shareIpfsFetch",
  "shareIpfsPin",
  "shareHubStatus",
  "shareHubSettings",
  "shareHubSync",
  "shareHubFetch",
  "shareHubPublish",
  "p2pControlStatus",
  "p2pControlOptions",
  "p2pControlArgs",
  "p2pControlJoin",
  "p2pNodeStatus",
  "p2pNodePrepare",
  "p2pNodeStart",
  "p2pNodeStop",
  "p2pGatewayStatus",
  "p2pGatewayNodes",
  "p2pGatewayApprove",
  "p2pGatewayRevoke",
  "p2pGatewayKeys",
  "p2pGatewayKeyCreate",
  "p2pGatewayKeyUpdate",
  "p2pGatewayKeyDelete",
  "p2pGatewayJoinFile",
  "p2pAccountStatus",
  "p2pAccountBegin",
  "p2pAccountCancel",
  "p2pAccountSignOut",
  "p2pAccountSessions",
  "p2pAccountEndSession",
  "p2pFilesList",
  "p2pSplitStatus",
  "toolShareStatus",
  "toolShareLocalTools",
  "toolShareStart",
  "toolShareStop",
  "toolShareDecide",
  "slicesPlan",
  "sliceRunStart",
  "sliceFuseStart",
  "gpuCheckStart",
  "gpuAdapters",
  "gpuInventory",
  "gpuPlacement",
  "gpuTensors",
  "gpuBenchStart",
  "nxuSignStart",
  "meshSkillPreview",
  "meshSkillApprove",
  "nxuPack",
  "nxuUnpack",
  "musicStart",
  "speechStart",
  "imageStart",
  "mediaRecipes",
  "mediaTurnQueue",
  "mediaTurnGet",
  "mediaPlan",
  "generatorsGet",
  "outputsList",
  "outputGet",
  "tasksList",
  "taskGet",
  "taskCancel",
  "imageOptions",
  "galleryList",
  "galleryItem",
  "galleryVerify",
  "trainingRows",
  "trainingRowsRemove",
  "trainingFileCheck",
  "galleryRemove",
  "mediaConsents",
  "mediaConsentAdd",
  "mediaConsentRevoke",
  "ocrRead",
  "verifyFile",
  "meshConfig",
  "meshSkillExport",
  "meshSkillImport",
  "tunerProfile",
  "runtimeConfigReset",
  "compositeAdd",
  "compositeRemove",
  "compositeRelink",
  "compositeUndo",
  "compositeCompact",
  "jobsList",
  "jobCancel",
  "jobResume",
  "networkTrainingGet",
  "networkTrainingSet",
  // Lessons between models (DST-7): core/src/describe.rs tests the approval wording of the sensitive lessonsSet.
  "lessonsGet",
  "lessonsSet",
  // LoRA jobs for other machines (LTS-8): core/src/describe.rs tests the approval wording.
  "loraOrders",
  "loraOrderKey",
  "loraOrderNew",
  "loraOrderRelease",
  "loraOrderCheck",
  "loraOrderForget",
  "generationsGet",
  "generationsSet",
  "catdbConfig",
  "catdbConfigSet",
  "catdbList",
  "catdbOp",
  "sitesList",
  "sitesSettingsSet",
  "sitesOp",
  "embodbStatus",
  "embodbTools",
  "embodbConfigSet",
  "handsPresenceGet",
  "handsPresenceHere",
  "handsPresenceAway",
  "nxdbConfig",
  "nxdbConfigSet",
  "nxdbList",
  "nxdbContext",
  "nxdbOp",
  "telemetryRecent",
  "firingRecent",
  "firingCapture",
  // Media safety rules card (2026-12-13, child-safety broad screen switch): core/src/describe.rs tests the approval
  // wording of the sensitive mediaSafeguardsToggle.
  "mediaSafeguardsGet",
  "mediaSafeguardsToggle",
  "registeredEnginesList",
  "workflowV1Submit",
  "workflowV1Status",
  "workflowV1Events",
  "workflowV1Cancel",
  "workflowV1Approve",
  "workflowV1Verify",
  // KNOW-04 (Section A-8): management-gated open-knowledge catalog, search/plan preview, and read-only SQL check.
  "openKnowledgeSources",
  "openKnowledgeSearch",
  "openKnowledgeSqlCheck",
]);
// SECURITY: hostile bodies for the new actions too: a path-like session id, a non-string root, extra keys that must be dropped.
const POST_FREEZE_BODIES: unknown[] = [
  null, {}, { session_id: "abc" }, { session_id: " a b/c?d " }, { session_id: 42 }, { session_id: "chat-1", root: "/home/x/project" },
  { session_id: "chat-1", root: null }, { session_id: "chat-1", root: ["/x"], extra: 1, __proto__x: 2 }, { session_id: "😀".repeat(300) },
  // NT-09 generation and network-training bodies: the three allowed actions, refused ones ("add" with a path, the
  // read-only "chain", a prototype name, a non-string), and extra keys that must be dropped.
  { model: "tiny", action: "enable", update_id: "ab".repeat(32) }, { model: "tiny", action: "disable" },
  { model: "tiny", action: "delete", update_id: "ab".repeat(32), path: "/etc/passwd" }, { model: "tiny", action: "add", path: "/tmp/x.nxu" },
  { model: "tiny", action: "chain", update_id: "cd".repeat(32) }, { action: "__proto__" }, { action: ["enable"] }, { action: "ENABLE" },
  { model: "tiny", enabled: true, publish: true, require_dp: false, extra: 1 },
  // UIX-13..15 bodies: an output id and a job id, refused ones (traversal, upper case, too long, a non-string), and a
  // picture request whose outside picture and consent id must be dropped.
  { id: "out_0123456789abcdef", path: "/etc/passwd" }, { id: "out_../../../etc/pw" }, { id: "OUT_0123456789ABCDEF" }, { id: ["out_0123456789abcdef"] },
  { job_id: `job_${"a1".repeat(12)}`, extra: 1 }, { job_id: "job_../scan" },
  { prompt: "a", task: "change", init_output_id: "out_0123456789abcdef", strength: 0.4, init_image_base64: "AAAA", consent_id: "c", adapters: [{ name: "ink", weight: 0.8 }] },
  // UIX-16 bodies: a page with a filter that needs encoding, a source key, refused ones (empty, a line break, not a
  // text) and extra keys that must be dropped.
  { license: "MIT OR Apache-2.0", domain: "a&limit=9", page: 3, limit: 9999 }, { page: 0 }, { license: "é*~'()!" },
  { lineage_or_peer: "ab12:Z+/=", extra: 1 }, { lineage_or_peer: "" }, { lineage_or_peer: "ab\n" }, { lineage_or_peer: ["ab"] },
  { format: "csv", member: "data/a.csv", skip_pii: true, datasets_library_version: "0.1" },
  // UIX-14, UIX-17, UIX-23 bodies: a written consent with keys that must be dropped or fixed, an unwritten one, memory
  // limits at both ends and refused ones (zero, too large, a fraction, text), and a picture to read.
  { id: "consent-00000000000000000000000000000001", subject: "Me", purpose: "p", granted_date: "2026-12-26", written: true, scope: "voice-cloning", revoked: true },
  { subject: "Me", written: "true" }, { gib: 1 }, { gib: 4096 }, { gib: 0 }, { gib: 4097 }, { gib: 1.5 }, { gib: "8" },
  { image: "AAAA", model: "trocr-base-printed", extra: 1 },
  { data: "AAAA", path: "/etc/passwd" },
  // UIX-17, UIX-23, UIX-38 bodies: a measurement, a skill and a change of a combined model, each with keys that must be
  // dropped (a shell command, a quarantine measurement, a second folder).
  { model: "a.nxm", target_tok_per_sec: 12, max_tokens: 16, repeats: 2, command: "x" },
  { capsule_b64: "AAAA", bench: { score: 1 } }, { namespace: "n", name: "s", version: "1.0.0", include_rows: true, path: "/etc" },
  { container_name: "b.nxm", component_id: "part-1", blob_sha256: "ab", new_rel_path: "../x", add: { id: "p" }, verify_all_blobs: true, root: "/etc" },
  // Lesson bodies (DST-7): a level, a lesson now, and keys that must be dropped (a folder, a limit).
  { level: "local", ledger: "/etc", max_minutes_per_day: 1440 }, { run: true, models: [{ path: "/x" }] },
  // LoRA order bodies (LTS-8): a job, a release and a check, with an `op` and keys that must be dropped.
  { op: "forget", name: "a", model: "m", data: "/d.jsonl", heldout: "/h.jsonl", placement: "open", public: true, steps: 5, seed: 7, ledger: "/etc" },
  { op: "order", job_cid: "bafkjob", claim_cid: "bafkclaim", confirmed: true, answers: 20, data: "/etc/passwd" },
  // catdb bodies: allowed operations, refused ones (unknown, prototype name, non-string, wrong case), and extra keys
  // (a path) that must be dropped.
  { op: "teach", db: "notes", category: "science/space", text: "orbit", source: "x", path: "/etc/passwd" },
  { op: "context", db: "notes", prompt: "rocket", k: 4, max_chars: 4000, beam: 2 }, { op: "research_lookup", db: "notes", url: "https://e.org/" },
  { op: "drop_table", db: "notes" }, { op: "__proto__" }, { op: ["teach"] }, { op: "TEACH" }, { enabled: true, auto_bound: true, extra: 1 },
  // Site-learning bodies: allowed ops, a learn with extra keys inside `learn` that must be dropped, a non-object
  // `learn`, refused ops (export/import/tick stay CLI/API only, wrong case), and settings carrying network-trust
  // keys that must be dropped (CWE-915).
  // Embodied-memory switch bodies: both booleans, one missing (becomes false), extra keys dropped, a string refused.
  { enabled: true, allow_write: true, path: "../x" }, { allow_write: true }, { enabled: "yes" },
  { op: "learn", learn: { url: "https://docs.example.org/", requested_by: "me", catdb: "notes", insecure_allow_private_hosts: ["10.0.0.1"] }, path: "/x" },
  { op: "learn", learn: ["https://e.org/"] }, { op: "suggest", text: "learn this site https://e.org/" }, { op: "forget", site_id: 3, forget_passages: true },
  // NTI-11 follow-up: render_javascript passes through (the runtime decides); a non-boolean is passed as-is and refused there.
  { op: "learn", learn: { url: "https://app.example.org/", requested_by: "me", catdb: "notes", render_javascript: true, renderer: "/bin/sh" } },
  { op: "learn", learn: { url: "https://app.example.org/", requested_by: "me", catdb: "notes", render_javascript: "yes" } },
  { op: "import", bundle: {} }, { op: "export", site_id: 1 }, { op: "tick" }, { op: "LEARN" },
  { enabled: true, refresh_days: 7, insecure_allow_private_hosts: ["10.0.0.1"], use_system_proxy: true, trusted_bundle_keys: ["ab"] },
  // Live telemetry bodies: a valid filter and cursor, no filter, refused filters (upper case, space, too long, too
  // many, non-string, an encoded separator) and cursors that must read as 0 (negative, fraction, string, unsafe).
  { topics: "mesh.sync,cognitive_git.fork", after: 42 }, { topics: "", after: 0 }, { topics: null, after: 7 }, { topics: "Mesh.Sync" },
  { topics: "mesh sync" }, { topics: "a".repeat(65) }, { topics: Array.from({ length: 33 }, (_, i) => `t${i}`).join(",") },
  { topics: ["mesh.sync"] }, { topics: "mesh.sync%2F..", after: 1 }, { topics: "mesh.sync", after: -1 }, { topics: "mesh.sync", after: 1.5 },
  { topics: "mesh.sync", after: "9" }, { topics: "mesh.sync", after: 2 ** 53 },
  // Neural firing bodies (CAP-114): booleans pass, anything else for `enabled` is refused; extra keys are dropped.
  { enabled: false }, { enabled: "true" }, { enabled: 1 }, { enabled: true, after: 5, path: "/etc/passwd" },
  // Studio bodies (LTX-D1, LTX-E7): extra keys dropped at both levels, a wrong `ask` and `job`, turn ids and numbers of the
  // wrong shape refused.
  { turn: "studio-1", key: "job-1", recipe: "quick-picture", ask: { prompt: "a", seed: 1, consent_id: "c" }, details: { model: "m" }, path: "/x" },
  { turn: "studio-1", ask: ["a"], from: { output: "out_00" } }, { turn: "studio-1", number: 3 }, { turn: "a&number=2" }, { turn: "x", number: 0 },
  { turn: "x", number: 1.5 }, { turn: "x", number: "1" }, { turn: "x", number: 65 }, { turn: "t".repeat(65) }, { turn: 7 }, { turn: "x", number: null },
  { job: { engine: "sd-turbo", width: 512, height: 512, steps: 1, path: "/x" }, mode: "brave", confirmed: true, resident: true }, { job: "x" },
  // Media safety rule bodies: the switchable broad screen, the locked core (the runtime refuses it, the bridge passes
  // it), refused ids (traversal, upper case, no ms- prefix, too long, non-string) and extra keys that must be dropped.
  { rule_id: "ms-child-safety-broad-screen", enabled: false }, { rule_id: "ms-child-safety-broad-screen", enabled: true, path: "/x" },
  { rule_id: "ms-child-safety-block", enabled: false }, { rule_id: "ms-../etc", enabled: false }, { rule_id: "MS-X", enabled: true },
  { rule_id: "child-safety", enabled: false }, { rule_id: `ms-${"a".repeat(61)}`, enabled: false }, { rule_id: ["ms-x"], enabled: false },
  // NXDB bodies (NXDB-39b): a patch with stores whose extra keys must be dropped, a switch alone (no `stores`), refused
  // store lists (not a list, a non-object entry, a nested list, null, 65 entries), and a preview with an extra path.
  { enabled: true, budget_tokens: 512, stores: [{ name: "wiki", path: "/s/wiki", model: "qwen", extra: "/etc" }], extra: 1 },
  { auto_bound: false }, { stores: [] }, { stores: "wiki" }, { stores: [1] }, { stores: [["wiki"]] }, { stores: [null] },
  { stores: Array.from({ length: 65 }, (_, i) => ({ name: `s${i}`, path: "/s" })) },
  { store: "wiki", question: "Who is Edwin Towler?", path: "/etc/passwd" },
  // Community item bodies (CSH-46/48): every route keeps its own keys only (use: manifest and model, stop: cid and
  // model, remove: cid); values of the wrong type pass here and are refused by the runtime.
  { manifest: "{}", cid: `bafkrei${"a".repeat(52)}`, model: "a.gguf", path: "/etc/passwd" }, { manifest: ["x"], cid: 5, model: null },
  // WFR-4..9 workflow-v1 control-plane bodies: valid job_id & tenant_id, traversal rejection, extra keys dropped on approvals/verify.
  { job_id: "job_demo_01", tenant_id: "tenant_a", after_sequence: 4, limit: 25, path: "/etc/passwd" },
  { job_id: "../escape", tenant_id: "tenant_a" },
  { job_id: "job_demo_01", tenant_id: "tenant_a", approval_id: "a1", operation: "repository.write", args_digest_hex: "deadbeef", target: "t1", ttl_ms: 600000, event_id: "e1", approver_id: "owner", extra: "drop" },
  { job_id: "job_demo_01", tenant_id: "tenant_a", verification_id: "v1", task_id: "t1", outcome: "passed", summary: "ok", evidence_sha256: "deadbeef", event_id: "e2", checks_passed: true, extra: "drop" },
  // KNOW-04 open-knowledge bodies: extra keys dropped, read-only SQL check payload.
  { query: "rust", category: "programming", destination: "index_knowledge_db", allow_non_commercial: false, require_verified_license: true, selected_ids: ["openstax-calculus-bundle"], extra: "drop" },
  { query: "SELECT gene_id FROM genes LIMIT 10", extra: "drop" },
];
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
    // Actions added after the Electron shell was frozen (desktop plan PR 6) take fixed bodies instead of PRNG picks,
    // so the PRNG stream, and with it every frozen replayed case after this loop, stays exactly as recorded.
    if (POST_FREEZE_ACTIONS.has(action)) {
      for (const body of POST_FREEZE_BODIES) endpointCases.push({ table, action, body, ...resolve(table, action, body) });
      continue;
    }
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
  // The Electron shell never knew these actions, so they have no frozen answer; core/src/describe.rs tests them.
  if (POST_FREEZE_ACTIONS.has(action)) continue;
  for (const body of PROXY_BODIES) {
    if (!chance(0.5)) continue;
    const call = resolveEndpoint(PROXY_ENDPOINTS, action, body);
    const config = chance(0.5) ? policyConfig : defaultConfig();
    const input = { kind: "proxy", action, body, configIsPolicy: config === policyConfig };
    describeCases.push({ ...input, request: frozenDescribe(input) });
    void call;
  }
}
for (const action of SENSITIVE_RUNTIME_ACTIONS) {
  if (POST_FREEZE_ACTIONS.has(action)) continue;
  for (const body of RUNTIME_BODIES) {
    if (!chance(0.6)) continue;
    let call;
    try {
      call = resolveEndpoint(RUNTIME_ENDPOINTS, action, body);
    } catch {
      continue;
    }
    void call;
    describeCases.push({ kind: "runtime", action, body, request: frozenDescribe({ kind: "runtime", action, body }) });
  }
}
for (const [prev, next] of pairs.slice(0, 40)) {
  const changes = configChanges(prev, next);
  const action = chance(0.5) ? "config.set" : "config.importJson";
  void changes;
  describeCases.push({ kind: "configSave", action, prev, next, request: frozenDescribe({ kind: "configSave", action, prev, next }) });
  describeCases.push({ kind: "import", prev, next, request: frozenDescribe({ kind: "import", prev, next }) });
}
describeCases.push({ kind: "reset", request: frozenDescribe({ kind: "reset" }) });
for (const name of ["gh", "API_KEY", "a.b-c_d", "x".repeat(64)]) describeCases.push({ kind: "secretRemove", name, request: frozenDescribe({ kind: "secretRemove", name }) });
for (const model of ["llama3.2", "qwen2.5:7b", "x".repeat(130), "llama3.2:1b", "llama3.2:latest"]) describeCases.push({ kind: "pull", model, request: frozenDescribe({ kind: "pull", model }) });
const CHECK_PROGRAMS = [
  ["proxy", "/usr/local/bin/nexus-proxy"],
  ["runtime", "C:\\Program Files\\NEXUS\\nexus-runtime.exe"],
  ["proxy", `/x/${cp(0x202e)}yxorp-suxen/nexus-proxy`],
  ["runtime", "/" + "d/".repeat(200) + "nexus-runtime"],
  // The longest path the shells let through (200 characters): shown whole.
  ["proxy", `/${"p".repeat(187)}/nexus-proxy`],
] as const;
for (const [service, path] of CHECK_PROGRAMS) describeCases.push({ kind: "checkProgram", service, path, request: frozenDescribe({ kind: "checkProgram", service, path }) });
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
// NTI-86 launch cases (fixed values, no seeded choices): the hold list and approver token go to the gateway, the
// destructive grant to the proxy; a missing, short or reused approver token stops the launch.
{
  const r = validateConfig({ services: { gateway: { enabled: true } }, mcp: { ...ASK_MCP, approvalTools: ["fs:rm", "fs:write_file"] } });
  if (!r.ok) throw new Error(r.error);
  const paths = PATHS[0];
  const gatewayToken = "t".repeat(64);
  for (const service of ["proxy", "gateway"] as const) {
    for (const approverToken of ["a".repeat(64), undefined, "short", gatewayToken]) {
      for (const preview of [false, true]) {
        const result = buildLaunchPlan(r.config, service, paths, preview ? {} : { gatewayToken, approverToken, resolveSecret: (n) => SECRET_VALUES[n] ?? null }, preview);
        launchCases.push({ config: r.config, service, paths, preview, token: gatewayToken, approverToken: approverToken ?? null, result });
      }
    }
  }
}
// CSH-PC-3b launch cases (fixed values, no seeded choices): a data folder chosen with `--nexus-data-dir` gives the
// runtime, and only the runtime, its own publisher key folder and peer swarm (SWM-20); the usual data folder sets
// nothing.
{
  const r = validateConfig({ modelLibraryDir: "A:\\nexus-models" });
  if (!r.ok) throw new Error(r.error);
  const dataDirs = [
    { dataDir: "/data/nexus/", sep: "/" as const, separateDataDir: true },
    { dataDir: "A:\\nexus-tests\\desk\\", sep: "\\" as const, separateDataDir: true },
    { dataDir: "/data/nexus/", sep: "/" as const, separateDataDir: false },
  ];
  for (const paths of dataDirs) {
    for (const service of ["proxy", "runtime"] as const) {
      const result = buildLaunchPlan(r.config, service, paths, {}, true);
      launchCases.push({ config: r.config, service, paths, preview: true, token: null, result });
    }
  }
}
// UIX-11 (fixed values, no seeded choices): optional features give each service only its own variables; a token comes
// from the key store, is masked in a preview, and is left out when the store has none.
{
  const secret = Object.keys(SECRET_VALUES)[0];
  const extras = [
    { a2aClient: true, database: true, databaseKey: secret, artex: true, artexAddress: "http://127.0.0.1:8787", artexToken: secret, artexAuthorized: "engagement 7" },
    { database: true, databaseKey: "NOT_STORED", decepticon: true, decepticonToken: "NOT_STORED", artexAddress: "http://127.0.0.1:8787" },
    { decepticon: true, decepticonRules: "AB".repeat(32), gatewaySetupDir: "A:\\gateway\\deploy", modelMemory: "24" },
    { modelMemory: "off" },
    { otherAccounts: true },
    {},
  ];
  const configs = extras.map((e) => {
    const input = { extras: e };
    const r = validateConfig(input);
    if (!r.ok) throw new Error(r.error);
    out.validateConfig.push({ input, ok: true, config: r.config });
    return r.config;
  });
  for (const bad of [{ artex: "1" }, { artexAddress: "http://example.com" }, { artexAddress: "ftp://x" }, { artexToken: "a b" }, { decepticonRules: "zz" }, { gatewaySetupDir: "results" }, { gatewaySetupDir: "/srv/../etc" }, { artexAuthorized: "a\nb" }, { artexAuthorized: 5 }, { modelMemory: "0" }, { modelMemory: "16385" }, { modelMemory: 8 }]) {
    const input = { extras: bad };
    const r = validateConfig(input);
    if (r.ok) throw new Error(`accepted ${JSON.stringify(bad)}`);
    out.validateConfig.push({ input, ok: false, error: r.error });
  }
  configs.forEach((next, i) => {
    const prev = configs[(i + 1) % configs.length];
    out.configChanges.push({ prev, next, changes: configChanges(prev, next) });
    for (const service of ["proxy", "runtime"] as const) {
      for (const preview of [true, false]) {
        const paths = { dataDir: "/data/nexus/", sep: "/" as const };
        const result = buildLaunchPlan(next, service, paths, preview ? {} : { resolveSecret: (n) => SECRET_VALUES[n] ?? null }, preview);
        launchCases.push({ config: next, service, paths, preview, token: null, result });
      }
    }
  });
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
out.noProxy = [[" corp.example, LOCALHOST", undefined], ["", "a,,b , A"], [undefined, undefined], ["127.0.0.1,::1", "LocalHost"], ["\ufeffx\ufeff,\u0085y", "İ"]].map((lists) => ({ lists: lists.map((l) => l ?? null), output: frozenNoProxy({ lists: lists.map((l) => l ?? null) }) }));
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
  CHILD_ENV_CASES.map(({ base, plan }) => ({ windows, base, plan, env: frozenChildEnv({ windows, base, plan }) })),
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
// First-run wizard (shared/setup.ts) and imports (shared/studio-import.ts), plan sections 5.5 and 5.6.
// ---------------------------------------------------------------------------------------------------------------
const setupOut: Record<string, unknown> = {};
setupOut.constants = {
  programNames: PROGRAM_NAMES,
  suggestedModel: SUGGESTED_MODEL,
  modelDownloadBytes: MODEL_DOWNLOAD_BYTES,
  maxFolderChars: MAX_FOLDER_CHARS,
  maxPathEntries: MAX_PATH_ENTRIES,
  maxOllamaModels: MAX_OLLAMA_MODELS,
  maxVersionOutput: MAX_VERSION_OUTPUT,
};
const HIDDEN_CODE_POINTS = [
  0x00, 0x09, 0x0a, 0x1f, 0x20, 0x7e, 0x7f, 0x80, 0x85, 0x9f, 0xa0, 0xad, 0x200a, 0x200b, 0x200d, 0x200f, 0x2010, 0x2027, 0x2028, 0x2029,
  0x202a, 0x202e, 0x202f, 0x205f, 0x2060, 0x2066, 0x2069, 0x206a, 0xfeff, 0xfffd, 0xffff, 0x1f600,
];
setupOut.isHiddenOrControl = HIDDEN_CODE_POINTS.map((point) => ({ cp: point, hidden: isHiddenOrControl(point) }));
const FOLDERS: unknown[] = [
  "/opt/nexus", "/opt/nexus/", "///", "/", " /padded/ ", "", "   ", "relative/bin", ".", "./bin", "~/bin", "/a/../b", "/a/..b/c", "/a/b/..",
  "C:\\Tools", "C:/Tools/", "c:\\", "C:", "C:relative", "\\\\server\\share", "//server/share", "C:\\a\\..\\b", "C:\\Program Files\\NEXUS\\bin\\",
  `/a${cp(0x200b)}b`, `/a${cp(0x202e)}b`, `/a${cp(0xfeff)}`, `${cp(0xfeff)}/a`, "/a\tb", `/${"x".repeat(1023)}`, `/${"x".repeat(1024)}`,
  `/${cp(0x1f600).repeat(512)}`, "/é/漢/" + cp(0x1f600), `/a${cp(0x85)}`, `/a${cp(0xa0)}`, 5, null, ["x"], { path: "/x" }, true,
  ...Array.from({ length: 50 }, () => pick(["/", "C:\\", "", "\\\\", "C:/"]) + rstr(6)),
];
setupOut.checkFolder = [false, true].flatMap((windows) => FOLDERS.map((raw) => ({ raw, windows, result: checkFolder(raw, windows) })));
const JOINS: [string, string][] = [["/a", "b"], ["/a/", "b"], ["/", "b"], ["///", "b"], ["C:\\", "b"], ["C:", "b"], ["C:\\a\\", "b"], ["C:/a/", "b"], ["", "b"], ["\\", "b"], ["C:\\a//\\", "b.exe"]];
setupOut.joinPath = [false, true].flatMap((windows) => JOINS.map(([dir, name]) => ({ dir, name, windows, path: joinPath(dir, name, windows) })));
const PATH_VALUES = [
  "/usr/local/bin:/usr/bin:/bin", "", ":", "::", ".:/bin", "/bin:/bin/:/bin//", "relative:~/bin:/ok", `/a${cp(0x202e)}:/b`,
  "C:\\Windows;C:\\Windows\\System32;\"C:\\Program Files\\NEXUS\";;.;relative;\\\\server\\share;c:\\windows\;C:/Tools/",
  "\"\";\"C:\\x\";\" C:\\y \";\"C:\\z;\"", `C:\\${cp(0x130)}x;c:\\i${cp(0x307)}x`,
  Array.from({ length: 70 }, (_, i) => `/p${i}`).join(":"),
  Array.from({ length: 70 }, (_, i) => `C:\\p${i % 66}`).join(";"),
  ...Array.from({ length: 30 }, () => Array.from({ length: int(6) }, () => pick(["/usr/bin", "C:\\bin", "", ".", "rel", "/a/../b", rstr(3), "\"C:\\q\""])).join(pick([":", ";"]))),
];
setupOut.searchPathEntries = [false, true].flatMap((windows) => PATH_VALUES.map((pathValue) => ({ pathValue, windows, result: searchPathEntries(pathValue, windows) })));
const CANDIDATE_INPUTS = [
  { bundledDir: "/opt/NEXUS Desktop/resources/bin", checkout: "/home/me/nexus-engine", pathValue: "/usr/local/bin:/home/me/nexus-engine/target/release:/usr/bin", windows: false },
  { bundledDir: null, checkout: null, pathValue: "", windows: false },
  { bundledDir: "", checkout: "", pathValue: "/bin", windows: false },
  {
    bundledDir: "C:\\Program Files\\NEXUS Desktop\\resources\\bin",
    checkout: "C:\\src\\nexus-engine",
    pathValue: "C:\\src\\NEXUS-ENGINE\\target\\release;C:\\Windows;C:\\Program Files\\NEXUS Desktop\\resources\\bin\\",
    windows: true,
  },
  { bundledDir: "/", checkout: "/", pathValue: "/:/target/release", windows: false },
  { bundledDir: "C:\\", checkout: "C:\\", pathValue: "C:\;C:\\target\\release", windows: true },
  { bundledDir: null, checkout: "/src/x", pathValue: Array.from({ length: 70 }, (_, i) => `/p${i}`).join(":"), windows: false },
];
setupOut.candidatePaths = CANDIDATE_INPUTS.map((input) => ({ input, result: candidatePaths(input) }));
const PROGRAM_PATHS = [
  "/usr/bin/nexus-proxy", "/usr/bin/nexus-proxy.exe", "C:\\bin\\nexus-proxy.exe", "C:\\bin\\NEXUS-PROXY.EXE", "C:/bin/Nexus-Runtime.Exe", "nexus-proxy", "",
  "/usr/bin/nexus-proxy/", "/x/nexus-proxyx", "/x/xnexus-proxy", "C:\\x\\nexus-proxy.exe.bak", "/x/nexus-runtime", "C:\\x\\nexus-runtime", "/x/NEXUS-PROXY",
  `C:\\x\\nexus-runt${cp(0x130)}me.exe`, "C:\\x/nexus-runtime.exe", "/x\\nexus-runtime",
];
setupOut.isProgramPath = [false, true].flatMap((windows) =>
  SETUP_SERVICES.flatMap((service) => PROGRAM_PATHS.map((path) => ({ path, service, windows, result: isProgramPath(path, service, windows) }))),
);
const PROGRAM_PATH_INPUTS: unknown[] = [
  ...PROGRAM_PATHS, " /usr/bin/nexus-proxy ", "\\\\server\\share\\nexus-proxy.exe", "//server/share/nexus-proxy.exe", "C:/bin/../nexus-proxy.exe", "bin/nexus-proxy",
  `/x/${cp(0x202e)}/nexus-proxy`, `/${"x".repeat(1020)}/nexus-proxy`, "C:/Program Files/NEXUS/nexus-runtime.exe", 5, null,
  // The 200-character limit (MAX_PROGRAM_PATH_CHARS) on both sides of the boundary, counted after trimming and, on
  // Windows, after / becomes a backslash; two with characters outside the Basic Multilingual Plane (two UTF-16 units
  // each).
  `/${"p".repeat(187)}/nexus-proxy`, `/${"p".repeat(188)}/nexus-proxy`, ` /${"p".repeat(187)}/nexus-proxy `,
  `/${"r".repeat(185)}/nexus-runtime`, `/${"r".repeat(186)}/nexus-runtime`,
  `C:/${"w".repeat(181)}/nexus-proxy.exe`, `C:\\${"w".repeat(182)}\\nexus-proxy.exe`, `C:\\${"w".repeat(179)}\\nexus-runtime.exe`,
  `/${cp(0x1f600).repeat(93)}/nexus-proxy`, `/${cp(0x1f600).repeat(94)}/nexus-proxy`,
];
setupOut.checkProgramPath = [false, true].flatMap((windows) =>
  SETUP_SERVICES.flatMap((service) => PROGRAM_PATH_INPUTS.map((raw) => ({ raw, service, windows, result: checkProgramPath(raw, service, windows) }))),
);
const VERSION_OUTPUTS = [
  "nexus-proxy 0.1.0", "nexus-proxy 0.1.0\n", "\r\n\r\n  nexus-runtime 10.20.30 (abc)\r\n", "nexus-proxy v1.2.3-beta.1", "NEXUS-PROXY 0.1.0", "nexus-proxy 0.1",
  `nexus-proxy${cp(0xa0)}0.1.0`, `nexus-proxy${cp(0x85)}0.1.0`, `nexus-proxy${cp(0x3000)}0.1.0${cp(0xfeff)}`, "nexus-proxy 1.2.3extra", "nexus-proxy 1.2.3 extra",
  "nexus-proxy 1234567.0.0", "nexus-proxy 1.2.3-" + "a".repeat(64), "nexus-proxy 1.2.3-" + "a".repeat(65), "nexus-proxy\t\t9.9.9", "", "   \n \n",
  "x".repeat(300), "a".repeat(190) + " 1.2.3", "nexus-proxy " + cp(0x1f600).repeat(100), "nexus-proxy 1.2.3\nnexus-runtime 4.5.6",
  "error: unexpected argument\n", "nexus-runtime 0.1.0", "-nexus-proxy 0.1.0", "nexus-proxy 01.002.0003", "nexus-proxy 1.2.3\r", "nexus-proxy\r1.2.3",
  " ".repeat(190) + "nexus-proxy 1.2.3",
];
// The 4,096-character read limit is tested with padding described as {pad, count, then} (pad repeated count
// times, then the text), to keep this file small.
type Padded = { pad: string; count: number; then: string };
const LONG_OUTPUTS: Padded[] = [
  { pad: " ", count: 4079, then: "nexus-proxy 0.1.0" },
  { pad: " ", count: 4080, then: "nexus-proxy 0.1.0" },
  { pad: " ", count: 4078, then: cp(0x1f600) + "\nnexus-proxy 0.1.0" },
  { pad: cp(0x1f600), count: 2048, then: "\nnexus-proxy 0.1.0" },
];
const padded = (p: Padded) => p.pad.repeat(p.count) + p.then;
setupOut.parseVersionOutput = SETUP_SERVICES.flatMap((service) =>
  [...VERSION_OUTPUTS, ...Array.from({ length: 15 }, () => pick(["nexus-proxy ", "nexus-runtime ", ""]) + rstr(5))].map((stdout) => ({ stdout, service, result: parseVersionOutput(stdout, service) })),
);
setupOut.parseVersionOutputLong = SETUP_SERVICES.flatMap((service) => LONG_OUTPUTS.map((input) => ({ input, service, result: parseVersionOutput(padded(input), service) })));
const OLLAMA_VERSIONS: unknown[] = [
  { version: "0.12.3" }, { version: "0.12.3-rc1+build.5" }, { version: "" }, { version: "x".repeat(32) }, { version: "x".repeat(33) }, { version: 5 },
  { version: "1 2" }, { version: "é" }, {}, [], null, "0.1", { version: null }, { version: ["0.1"] },
];
setupOut.parseOllamaVersion = OLLAMA_VERSIONS.map((body) => ({ body, version: parseOllamaVersion(body) }));
const OLLAMA_TAG_BODIES: unknown[] = [
  {
    models: [
      { name: "llama3.2:1b", size: 1321098329 }, { name: "llama3.2:latest", size: 2019393189 }, { name: "bad name", size: 1 }, { name: "x", size: -1 },
      { name: "y", size: 1.5 }, { name: "z", size: "5" }, { name: "w" }, { name: "v", size: 2 ** 53 }, { name: "u", size: 2 ** 53 - 1 }, { name: "t", size: 1e21 },
      { name: "s", size: 0 }, { name: 5 }, null, "x", [], { name: "a".repeat(256) }, { name: "a".repeat(257) }, { name: "ns/model:tag@sha256-ab", size: 1e3 },
    ],
  },
  { models: "x" }, { models: null }, {}, [], null, "x", { models: [] },
];
setupOut.parseOllamaTags = OLLAMA_TAG_BODIES.map((body) => ({ body, models: parseOllamaTags(body) }));
// Lists longer than the cap are described ("sized": m0..m{n-1} with size i; "alternating": even entries ok{i}, odd
// entries an invalid name), and only the length and the first and last models are stored.
const manyBody = (kind: "sized" | "alternating", count: number) => ({
  models: Array.from({ length: count }, (_, i) => (kind === "sized" ? { name: `m${i}`, size: i } : i % 2 ? { name: "bad name" } : { name: `ok${i}` })),
});
setupOut.parseOllamaTagsMany = (
  [
    ["sized", 600],
    ["sized", 500],
    ["alternating", 1020],
    ["alternating", 1002],
  ] as const
).map(([kind, count]) => {
  const models = parseOllamaTags(manyBody(kind, count));
  return { kind, count, length: models.length, first: models[0] ?? null, last: models.at(-1) ?? null };
});
setupOut.downloadBytes = ["llama3.2:1b", "llama3.2", "llama3.2:latest", "llama3.2:1b:latest", "llama3.2:1b-instruct", "LLAMA3.2", "", ":latest", "constructor", "__proto__", "toString", "hasOwnProperty", "valueOf"].map(
  (model) => ({ model, bytes: downloadBytes(model) }),
);
setupOut.approxSize = [
  0, 1, 499, 500, 501, 999, 1000, 1500, 2500, 999_499, 999_500, 999_999, 1e6, 1_499_999, 1_500_000, 2_500_000, 999_999_999, 1e9, 1_049_999_999, 1.05e9,
  1_321_098_329, 2_019_393_189, 9.95e9, 99.95e9, 123_456_789_012, 2 ** 53, -5, 0.4,
].map((bytes) => ({ bytes, text: approxSize(bytes) }));
out.setup = setupOut;

const ENGINE_STATE_INPUTS: unknown[] = [
  null, "", "/home/me/.nexus-studio/nexus_state.db", "/x.DB", "/x.Sqlite3", "/x.sqlite4", "C:\\x\\y.sqlite", "C:/x/y.db", "c:x.db", "\\\\server\\x.db",
  "/a/../x.db", "/a/..x.db", "/a/x..db", "relative.db", "~/x.db", 5, true, {}, [], "/" + "x".repeat(1020) + ".db", "/" + "x".repeat(1021) + ".db",
  `/a${cp(0x202e)}.db`, `/a${cp(0xa0)}.db`, `/x.db${cp(0)}`, `/x.${cp(0x017f)}qlite`, "/x.db ", `/${cp(0x1f600).repeat(510)}.db`, `/${cp(0x1f600).repeat(511)}.db`,
];
out.engineStatePath = ENGINE_STATE_INPUTS.map((value) => ({ value, result: checkEngineStatePath(value) }));

const studioOut: Record<string, unknown> = {};
studioOut.constants = { maxBytes: MAX_STUDIO_SETTINGS_BYTES, keys: STUDIO_KEYS.map((r) => r.key), leftOut: OTHER_VARIANT_LEFT_OUT };
// Large texts are described (one character repeated) instead of written out, to keep this file small.
const STUDIO_TEXTS: ({ text: string } | { pad: string; count: number })[] = [
  { text: "{" }, { text: "" }, { text: "null" }, { text: "[]" }, { text: "5" }, { text: '"x"' }, { text: "{}" }, { text: '{"theme":"light","theme":"nord"}' },
  { text: '{"a":1}  ' }, { text: ' \n{"proxyUrl":"http://127.0.0.1:12000"}\n' }, { text: cp(0xfeff) + "{}" }, { text: '{"__proto__":{"theme":"light"},"theme":"nord"}' },
  { pad: "x", count: 128 * 1024 }, { pad: "x", count: 128 * 1024 - 10 }, { pad: "é", count: 64 * 1024 }, { pad: "é", count: 64 * 1024 - 5 },
];
const studioText = (t: { text: string } | { pad: string; count: number }) => ("text" in t ? t.text : `{"pad":"${t.pad.repeat(t.count)}"}`);
studioOut.parseStudioJson = STUDIO_TEXTS.map((t) => {
  const r = parseStudioJson(studioText(t));
  // The parsed value of a padded text is not stored either; the Rust test checks that it parses to an object.
  return { input: t, result: r.ok && "pad" in t ? { ok: true, padded: true } : r };
});
const STUDIO_DEFAULTS: Record<string, unknown> = {
  proxyUrl: "http://127.0.0.1:11435", runtimeUrl: "http://127.0.0.1:11436", ollamaUrl: "http://127.0.0.1:11434", modelsDir: "/home/me/nexus-engine/models",
  dbPath: "/home/me/.nexus-studio/nexus_state.db", ramBudgetMb: null, tokenBudget: 2048, airlockThreshold: 250, topKTools: 5, mockOllama: false, mockTools: false,
  fsRoot: null, allowWriteTools: false, telemetryPollMs: 15000, theme: "dark", accentColor: "cyan", uiScale: 100, compactMode: false, uiMode: "simple",
  layoutConfig: null, activePreset: "custom", activeModelMode: "native_nexus", activeQualityTier: "medium", workingMemoryMaxWords: 450,
  episodicRecallBudgetTokens: 256, systemInstructionsOverride: null, semanticCacheEnabled: true, semanticCacheThreshold: 0.9, readonlyCacheTtlMs: 300000,
  failureLoopGuard: true, strictSchemaValidation: true, requireFactProvenance: true, visionDedupEnabled: true, computeBackend: "auto", kvCacheDtype: "q8_0",
  numThreads: 4, contextTokens: 4096, batchSize: 128, gpuOffloadPct: 50, lookaheadHorizonK: 4, defaultTemp: 0.65, defaultTopK: 40, defaultTopP: 0.92,
  defaultMaxTokens: 512, defaultRepetitionPenalty: 1.1, speculativeDecoding: false, zeroSkippingEnabled: true, modelSizeBHint: 8,
  defaultQuantPolicy: "ternary-hybrid", defaultGroupSize: 128, fourthModeSliceB: 1.0, fourthModeConcurrencyM: 4, fourthModeCoreTrunkB: 0.5,
  fourthModeQuorumMode: "red_blue_verifier_judge", fourthModeSweepPolicy: "incremental_turns", updatedAt: null,
};
const PORT_VALUES: unknown[] = [
  "http://127.0.0.1:11435", "http://localhost:12000", "HTTP://[::1]:12001/", "http://127.0.0.1", "http://127.0.0.1:80", "http://127.0.0.1:99999",
  "https://127.0.0.1:12002", "http://192.168.1.5:12003", " http://localhost:12004 ", "http://127.0.0.1:11436", "http://127.0.0.1:11437", "http://127.0.0.1:11434",
  11435, null, "http://127.0.0.1:012005", `http://loca${cp(0x17f)}host:12006`, "http://127.0.0.1:12007/x", "x".repeat(2049),
];
const STUDIO_DIRS: unknown[] = ["/models", "/home/me/models/", "C:\\models", "C:/models/", "relative", "", 5, null, "/a/../b", `/m${cp(0x200b)}`];
const DB_PATHS: unknown[] = ["/home/me/.nexus-studio/nexus_state.db", "C:\\Users\\me\\.nexus-studio\\nexus_state.db", "/x/state.json", "", null, 5, "relative.db", "/a/../x.db"];
const THEME_VALUES: unknown[] = ["light", "dark", "midnight", "emerald", "nord", "contrast", "Dark", "system", "constructor", "__proto__", "toString", 5, null];
const TEXT_VALUES: unknown[] = [null, "", "   ", "Be brief.", "line one\nline two\r\n", "tab\tok", `bad${cp(0)}`, `rtl${cp(0x202e)}`, `nel${cp(0x85)}`, `zw${cp(0x200d)}`, "é".repeat(50), cp(0x1f600).repeat(3), 5];
function studioValue(rule: (typeof STUDIO_KEYS)[number]): unknown {
  if (chance(0.1)) return anyValue(1);
  switch (rule.kind) {
    case "port":
      return pick(PORT_VALUES);
    case "modelsDir":
      return pick(STUDIO_DIRS);
    case "dbPath":
      return pick(DB_PATHS);
    case "tuning": {
      const f = TUNING_FIELDS.find((x) => x.key === rule.tuning);
      if (!f) return null;
      if (f.kind === "int") return chance(0.7) ? f.min + int(f.max - f.min + 1) : pick([f.min - 1, f.max + 1, 1.5, "8", null, 1e21]);
      if (f.kind === "number") return pick([0.5, 0.9, 1, 0.73, 0.2, 1.1, "0.9", 1e-7]);
      if (f.kind === "bool") return chance(0.85) ? chance(0.5) : pick(["yes", 1, null]);
      if (f.kind === "text") return pick(TEXT_VALUES);
      return null;
    }
    case "mockOllama":
    case "compactMode":
      return chance(0.8) ? chance(0.5) : pick(["true", 0, null]);
    case "theme":
      return pick(THEME_VALUES);
    default:
      return anyValue(1);
  }
}
const studioObjects: Record<string, unknown>[] = [
  STUDIO_DEFAULTS,
  {},
  { ...STUDIO_DEFAULTS, runtimeUrl: "http://127.0.0.1:11437", theme: "light", compactMode: true, mockOllama: true, ollamaUrl: "http://localhost:11500" },
  // 16,383 characters but 16,385 UTF-16 code units: over the 16,384 limit only when counted the way JavaScript does.
  { systemInstructionsOverride: "x".repeat(16381) + cp(0x1f600).repeat(2) },
  { systemInstructionsOverride: cp(0x1f600).repeat(5), tokenBudget: 64, readonlyCacheTtlMs: 86_400_000, semanticCacheThreshold: 1 },
  { modelsDir: "C:\\Users\\me\\models\\", dbPath: "C:\\Users\\me\\.nexus-studio\\nexus_state.db" },
];
for (let i = 0; i < 40; i++) {
  const o: Record<string, unknown> = {};
  for (const rule of STUDIO_KEYS) if (chance(0.3)) o[rule.key] = studioValue(rule);
  for (let k = int(3); k > 0; k--) o[chance(0.3) ? String(int(5)) : rstr(2)] = anyValue(1);
  studioObjects.push(o);
}
// Each object goes through JSON first, so TypeScript maps exactly the document the Rust test reads. Objects and
// the settings they are applied to are stored once and referenced by index, to keep this file small.
const studioRaw = studioObjects.map((o) => JSON.parse(JSON.stringify(o)) as Record<string, unknown>);
const bases = validConfigs.slice(0, 30);
studioOut.bases = bases;
studioOut.objects = studioRaw;
studioOut.studioPaths = [false, true].flatMap((windows) => studioRaw.map((raw, object) => ({ object, windows, paths: studioPaths(raw, windows) })));
const PROBLEMS = ["That file is not a SQLite database.", "Other users can change that file.", "That file does not exist on this computer."];
// The resulting settings are stored as the SHA-256 of their canonical JSON (canonicalJson is itself parity-tested),
// next to the full preview lines; a mismatch is investigated by running both sides locally.
const digestResult = (r: ReturnType<typeof mapStudioSettings>) =>
  r.ok ? { ok: true, configDigest: sha256(canonicalJson(r.config)), items: r.items, engineState: r.engineState } : r;
const studioCases = studioRaw.map((_, object) => object).concat([0, 0, 2, 2, 5, 5]);
studioOut.mapStudioSettings = studioCases.map((object, i) => {
  // The first object (Studio's defaults) is also applied to this app's defaults (bases[0]).
  const base = i === 0 ? 0 : int(bases.length);
  const facts = { modelsDirIsFolder: chance(0.6), dbPathProblem: chance(0.6) ? null : pick(PROBLEMS) };
  const windows = object === 5 ? i % 2 === 1 : chance(0.3);
  return { object, base, facts, windows, result: digestResult(mapStudioSettings(studioRaw[object], bases[base], facts, windows)) };
});
const otherCases: unknown[] = [];
const explicitOther = JSON.stringify({ ...defaultConfig(), engineStatePath: "/x/state.db", setupDone: true, appearance: { theme: "light", density: "compact", reduceMotion: true } });
const OTHER_INPUTS: [{ text: string } | { pad: string; count: number }, string | null][] = [
  [{ text: explicitOther }, PROBLEMS[0]],
  [{ text: explicitOther }, null],
  [{ text: "{" }, null],
  [{ text: "[]" }, null],
  [{ text: '{"version":2}' }, null],
  [{ pad: "x", count: 70_000 }, null],
];
for (const [input, problem] of OTHER_INPUTS) otherCases.push({ input, base: 0, problem, result: digestResult(mapOtherVariant(studioText(input), bases[0], problem)) });
for (let i = 0; i < 25; i++) {
  const from = pick(validConfigs);
  const base = int(bases.length);
  const text = JSON.stringify(chance(0.2) ? { ...from, engineStatePath: pick(["/y/state.sqlite", "relative.db"]) } : from);
  const problem = chance(0.5) ? null : pick(PROBLEMS);
  otherCases.push({ input: { text }, base, problem, result: digestResult(mapOtherVariant(text, bases[base], problem)) });
}
studioOut.mapOtherVariant = otherCases;
out.studioImport = studioOut;

// `.p2pjoin` join-document validation: the Connections helper (`shared/p2p-join.ts`) and the Rust core
// (`core/src/p2p_join.rs`) must refuse and accept the same documents with the same codes, mirroring the
// node parser in crates/nexus-p2p-profile/src/node_core.rs (CWE-436).
const P2PJOIN_NOW = 1_800_000_100;
const GID = "fe812c12f3ab4ce6ac5db69ac352f906cb1b11ef";
const TOKEN = "tok-0123456789abcdefABCDEF-0123456789abcdef";
const joinValid = `{"version":1,"gateway_id":"${GID}","attach_url":"https://gw.example.net/attach","enrollment_token":"${TOKEN}","ca_sha256":null,"expires_at":${P2PJOIN_NOW + 3600}}`;
const joinInputs: unknown[] = [
  joinValid,
  joinValid.replace("https://gw.example.net", "wss://gw.example.net"),
  joinValid.replace('"ca_sha256":null', '"ca_sha256":"a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4a1b2c3d4"'),
  joinValid.replace('"ca_sha256":null', '"ca_sha256":""'),
  joinValid.replace("https://gw.example.net", "https://127.0.0.1:11435"),
  joinValid.replace("https://gw.example.net", "https://192.168.1.10"),
  joinValid.replace("https://gw.example.net", "https://169.254.1.1"),
  joinValid.replace("https://gw.example.net", "https://[::1]/attach"),
  joinValid.replace("https://gw.example.net", "http://gw.example.net"),
  joinValid.replace("https://gw.example.net", "https://user:pass@gw.example.net"),
  joinValid.replace("https://gw.example.net", "https://localhost:443"),
  "",
  "not json",
  `{"version":1,"gateway_id":"${GID}","gateway_id":"${GID}","attach_url":"https://gw.example.net/attach","enrollment_token":"${TOKEN}","expires_at":${P2PJOIN_NOW + 3600}}`,
  joinValid.replace('"version":1', '"version":2'),
  joinValid.replace('"version":1', '"version":1.0'),
  joinValid.replace('"version":1', '"version":"1"'),
  joinValid.replace(GID, GID.toUpperCase()),
  joinValid.replace(GID, GID.slice(0, 39)),
  joinValid.replace(TOKEN, "short"),
  joinValid.replace(TOKEN, "tok!".repeat(8)),
  joinValid.replace('"ca_sha256":null', '"ca_sha256":"abc"'),
  joinValid.replace(String(P2PJOIN_NOW + 3600), '"soon"'),
  joinValid.replace(String(P2PJOIN_NOW + 3600), String(P2PJOIN_NOW - 1)),
  joinValid.replace(String(P2PJOIN_NOW + 3600), String(P2PJOIN_NOW)),
  "x".repeat(8193),
];
out.p2pJoin = joinInputs.map((raw) => {
  const r = parseP2pJoin(raw as string, P2PJOIN_NOW, false);
  const result = r.ok
    ? { ok: true as const, doc: { version: r.doc.version, gateway_id: r.doc.gateway_id, attach_url: r.doc.attach_url, ca_sha256: r.doc.ca_sha256, expires_at: r.doc.expires_at, token_len: r.doc.enrollment_token.length }, display: describeP2pJoin(r.doc, P2PJOIN_NOW) }
    : { ok: false as const, code: r.code };
  return { raw, now: P2PJOIN_NOW, allow_loopback_dev: false, result };
});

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
// SECURITY: every frozen answer must have been matched to a generated input; a leftover means the cases changed.
for (const [name, used, total] of replayed) {
  if (used() !== total) throw new Error(`frozen-electron.json: only ${used()} of ${total} ${name} cases were replayed`);
}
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
