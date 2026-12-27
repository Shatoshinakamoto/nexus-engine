/**
 * File: claude-ui/src/shared/config.ts
 * Purpose: Default desktop configuration and a strict validator for `claude-desktop.json`. Used by the
 *          renderer (settings form), claude-electron's main process (load/save/import) and mirrored in Rust by
 *          `claude-rust/core/src/config.rs`.
 * Inputs: untrusted JSON (a file on disk, an import, or a renderer request).
 * Outputs: a fully populated, normalised DesktopConfig, or an error message naming the first bad key.
 * Security:
 *  - Allow-list validation of every key: type, range, length and format (CWE-20, ASVS V5.1).
 *  - Unknown keys are dropped, so an imported file cannot smuggle settings the app does not understand.
 *  - Binary names must be a bare program name or an absolute path without shell metacharacters; they are later
 *    run without a shell (CWE-78).
 *  - Service args are an array of bounded strings; no string is ever split or interpreted by a shell.
 *  - Secrets are not part of the schema (CWE-798); they live in the OS keychain.
 * Dependencies: none.
 */

import type { DesktopConfig, McpContain, McpServerConfig, ProxyTuning, ThemePref, ToolRisk } from "../bridge/types";
import { isHiddenOrControl } from "./setup";

export const CONFIG_VERSION = 1 as const;
/** Largest accepted config document (bytes of JSON). */
export const MAX_CONFIG_BYTES = 64 * 1024;

export function defaultConfig(): DesktopConfig {
  return {
    version: CONFIG_VERSION,
    services: {
      proxy: { enabled: true, autoStart: true, binary: "nexus-proxy", port: 11435, args: [] },
      runtime: { enabled: true, autoStart: false, binary: "nexus-runtime", port: 11436, args: [] },
      // The gateway is a Node.js program bundled with the app; `binary` is the Node.js 22.13+ that runs it
      // (claude-rust). claude-electron runs it with Electron's own Node and ignores `binary`.
      gateway: { enabled: false, autoStart: false, binary: "node", port: 11437, args: [] },
      ollama: { port: 11434 },
    },
    // Real replies by default (audit 2026-11-29, docs/qa/mock-audit-2026-11-29.md): a fresh install talks to the
    // local Ollama, and when Ollama is not running the chat says so instead of answering with canned demo text.
    // "Offline demo replies" stays an explicit opt-in switch in Settings and in the first-run wizard.
    mockUpstream: false,
    engineStatePath: null,
    setupDone: false,
    modelRoots: [],
    appearance: { theme: "system", density: "comfortable", reduceMotion: false },
    chat: { defaultModel: "", temperature: 0.7, showReceipts: true, keepHistory: true },
    // Both internet switches start off: the private choice is the default (plan section 5.5, CISA Secure by Design).
    privacy: { allowCatalogSearch: false, allowUpdateChecks: false, allowMatureModels: false },
    shortcuts: { quickAsk: null },
    mcp: { servers: [], allowedTools: [], toolPolicies: {} },
    tuning: {},
  };
}

export type ValidateResult = { ok: true; config: DesktopConfig } | { ok: false; error: string };

class ConfigError extends Error {}

function fail(key: string, why: string): never {
  throw new ConfigError(`${key}: ${why}`);
}

function isObj(v: unknown): v is Record<string, unknown> {
  return v !== null && typeof v === "object" && !Array.isArray(v);
}

function bool(v: unknown, key: string, fallback: boolean): boolean {
  if (v === undefined) return fallback;
  if (typeof v !== "boolean") fail(key, "must be true or false");
  return v;
}

function int(v: unknown, key: string, fallback: number, min: number, max: number): number {
  if (v === undefined) return fallback;
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) fail(key, `must be a whole number ${min}-${max}`);
  return v;
}

function num(v: unknown, key: string, fallback: number, min: number, max: number): number {
  if (v === undefined) return fallback;
  if (typeof v !== "number" || !Number.isFinite(v) || v < min || v > max) fail(key, `must be a number ${min}-${max}`);
  return v;
}

function oneOf<T extends string>(v: unknown, key: string, fallback: T, allowed: readonly T[]): T {
  if (v === undefined) return fallback;
  if (typeof v !== "string" || !(allowed as readonly string[]).includes(v)) fail(key, `must be one of ${allowed.join(", ")}`);
  return v as T;
}

function str(v: unknown, key: string, fallback: string, max: number, pattern?: RegExp): string {
  if (v === undefined) return fallback;
  if (typeof v !== "string" || v.length > max) fail(key, `must be text up to ${max} characters`);
  // SECURITY: control characters are rejected so values cannot forge log lines or terminal output (CWE-117).
  if (/[\u0000-\u001f\u007f]/.test(v)) fail(key, "must not contain control characters");
  if (pattern && v.length > 0 && !pattern.test(v)) fail(key, "has an invalid format");
  return v;
}

/**
 * A program to launch: a bare name looked up on PATH (`nexus-proxy`) or an absolute path.
 * SECURITY: no shell metacharacters, no relative paths with `..` (CWE-78, CWE-22).
 */
export const BINARY_PATTERN = /^(?:[A-Za-z0-9._-]{1,64}|(?:\/|[A-Za-z]:[\\/])[^\0"'`$;&|<>*?\r\n]{1,1024})$/;

function binary(v: unknown, key: string, fallback: string): string {
  const value = str(v, key, fallback, 1024);
  if (!BINARY_PATTERN.test(value) || /(^|[\\/])\.\.([\\/]|$)/.test(value)) {
    fail(key, "must be a program name or an absolute path");
  }
  return value;
}

function args(v: unknown, key: string): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > 32) fail(key, "must be a list of at most 32 arguments");
  return v.map((a, i) => str(a, `${key}[${i}]`, "", 512));
}

function modelRoots(v: unknown): string[] {
  if (v === undefined) return [];
  if (!Array.isArray(v) || v.length > 16) fail("modelRoots", "must be a list of at most 16 folders");
  const seen = new Set<string>();
  for (const [i, raw] of v.entries()) {
    const p = str(raw, `modelRoots[${i}]`, "", 1024).trim();
    if (p.length === 0) continue;
    // SECURITY: absolute paths only (or ~/ for home), so roots cannot be relative to an unexpected cwd (CWE-22).
    if (!/^(?:\/|~\/|~$|[A-Za-z]:[\\/])/.test(p)) fail(`modelRoots[${i}]`, "must be an absolute folder path");
    seen.add(p);
  }
  return [...seen];
}

/** File name endings accepted for an engine state file (SQLite databases). */
export const ENGINE_STATE_EXTENSIONS = [".db", ".sqlite", ".sqlite3"] as const;

/**
 * The proxy's engine state file when the person keeps the one NEXUS Studio used (plan section 5.6), or null for
 * the app's own `<data folder>/services/nexus_state.db`. An empty value means null.
 * SECURITY: an absolute path to a SQLite file name, without `..` and without control, bidirectional or zero-width
 * characters (CWE-22, CWE-73 external control of file name, CWE-451). The shells also check, before every proxy
 * start, that it is a SQLite database of the person's that other users cannot change (plan section 5.6).
 */
function engineStatePath(v: unknown): string | null {
  if (v === undefined || v === null || v === "") return null;
  if (typeof v !== "string" || v.length > 1024) fail("engineStatePath", "must be text up to 1024 characters");
  for (const ch of v) if (isHiddenOrControl(ch.codePointAt(0) ?? 0)) fail("engineStatePath", "must not contain control or invisible characters");
  if (!/^(?:\/|[A-Za-z]:[\\/])/.test(v) || /(^|[\\/])\.\.([\\/]|$)/.test(v)) fail("engineStatePath", "must be an absolute file path");
  // ASCII-only lower case, so no other script's letter can stand in for one of the endings.
  const lower = v.replace(/[A-Z]+/g, (m) => m.toLowerCase());
  if (!ENGINE_STATE_EXTENSIONS.some((ext) => lower.endsWith(ext))) fail("engineStatePath", "must end in .db, .sqlite or .sqlite3");
  return v;
}

/**
 * The folder for model downloads, imports and the runtime's library (PC finding 2026-12-13: downloads can go to
 * another drive), or null for `~/.cache/nexus/models`. An empty value means null. Left out of the saved settings
 * when null, so earlier settings keep their exact form.
 * SECURITY: an absolute folder path without `..` segments and without control, bidirectional or zero-width
 * characters (CWE-22, CWE-73, CWE-451). Choosing one is confirmed in the native settings dialog (NIST CM-5).
 */
function modelLibraryDir(v: unknown): string | null {
  if (v === undefined || v === null || v === "") return null;
  if (typeof v !== "string" || v.length > 1024) fail("modelLibraryDir", "must be text up to 1024 characters");
  for (const ch of v) if (isHiddenOrControl(ch.codePointAt(0) ?? 0)) fail("modelLibraryDir", "must not contain control or invisible characters");
  if (!/^(?:\/|[A-Za-z]:[\\/])/.test(v) || /(^|[\\/])\.\.([\\/]|$)/.test(v)) fail("modelLibraryDir", "must be an absolute folder path");
  return v;
}

/**
 * Checks an engine state path without throwing: for Studio's `dbPath` and the Settings field.
 * @returns the cleaned value (null for empty), or the reason it is refused.
 */
export function checkEngineStatePath(v: unknown): { ok: true; path: string | null } | { ok: false; error: string } {
  try {
    return { ok: true, path: engineStatePath(v) };
  } catch (error) {
    if (error instanceof ConfigError) return { ok: false, error: error.message };
    throw error;
  }
}

/**
 * Checks a model library folder without throwing: for the Settings field.
 * @returns the cleaned value (null for empty), or the reason it is refused.
 */
export function checkModelLibraryDir(v: unknown): { ok: true; path: string | null } | { ok: false; error: string } {
  try {
    return { ok: true, path: modelLibraryDir(v) };
  } catch (error) {
    if (error instanceof ConfigError) return { ok: false, error: error.message };
    throw error;
  }
}

/**
 * NTI-137: checks the optional Hugging Face mirror URL with the same rules as `HF_ENDPOINT`.
 * Empty or null means use `huggingface.co`.
 */
function hfMirror(v: unknown): string | null {
  if (v === undefined || v === null) return null;
  if (typeof v !== "string" || v.length > 1024) fail("hfMirror", "must be text up to 1024 characters");
  const trimmed = v.trim();
  if (trimmed === "") return null;
  for (const ch of trimmed) if (isHiddenOrControl(ch.codePointAt(0) ?? 0)) fail("hfMirror", "must not contain control or invisible characters");
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    fail("hfMirror", "must be a valid https:// URL");
  }
  if (url.protocol !== "https:") fail("hfMirror", "must use https://");
  if (url.username || url.password || url.search || url.hash) fail("hfMirror", "must not contain credentials, query parameters, or fragments");
  const host = url.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".local") || host.endsWith(".internal")) fail("hfMirror", "must be a public host");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(host) || host.startsWith("[")) fail("hfMirror", "must be a domain name, not an IP address");
  if (host === "huggingface.co" || host.endsWith(".huggingface.co")) fail("hfMirror", "is already huggingface.co; leave empty for the default");
  if (host === "lmstudio.ai" || host.endsWith(".lmstudio.ai")) fail("hfMirror", "LM Studio's proxy is not allowed");
  return url.toString().replace(/\/+$/, "");
}

export function checkHfMirror(v: unknown): { ok: true; url: string | null } | { ok: false; error: string } {
  try {
    return { ok: true, url: hfMirror(v) };
  } catch (error) {
    if (error instanceof ConfigError) return { ok: false, error: error.message };
    throw error;
  }
}

/** Accelerator syntax accepted for the optional global shortcut (e.g. "CommandOrControl+Shift+Space"). */
const SHORTCUT_PATTERN = /^(?:(?:CommandOrControl|CmdOrCtrl|Control|Ctrl|Alt|Option|Shift|Super|Meta)\+){1,3}[A-Za-z0-9]$|^(?:(?:CommandOrControl|CmdOrCtrl|Control|Ctrl|Alt|Option|Shift|Super|Meta)\+){1,3}(?:Space|F[1-9]|F1[0-2])$/;

/**
 * Flags NEXUS Desktop sets itself when it starts a service (see launch.ts). User-supplied args may not repeat them.
 * SECURITY: this keeps every service bound to 127.0.0.1 with the app's own port, database and models folder, so a
 * settings change or an imported file cannot expose a service on the network (NIST SC-7, CWE-15).
 */
export const RESERVED_FLAGS: Readonly<Record<"proxy" | "runtime" | "gateway", readonly string[]>> = {
  proxy: ["--host", "--port", "--db-path", "--ollama-url", "--runtime-url", "--mock-ollama"],
  runtime: ["--host", "--port", "--models-dir"],
  gateway: [],
};

function service(v: unknown, key: string, d: DesktopConfig["services"]["proxy"], name: keyof typeof RESERVED_FLAGS) {
  if (v === undefined) return { ...d, args: [...d.args] };
  if (!isObj(v)) fail(key, "must be an object");
  const list = args(v.args, `${key}.args`);
  for (const a of list) {
    const flag = a.split("=", 1)[0];
    if (RESERVED_FLAGS[name].includes(flag)) fail(`${key}.args`, `${flag} is set by NEXUS Desktop itself`);
  }
  return {
    enabled: bool(v.enabled, `${key}.enabled`, d.enabled),
    autoStart: bool(v.autoStart, `${key}.autoStart`, d.autoStart),
    binary: binary(v.binary, `${key}.binary`, d.binary),
    // SECURITY: unprivileged ports only, so the app never needs root to start a service (STIG: least privilege).
    port: int(v.port, `${key}.port`, d.port, 1024, 65535),
    args: list,
  };
}

/** Environment variable names that hold credentials; their values must be keychain references. */
export const SECRET_ENV_NAME = /(token|secret|password|passwd|api[_-]?key|auth|credential|private[_-]?key)/i;
/** `${secret:NAME}` reference to a keychain entry. */
export const SECRET_REF = /^\$\{secret:([A-Za-z0-9_.-]{1,64})\}$/;
const SERVER_NAME = /^[a-zA-Z0-9_-]{1,64}$/;
const TOOL_ID = /^[a-zA-Z0-9_-]{1,64}:[a-zA-Z0-9_.:-]{1,128}$/;

const CONTAIN_KEYS = ["with", "image", "network", "folders", "runtime", "memory_mb", "cpus"];
const CONTAIN_RUNTIMES = ["runsc", "kata", "kata-runtime", "io.containerd.kata.v2", "krun"];
// SECURITY: an image name can never start with a dash and be read as a flag of the container program (CWE-88).
const CONTAIN_IMAGE = /^[a-z0-9][a-z0-9._:/-]{0,199}(?::[A-Za-z0-9_][A-Za-z0-9._-]{0,127})?(?:@sha256:[0-9a-f]{64})?$/;

/**
 * Checks how a local tool server is contained. The same rules as `parseContainment` in packages/mcp-gateway, which
 * enforces them; the folders themselves are judged there, on the disk, at every start.
 * SECURITY: an unknown key or value is refused, so a typing mistake never means "less contained" (CWE-636). Settings
 * equal to the strict default are left out, so equal settings always have the same form and digest.
 */
function mcpContain(v: unknown, key: string): McpContain {
  if (!isObj(v)) fail(key, "must be an object");
  if (Object.keys(v).some((k) => !CONTAIN_KEYS.includes(k))) fail(key, "has an unknown setting");
  if (v.with !== "docker" && v.with !== "podman" && v.with !== "bubblewrap") fail(`${key}.with`, "must be docker, podman or bubblewrap");
  const engine = v.with !== "bubblewrap";
  const out: McpContain = { with: v.with as McpContain["with"] };
  if (engine) {
    if (typeof v.image !== "string" || !CONTAIN_IMAGE.test(v.image)) fail(`${key}.image`, "must name a container image");
    out.image = v.image as string;
  } else if (["image", "runtime", "memory_mb", "cpus"].some((k) => v[k] !== undefined)) {
    fail(key, "image, runtime, memory and processors are only for docker and podman");
  }
  if (v.network !== undefined && typeof v.network !== "boolean") fail(`${key}.network`, "must be true or false");
  if (v.network === true) out.network = true;
  if (v.folders !== undefined) {
    if (!Array.isArray(v.folders) || v.folders.length > 8) fail(`${key}.folders`, "must be a list of at most 8 folders");
    const folders = (v.folders as unknown[]).map((f, i) => {
      const k = `${key}.folders[${i}]`;
      if (!isObj(f) || Object.keys(f).some((n) => n !== "path" && n !== "write")) fail(k, "must be {path, write}");
      const path = str(f.path, `${k}.path`, "", 1024);
      if (!/^(?:\/|[A-Za-z]:[\\/])/.test(path) || /[,"'\0\r\n]/.test(path) || [...path].some((ch) => isHiddenOrControl(ch.codePointAt(0) ?? 0))) fail(`${k}.path`, "must be a whole path without quotes or commas");
      if (f.write !== undefined && typeof f.write !== "boolean") fail(`${k}.write`, "must be true or false");
      return f.write === true ? { path, write: true as const } : { path };
    });
    if (folders.length > 0) out.folders = folders;
  }
  if (v.runtime !== undefined) {
    if (typeof v.runtime !== "string" || !CONTAIN_RUNTIMES.includes(v.runtime)) fail(`${key}.runtime`, `must be one of ${CONTAIN_RUNTIMES.join(", ")}`);
    out.runtime = v.runtime as McpContain["runtime"];
  }
  if (v.memory_mb !== undefined) {
    if (!Number.isInteger(v.memory_mb) || (v.memory_mb as number) < 64 || (v.memory_mb as number) > 65536) fail(`${key}.memory_mb`, "must be a whole number from 64 to 65536");
    out.memory_mb = v.memory_mb as number;
  }
  if (v.cpus !== undefined) {
    if (!Number.isInteger(v.cpus) || (v.cpus as number) < 1 || (v.cpus as number) > 64) fail(`${key}.cpus`, "must be a whole number from 1 to 64");
    out.cpus = v.cpus as number;
  }
  return out;
}

function mcpServer(v: unknown, key: string): McpServerConfig {
  if (!isObj(v)) fail(key, "must be an object");
  const name = str(v.name, `${key}.name`, "", 64);
  if (!SERVER_NAME.test(name)) fail(`${key}.name`, "must use letters, digits, underscore or hyphen");
  if (v.type === "stdio") {
    const command = str(v.command, `${key}.command`, "", 2048);
    if (command.trim().length === 0) fail(`${key}.command`, "is required");
    const env: Record<string, string> = {};
    if (v.env !== undefined) {
      if (!isObj(v.env) || Object.keys(v.env).length > 64) fail(`${key}.env`, "must map at most 64 names to text");
      for (const [envName, envValue] of Object.entries(v.env)) {
        if (!/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(envName)) fail(`${key}.env`, `invalid variable name ${envName.slice(0, 32)}`);
        const value = str(envValue, `${key}.env.${envName}`, "", 4096);
        // SECURITY: credentials must be keychain references, never plain text in the config file (CWE-798, CWE-312).
        if (SECRET_ENV_NAME.test(envName) && !SECRET_REF.test(value)) {
          fail(`${key}.env.${envName}`, "looks like a credential; store it in Settings > Keys and use ${secret:NAME}");
        }
        env[envName] = value;
      }
    }
    const server = { name, type: "stdio" as const, command, args: args(v.args, `${key}.args`), env };
    return v.contain === undefined ? server : { ...server, contain: mcpContain(v.contain, `${key}.contain`) };
  }
  if (v.type === "sse") {
    const url = str(v.url, `${key}.url`, "", 4096);
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      fail(`${key}.url`, "must be a valid URL");
    }
    // SECURITY: no embedded credentials and HTTP(S) only (CWE-522); the gateway re-checks loopback (CWE-918).
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password) {
      fail(`${key}.url`, "must be http(s) without user name or password");
    }
    return { name, type: "sse", url };
  }
  return fail(`${key}.type`, "must be stdio or sse");
}

function mcp(v: unknown): DesktopConfig["mcp"] {
  if (v === undefined) return { servers: [], allowedTools: [], toolPolicies: {} };
  if (!isObj(v)) fail("mcp", "must be an object");
  const rawServers = v.servers === undefined ? [] : v.servers;
  if (!Array.isArray(rawServers) || rawServers.length > 32) fail("mcp.servers", "must be a list of at most 32 servers");
  const servers = rawServers.map((s, i) => mcpServer(s, `mcp.servers[${i}]`));
  const names = new Set(servers.map((s) => s.name.toLowerCase()));
  if (names.size !== servers.length) fail("mcp.servers", "server names must be unique");
  const rawTools = v.allowedTools === undefined ? [] : v.allowedTools;
  if (!Array.isArray(rawTools) || rawTools.length > 512) fail("mcp.allowedTools", "must be a list of at most 512 tools");
  const allowedTools = rawTools.map((t, i) => {
    const id = str(t, `mcp.allowedTools[${i}]`, "", 193);
    if (!TOOL_ID.test(id)) fail(`mcp.allowedTools[${i}]`, "must be server:tool");
    if (!names.has(id.slice(0, id.indexOf(":")).toLowerCase())) fail(`mcp.allowedTools[${i}]`, "names a server that is not configured");
    return id;
  });
  if (new Set(allowedTools.map((t) => t.toLowerCase())).size !== allowedTools.length) fail("mcp.allowedTools", "must be unique");
  const rawPolicies = v.toolPolicies === undefined ? {} : v.toolPolicies;
  if (!isObj(rawPolicies)) fail("mcp.toolPolicies", "must be an object");
  const toolPolicies: Record<string, ToolRisk> = {};
  for (const tool of allowedTools) {
    // SECURITY: every allowed tool needs an explicit risk level; missing ones default to the strictest (fail closed).
    toolPolicies[tool] = oneOf<ToolRisk>(rawPolicies[tool], `mcp.toolPolicies.${tool}`, "destructive", ["readonly", "write", "destructive"]);
  }
  // NTI-86: tools the person approves call by call in NEXUS Desktop. Names that are no longer allowed are dropped,
  // not refused, so removing a server or tool never makes the saved settings invalid (a dropped name could not run
  // anyway). Kept in allowedTools order, so equal settings always serialise the same way; an empty list is left out
  // (settings saved before NTI-86 keep their exact form and digest).
  const rawApproval = v.approvalTools === undefined ? [] : v.approvalTools;
  if (!Array.isArray(rawApproval) || rawApproval.length > 512) fail("mcp.approvalTools", "must be a list of at most 512 tools");
  const wanted = new Set(rawApproval.map((t, i) => str(t, `mcp.approvalTools[${i}]`, "", 193).toLowerCase()));
  // SECURITY: upper and lower case do not matter, or `FS:RM` for the allowed `fs:rm` would leave that tool without its
  // hold (CWE-178). Allowed names differ in more than case (checked above), so one entry still means one tool; there
  // are no patterns (CWE-20). The allowed list's own spelling is what goes to the gateway.
  const approvalTools = allowedTools.filter((t) => wanted.has(t.toLowerCase()));
  return approvalTools.length > 0 ? { servers, allowedTools, toolPolicies, approvalTools } : { servers, allowedTools, toolPolicies };
}

/**
 * One live proxy tuning key: how the Settings view renders it and the range the proxy enforces. `unused`: the proxy
 * accepts and reports the key but nothing reads it, so Settings leaves it out.
 */
export type TuningField =
  | { key: keyof ProxyTuning; label: string; hint: string; kind: "int" | "number"; min: number; max: number; step?: number; unused?: true }
  | { key: keyof ProxyTuning; label: string; hint: string; kind: "bool" }
  | { key: keyof ProxyTuning; label: string; hint: string; kind: "enum"; options: readonly string[]; experimental?: readonly string[] }
  | { key: keyof ProxyTuning; label: string; hint: string; kind: "text"; max: number };

/**
 * Settings registry for the proxy's live tuning (plan P21, P49). Ranges are copied from
 * `crates/nexus-proxy/src/routes/state.rs` (`config_post_handler`) so a value that passes here also passes there.
 */
export const TUNING_FIELDS: readonly TuningField[] = [
  { key: "token_budget", label: "Prompt token budget", hint: "How many tokens the packed prompt may use. Proxy default 2,048.", kind: "int", min: 64, max: 32768 },
  { key: "airlock_threshold", label: "Airlock threshold (tokens)", hint: "Tool output larger than this is stored in the Airlock and replaced by a short bookmark. Default 250.", kind: "int", min: 50, max: 8192 },
  { key: "top_k_tools", label: "Tools offered per prompt", hint: "How many routed ToolCards the model sees. Default 5.", kind: "int", min: 1, max: 50 },
  { key: "working_memory_max_words", label: "Working memory (words)", hint: "Recent conversation kept verbatim in the prompt. Default 650.", kind: "int", min: 100, max: 4096 },
  { key: "episodic_recall_budget_tokens", label: "Memory recall budget (tokens)", hint: "Space for recalled memories in each prompt. Default 256.", kind: "int", min: 32, max: 8192 },
  { key: "semantic_cache_enabled", label: "Reuse read-only answers", hint: "Answers a read-only tool call from memory when the same session already made exactly the same call.", kind: "bool" },
  { key: "semantic_cache_threshold", label: "Similarity for reused answers", hint: "Has no effect: only exact repeats share an answer. Kept so that older settings files load.", kind: "number", min: 0.5, max: 1, step: 0.01, unused: true },
  { key: "readonly_cache_ttl_ms", label: "Lifetime of reused answers (ms)", hint: "How long a read-only answer may be reused; 0 switches it off, at most 24 hours. Default 60,000.", kind: "int", min: 0, max: 86_400_000 },
  { key: "failure_loop_guard", label: "Failure loop guard", hint: "Stops the model repeating a tool call that already failed with the same arguments.", kind: "bool" },
  { key: "strict_schema_validation", label: "Strict schema validation", hint: "Rejects tool arguments that do not match the tool's JSON Schema.", kind: "bool" },
  { key: "require_fact_provenance", label: "Require fact provenance", hint: "Only keeps extracted facts that point back to the output they came from.", kind: "bool" },
  { key: "vision_dedup_enabled", label: "Image de-duplication", hint: "Sends an image that is in one request several times only once. The model still gets every image with each question.", kind: "bool" },
  { key: "active_model_mode", label: "Model mode", hint: "Standard proxy is the tested path; the other modes depend on the experimental runtime.", kind: "enum", options: ["standard_proxy", "native_nexus", "mamba_hybrid", "fourth_mode"], experimental: ["native_nexus", "mamba_hybrid", "fourth_mode"] },
  { key: "quality_tier", label: "Quality tier", hint: "Preset for budgets and thresholds.", kind: "enum", options: ["low", "medium", "high", "ultra", "custom"] },
  { key: "system_instructions_override", label: "System instructions override", hint: "Replaces the engine's system instructions. Leave empty to keep the default. At most 16,384 characters.", kind: "text", max: 16384 },
];

/**
 * Validates the optional `tuning` section with the proxy's own ranges.
 * SECURITY: unknown keys are dropped and every value is range-checked, so nothing unexpected is ever forwarded to
 * `POST /nexus/config` by the shell (CWE-20).
 */
function tuning(v: unknown): Partial<ProxyTuning> {
  if (v === undefined) return {};
  if (!isObj(v)) fail("tuning", "must be an object");
  const out: Record<string, unknown> = {};
  for (const f of TUNING_FIELDS) {
    const raw = v[f.key];
    if (raw === undefined) continue;
    const key = `tuning.${f.key}`;
    if (f.kind === "int") out[f.key] = int(raw, key, 0, f.min, f.max);
    else if (f.kind === "number") out[f.key] = num(raw, key, 0, f.min, f.max);
    else if (f.kind === "bool") out[f.key] = bool(raw, key, false);
    else if (f.kind === "enum") out[f.key] = oneOf(raw, key, f.options[0], f.options);
    else {
      if (raw === null) out[f.key] = null;
      else {
        if (typeof raw !== "string" || raw.length > f.max) fail(key, `must be text up to ${f.max} characters`);
        // SECURITY: NUL and other C0 controls except tab/newline are refused (CWE-117); instructions may span lines.
        if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(raw)) fail(key, "must not contain control characters");
        out[f.key] = raw.trim().length === 0 ? null : raw;
      }
    }
  }
  return out as Partial<ProxyTuning>;
}

/**
 * Validates and normalises an untrusted configuration value.
 * @param input parsed JSON (any shape).
 * @returns `{ ok: true, config }` with every key populated, or `{ ok: false, error }`.
 */
export function validateConfig(input: unknown): ValidateResult {
  const d = defaultConfig();
  try {
    if (!isObj(input)) fail("config", "must be a JSON object");
    if (input.version !== undefined && input.version !== CONFIG_VERSION) fail("version", `must be ${CONFIG_VERSION}`);
    const s = input.services === undefined ? {} : input.services;
    if (!isObj(s)) fail("services", "must be an object");
    const ollama = s.ollama === undefined ? {} : s.ollama;
    if (!isObj(ollama)) fail("services.ollama", "must be an object");
    const services = {
      proxy: service(s.proxy, "services.proxy", d.services.proxy, "proxy"),
      runtime: service(s.runtime, "services.runtime", d.services.runtime, "runtime"),
      gateway: service(s.gateway, "services.gateway", d.services.gateway, "gateway"),
      ollama: { port: int(ollama.port, "services.ollama.port", d.services.ollama.port, 1024, 65535) },
    };
    const ports = [services.proxy.port, services.runtime.port, services.gateway.port, services.ollama.port];
    if (new Set(ports).size !== ports.length) fail("services", "each service needs its own port");

    const a = input.appearance === undefined ? {} : input.appearance;
    if (!isObj(a)) fail("appearance", "must be an object");
    const c = input.chat === undefined ? {} : input.chat;
    if (!isObj(c)) fail("chat", "must be an object");
    const p = input.privacy === undefined ? {} : input.privacy;
    if (!isObj(p)) fail("privacy", "must be an object");
    const k = input.shortcuts === undefined ? {} : input.shortcuts;
    if (!isObj(k)) fail("shortcuts", "must be an object");

    let quickAsk: string | null = null;
    if (k.quickAsk !== undefined && k.quickAsk !== null) {
      quickAsk = str(k.quickAsk, "shortcuts.quickAsk", "", 64);
      if (!SHORTCUT_PATTERN.test(quickAsk)) fail("shortcuts.quickAsk", "must look like CommandOrControl+Shift+Space");
    }

    const config: DesktopConfig = {
      version: CONFIG_VERSION,
      services,
      mockUpstream: bool(input.mockUpstream, "mockUpstream", d.mockUpstream),
      engineStatePath: engineStatePath(input.engineStatePath),
      setupDone: bool(input.setupDone, "setupDone", d.setupDone),
      modelRoots: modelRoots(input.modelRoots),
      appearance: {
        theme: oneOf<ThemePref>(a.theme, "appearance.theme", d.appearance.theme, ["system", "light", "dark"]),
        density: oneOf(a.density, "appearance.density", d.appearance.density, ["comfortable", "compact"] as const),
        reduceMotion: bool(a.reduceMotion, "appearance.reduceMotion", d.appearance.reduceMotion),
      },
      chat: {
        defaultModel: str(c.defaultModel, "chat.defaultModel", d.chat.defaultModel, 256, /^[A-Za-z0-9._:/@-]+$/),
        temperature: num(c.temperature, "chat.temperature", d.chat.temperature, 0, 2),
        showReceipts: bool(c.showReceipts, "chat.showReceipts", d.chat.showReceipts),
        keepHistory: bool(c.keepHistory, "chat.keepHistory", d.chat.keepHistory),
      },
      privacy: {
        allowCatalogSearch: bool(p.allowCatalogSearch, "privacy.allowCatalogSearch", d.privacy.allowCatalogSearch),
        allowUpdateChecks: bool(p.allowUpdateChecks, "privacy.allowUpdateChecks", d.privacy.allowUpdateChecks),
        // D10 (restated 2026-12-13): mature (18+) models in Discover are a switchable default, off until turned on.
        allowMatureModels: bool(p.allowMatureModels, "privacy.allowMatureModels", d.privacy.allowMatureModels),
      },
      shortcuts: { quickAsk },
      mcp: mcp(input.mcp),
      tuning: tuning(input.tuning),
    };
    const libraryDir = modelLibraryDir(input.modelLibraryDir);
    if (libraryDir !== null) config.modelLibraryDir = libraryDir;
    const mirror = hfMirror(input.hfMirror);
    if (mirror !== null) config.hfMirror = mirror;
    if (bool(input.hfMirrorTrustHashes, "hfMirrorTrustHashes", false)) config.hfMirrorTrustHashes = true;
    return { ok: true, config };
  } catch (error) {
    if (error instanceof ConfigError) return { ok: false, error: error.message };
    throw error;
  }
}

/**
 * Parses and validates a JSON document with a size cap.
 * SECURITY: the byte cap runs before JSON.parse so a huge import cannot exhaust memory (CWE-400).
 */
export function parseConfigJson(json: string): ValidateResult {
  if (typeof json !== "string") return { ok: false, error: "config: must be text" };
  if (new TextEncoder().encode(json).length > MAX_CONFIG_BYTES) return { ok: false, error: "config: file is larger than 64 KiB" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(json);
  } catch {
    return { ok: false, error: "config: not valid JSON" };
  }
  return validateConfig(parsed);
}
