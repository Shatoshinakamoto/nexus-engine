/**
 * File: claude-electron/test/catalog-diagnostics-logs.test.ts
 * Purpose: Unit tests for catalog search (./src/main/catalog-search.ts), the diagnostics bundle
 *          (./src/main/diagnostics.ts) and service log handling (./src/main/service-logs.ts).
 * Inputs: hostile catalog answers (huge, broken, slow, with unsafe ids), configs with MCP secrets and custom system
 *         instructions, log lines with terminal escapes, tokens, emails, home folders and private addresses.
 * Security: checks the privacy switch and fixed request options of the only internet call the app makes (CWE-918,
 *           CWE-601, CWE-200), the size and time caps (CWE-400), that diagnostics are allow-listed and redacted
 *           (CWE-200, CWE-532, NIST AU-9), and that logs cannot be spoofed, flood memory or leak secrets (CWE-117,
 *           CWE-150, CWE-400, CWE-532, CWE-276).
 * Dependencies: node:test, node:assert, node:fs; test/support/fakes.ts.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, readFileSync, statSync, symlinkSync, utimesSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { DesktopConfig, LogEntry, ServiceStatus } from "../../claude-ui/src/bridge/types.ts";
import { defaultConfig } from "../../claude-ui/src/shared/config.ts";
import { readCapped, searchCatalog, type Fetcher } from "../src/main/catalog-search.ts";
import { buildDiagnostics, configForDiagnostics, writeDiagnostics, type DiagnosticsInput } from "../src/main/diagnostics.ts";
import { DIAGNOSTICS_LOG_LINES, LOG_FILE_ROTATE_BYTES, MAX_DIAGNOSTICS_BYTES, MAX_LOG_LINE_CHARS } from "../src/main/limits.ts";
import { cleanLogLine, LineSplitter, LogFiles, LogRing, RateGate } from "../src/main/service-logs.ts";
import { tempDir } from "./support/fakes.ts";

const POSIX = process.platform !== "win32";

async function waitFor(check: () => boolean, ms = 5000, what = "condition"): Promise<void> {
  const end = Date.now() + ms;
  while (!check()) {
    if (Date.now() > end) assert.fail(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 10));
  }
}

// ---------------------------------------------------------------------------------------------------------------
// Catalog search
// ---------------------------------------------------------------------------------------------------------------

/** A fetcher that records each call and answers with `answer`. */
function recordingFetcher(answer: (url: string, init: Parameters<Fetcher>[1]) => Promise<Response> | Response) {
  const calls: { url: string; init: Parameters<Fetcher>[1] }[] = [];
  const fetcher: Fetcher = async (url, init) => {
    calls.push({ url, init });
    return answer(url, init);
  };
  return { calls, fetcher };
}

const HF_ROWS = [
  { id: "Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", downloads: 1234, pipeline_tag: "text-generation", tags: ["gguf", "code", 5], lastModified: "2026-10-01T00:00:00.000Z" },
  { id: "javascript:alert(1)//x" },
  { id: "evil/../../etc" },
  { modelId: "bartowski/Llama-3.2-3B-Instruct-GGUF", downloads: -5 },
  "not an object",
];

test("catalog search is refused while the privacy switch is off, and nothing is sent", async () => {
  const f = recordingFetcher(() => new Response("[]"));
  const r = await searchCatalog("huggingface", "llama", { allowed: () => false, fetcher: f.fetcher });
  assert.deepEqual(r, { ok: false, items: [], error: "Catalog search is turned off in Settings › Privacy." });
  assert.equal(f.calls.length, 0);
});

test("a search goes to the fixed host with no credentials, no redirects, a generic user agent and an encoded query", async () => {
  const f = recordingFetcher(() => new Response(JSON.stringify(HF_ROWS), { status: 200, headers: { "content-type": "application/json" } }));
  const r = await searchCatalog("huggingface", "  coder & more#frag?x=1  ", { allowed: () => true, fetcher: f.fetcher });
  assert.equal(f.calls.length, 1);
  const url = new URL(f.calls[0].url);
  assert.equal(url.origin, "https://huggingface.co");
  assert.equal(url.pathname, "/api/models");
  assert.equal(url.searchParams.get("search"), "coder & more#frag?x=1", "the query stays one parameter");
  assert.equal(url.hash, "");
  assert.equal(f.calls[0].init.redirect, "error");
  assert.equal(f.calls[0].init.credentials, "omit");
  assert.deepEqual(f.calls[0].init.headers, { accept: "application/json", "user-agent": "NEXUS-Desktop" });
  assert.ok(f.calls[0].init.signal instanceof AbortSignal);
  assert.equal(r.ok, true);
  assert.deepEqual(
    r.items.map((i) => [i.id, i.url, i.downloads]),
    [
      ["Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", "https://huggingface.co/Qwen/Qwen2.5-Coder-7B-Instruct-GGUF", 1234],
      ["bartowski/Llama-3.2-3B-Instruct-GGUF", "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF", null],
    ],
    "unsafe ids are dropped and links are rebuilt from validated ids",
  );
  assert.equal(r.items[0].description, "text-generation · gguf · code");
});

test("catalog input checks: unknown source, Ollama (no search API), and query type and length", async () => {
  const f = recordingFetcher(() => new Response("[]"));
  const deps = { allowed: () => true, fetcher: f.fetcher };
  assert.equal((await searchCatalog("https://evil.example", "x", deps)).error, "Unknown catalog.");
  assert.match((await searchCatalog("ollama", "llama", deps)).error ?? "", /no public search API/);
  assert.match((await searchCatalog("huggingface", 42, deps)).error ?? "", /at most 200 characters/);
  assert.match((await searchCatalog("huggingface", "x".repeat(201), deps)).error ?? "", /at most 200 characters/);
  assert.equal(f.calls.length, 0);
});

test("catalog answers are bounded: status errors, too large, not JSON, too many rows, slow, unreachable", async () => {
  const deps = (answer: Parameters<typeof recordingFetcher>[0], extra: { timeoutMs?: number; maxBytes?: number } = {}) => ({ allowed: () => true, fetcher: recordingFetcher(answer).fetcher, ...extra });
  assert.equal((await searchCatalog("huggingface", "x", deps(() => new Response("busy", { status: 503 })))).error, "The catalog answered with status 503. Try again later.");
  assert.equal((await searchCatalog("huggingface", "x", deps(() => new Response("x".repeat(5000)), { maxBytes: 1024 }))).error, "The catalog's answer was too large.");
  assert.equal((await searchCatalog("huggingface", "x", deps(() => new Response("<html>")))).error, "The catalog sent an answer that could not be read.");
  const many = Array.from({ length: 80 }, (_, i) => ({ id: `owner/model-${i}` }));
  assert.equal((await searchCatalog("huggingface", "x", deps(() => new Response(JSON.stringify(many))))).items.length, 50);
  assert.deepEqual((await searchCatalog("huggingface", "x", deps(() => new Response(JSON.stringify({ unexpected: true }))))).items, []);
  const slow = deps((_url, init) => new Promise<Response>((_resolve, reject) => init.signal.addEventListener("abort", () => reject(init.signal.reason))), { timeoutMs: 50 });
  // AbortSignal.timeout() does not keep Node's event loop alive (the app's is); hold it open for this step.
  const keepAlive = setInterval(() => undefined, 1000);
  try {
    assert.equal((await searchCatalog("huggingface", "x", slow)).error, "The catalog did not answer within 10 seconds.");
  } finally {
    clearInterval(keepAlive);
  }
  assert.equal((await searchCatalog("huggingface", "x", deps(() => Promise.reject(new TypeError("net::ERR_NAME_NOT_RESOLVED"))))).error, "The catalog could not be reached. Check your internet connection.");
});

test("readCapped stops reading (and cancels the body) once the cap is passed", async () => {
  let pulled = 0;
  let cancelled = false;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      pulled++;
      controller.enqueue(new Uint8Array(1024));
      if (pulled > 1000) controller.close();
    },
    cancel() {
      cancelled = true;
    },
  });
  assert.equal(await readCapped(new Response(body), 4096), null);
  assert.ok(cancelled, "the rest of the answer is not downloaded");
  assert.ok(pulled < 20, `stopped after ${pulled} chunks`);
  assert.equal(await readCapped(new Response("héllo"), 100), "héllo");
  assert.equal(await readCapped(new Response(null), 100), "");
});

// ---------------------------------------------------------------------------------------------------------------
// Diagnostics bundle
// ---------------------------------------------------------------------------------------------------------------

function status(id: ServiceStatus["id"], extra: Partial<ServiceStatus> = {}): ServiceStatus {
  return { id, label: id, state: "running", managed: true, port: 11435, url: "http://127.0.0.1:11435", pid: 4242, restarts: 1, startedAt: 1, lastError: null, version: "2.9.0", adopted: false, ...extra };
}

function diagInput(over: Partial<DiagnosticsInput> = {}): DiagnosticsInput {
  const config: DesktopConfig = {
    ...defaultConfig(),
    mcp: {
      servers: [
        { name: "github", type: "stdio", command: "/usr/bin/github-mcp", args: ["--stdio"], env: { GITHUB_TOKEN: "${secret:github}", PLAIN: "ghp_abcdefghijklmnopqrstuvwxyz0123" } },
        { name: "remote", type: "sse", url: "https://mcp.example/sse" },
      ],
      allowedTools: [],
      toolPolicies: {},
    },
    tuning: { system_instructions_override: "You are the secret internal persona of Example Corp." },
  };
  return {
    info: { name: "NEXUS Desktop", version: "0.1.0", shell: "electron", shellVersion: "45.4.1", platform: "linux", arch: "x64", configPath: "/home/alice/.config/nexus/claude-desktop.json", dataDir: "/home/alice/.config/nexus" },
    versions: { electron: "45.4.1", node: "24.22.3", chrome: "156.0.0.0" },
    services: [status("proxy", { lastError: "upstream refused Authorization: Bearer abcdefghijklmnopqrst from 192.168.1.20", secretField: "should not appear" } as Partial<ServiceStatus>)],
    logs: {
      proxy: Array.from({ length: 600 }, (_, i): LogEntry => ({ ts: 1_800_000_000_000 + i, service: "proxy", stream: "stdout", line: i === 599 ? "user bob@example.com opened /home/alice/models with token=supersecretvalue1 from 10.1.2.3" : `line ${i}` })),
    },
    config,
    configNote: null,
    audit: { ok: true, entries: 12, brokenAt: null },
    keychain: { ok: true, detail: "test" },
    ...over,
  };
}

test("diagnostics replace MCP environment values and custom system instructions", () => {
  const cfg = configForDiagnostics(diagInput().config) as DesktopConfig;
  const stdio = cfg.mcp.servers[0] as { env: Record<string, string> };
  assert.deepEqual(stdio.env, { GITHUB_TOKEN: "(set)", PLAIN: "(set)" });
  assert.deepEqual(cfg.mcp.servers[1], { name: "remote", type: "sse", url: "https://mcp.example/sse" });
  assert.equal(cfg.tuning.system_instructions_override, "(custom text, not included)");
  const plain = configForDiagnostics(defaultConfig()) as DesktopConfig;
  assert.equal(plain.tuning.system_instructions_override, undefined);
});

test("the diagnostics bundle is built from allowed fields only, redacted, and keeps the last 500 log lines", () => {
  const text = buildDiagnostics(diagInput(), Date.parse("2026-11-23T12:00:00Z"));
  const bundle = JSON.parse(text) as Record<string, unknown> & { logs: Record<string, string[]>; services: Record<string, unknown>[]; app: Record<string, unknown> };
  assert.equal(bundle.createdAt, "2026-11-23T12:00:00.000Z");
  for (const leaked of ["secretField", "should not appear", "configPath", "dataDir", "alice", "bob@example.com", "supersecretvalue1", "abcdefghijklmnopqrst", "ghp_abcdefgh", "192.168.1.20", "10.1.2.3", "secret internal persona", "${secret:github}"]) {
    assert.ok(!text.includes(leaked), `bundle leaks ${leaked}`);
  }
  assert.deepEqual(Object.keys(bundle.app).sort(), ["arch", "name", "platform", "shell", "shellVersion", "version"]);
  assert.deepEqual(Object.keys(bundle.services[0]).sort(), ["id", "lastError", "managed", "port", "restarts", "state", "version"]);
  assert.equal(bundle.logs.proxy.length, DIAGNOSTICS_LOG_LINES);
  assert.match(bundle.logs.proxy[0], / stdout line 100$/);
  assert.match(bundle.logs.proxy.at(-1)!, /\[REDACTED_EMAIL\].*\/home\/\[USER\].*token=\[REDACTED\].*\[PRIVATE_IP\]/);
});

test("an oversized bundle keeps 100 lines per service and stays under 2 MiB", () => {
  const huge: Record<string, LogEntry[]> = {};
  for (const id of ["proxy", "runtime", "gateway", "ollama"] as const) {
    huge[id] = Array.from({ length: 600 }, (_, i) => ({ ts: i, service: id, stream: "stderr", line: `${i} ${"z".repeat(MAX_LOG_LINE_CHARS - 10)}` }));
  }
  const text = buildDiagnostics(diagInput({ logs: huge }));
  assert.ok(Buffer.byteLength(text) <= MAX_DIAGNOSTICS_BYTES);
  const bundle = JSON.parse(text) as { logs: Record<string, string[]> };
  for (const lines of Object.values(bundle.logs)) assert.equal(lines.length, 100);
});

test("the bundle file is owner-only and named after its time", { skip: !POSIX && "file modes need POSIX" }, async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const path = await writeDiagnostics(dir, diagInput(), Date.parse("2026-11-23T12:34:56.789Z"));
  assert.equal(path, join(dir, "nexus-diagnostics-2026-11-23T12-34-56-789Z.json"));
  assert.equal(statSync(path).mode & 0o777, 0o600);
  assert.doesNotThrow(() => JSON.parse(readFileSync(path, "utf8")));
});

// ---------------------------------------------------------------------------------------------------------------
// Service logs
// ---------------------------------------------------------------------------------------------------------------

test("log lines lose terminal escapes and control characters, are capped and redacted", () => {
  assert.equal(cleanLogLine("\u001b[31mred\u001b[0m text"), "red text");
  assert.equal(cleanLogLine("\u001b]0;fake title\u0007after"), "after");
  assert.equal(cleanLogLine("\u001b]8;;https://evil.example\u001b\\link\u001b]8;;\u001b\\"), "link");
  assert.equal(cleanLogLine("bell\u0007 back\u0008space\u009b c1"), "bell backspace c1");
  assert.equal(cleanLogLine("a\tb   "), "a  b");
  assert.equal(cleanLogLine("fake\rINFO admin logged in"), "fakeINFO admin logged in", "a carriage return cannot overwrite the line");
  const long = cleanLogLine("x".repeat(MAX_LOG_LINE_CHARS * 2));
  assert.equal(long.length, MAX_LOG_LINE_CHARS);
  assert.ok(long.endsWith("…"));
  assert.equal(cleanLogLine("key api_key=abcd1234efgh"), "key api_key=[REDACTED]"); // gitleaks:allow (made-up value; the test checks it is masked)
  // An unterminated OSC sequence must not make the pattern backtrack for long (CWE-1333).
  const started = Date.now();
  cleanLogLine(`\u001b]${"a".repeat(200_000)}`);
  assert.ok(Date.now() - started < 500);
});

test("child output is split into lines across chunks, CRLF is handled, and an endless line is flushed", () => {
  const lines: string[] = [];
  const split = new LineSplitter((l) => lines.push(l), 32);
  split.push("first\r\nsec");
  split.push(Buffer.from("ond\nthi"));
  assert.deepEqual(lines, ["first", "second"]);
  split.push("x".repeat(40));
  assert.equal(lines.length, 3, "a line past the pending cap is flushed instead of buffered");
  split.push("tail");
  split.end();
  assert.deepEqual(lines.slice(3), ["tail"]);
  split.end();
  assert.equal(lines.length, 4, "end() twice adds nothing");
});

test("the log ring keeps only the newest entries and tail() never returns more than asked", () => {
  const ring = new LogRing(3);
  for (let i = 0; i < 5; i++) ring.push({ ts: i, service: "proxy", stream: "stdout", line: String(i) });
  assert.deepEqual(ring.tail(10).map((e) => e.line), ["2", "3", "4"]);
  assert.deepEqual(ring.tail(2).map((e) => e.line), ["3", "4"]);
  assert.deepEqual(ring.tail(0), []);
  assert.deepEqual(ring.tail(-5), []);
  assert.deepEqual(ring.tail(Number.NaN), []);
});

test("live log events are limited per second", () => {
  let now = 10_000;
  const gate = new RateGate(3, () => now);
  assert.deepEqual([gate.allow(), gate.allow(), gate.allow(), gate.allow()], [true, true, true, false]);
  now += 999;
  assert.equal(gate.allow(), false);
  now += 1;
  assert.equal(gate.allow(), true, "a new second opens a new window");
});

test("log files are owner-only, rotate by size and keep the lines written during rotation", { skip: !POSIX && "file modes need POSIX" }, async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const files = new LogFiles(dir);
  const line = "y".repeat(1900);
  const count = Math.ceil(LOG_FILE_ROTATE_BYTES / 1900) + 10;
  for (let i = 0; i < count; i++) files.write({ ts: 1_800_000_000_000, service: "proxy", stream: "stdout", line });
  files.write({ ts: 1_800_000_000_000, service: "proxy", stream: "stderr", line: "written while rotating" });
  await waitFor(() => existsSync(join(dir, "proxy.1.log")), 5000, "rotation");
  await waitFor(() => existsSync(join(dir, "proxy.log")) && readFileSync(join(dir, "proxy.log"), "utf8").includes("written while rotating"), 5000, "queued line in the new file");
  files.close();
  const rotated = readFileSync(join(dir, "proxy.1.log"), "utf8");
  const current = readFileSync(join(dir, "proxy.log"), "utf8");
  assert.ok(Buffer.byteLength(rotated) > LOG_FILE_ROTATE_BYTES);
  assert.ok(Buffer.byteLength(current) < LOG_FILE_ROTATE_BYTES, "the new file starts small");
  assert.equal(statSync(join(dir, "proxy.log")).mode & 0o777, 0o600);
  assert.equal(statSync(join(dir, "proxy.1.log")).mode & 0o777, 0o600);
  const lines = (text: string) => text.split("\n").filter(Boolean);
  assert.equal(lines(rotated).length + lines(current).length, count + 1, "no line is lost during rotation");
  assert.match(current, /2027-01-15T08:00:00\.000Z stderr written while rotating\n$/);
});

test("pruning deletes only old regular log files, never links or other files", { skip: !POSIX && "symbolic links need POSIX" }, async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const logs = join(dir, "logs");
  mkdirSync(logs);
  const outside = join(dir, "important.txt");
  writeFileSync(outside, "keep me");
  const now = Date.parse("2026-11-23T00:00:00Z");
  const old = new Date(now - 8 * 24 * 3600_000);
  const recent = new Date(now - 3600_000);
  for (const [name, when] of [["proxy.1.log", old], ["runtime.log", old], ["proxy.log", recent], ["notes.txt", old]] as const) {
    writeFileSync(join(logs, name), "x");
    utimesSync(join(logs, name), when, when);
  }
  symlinkSync(outside, join(logs, "gateway.2.log"));
  utimesSync(outside, old, old);
  await new LogFiles(logs).prune(now);
  assert.equal(existsSync(join(logs, "proxy.1.log")), false);
  assert.equal(existsSync(join(logs, "runtime.log")), false);
  assert.equal(existsSync(join(logs, "proxy.log")), true, "recent files stay");
  assert.equal(existsSync(join(logs, "notes.txt")), true, "other names stay");
  assert.equal(existsSync(join(logs, "gateway.2.log")), true, "links are not followed or removed");
  assert.equal(readFileSync(outside, "utf8"), "keep me");
  await new LogFiles(join(dir, "missing")).prune(now);
});
