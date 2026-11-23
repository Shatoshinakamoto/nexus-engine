/**
 * File: claude-electron/test/ipc-ui-files.test.ts
 * Purpose: Unit tests for the IPC gate (./src/main/ipc.ts) and the app:// file server helpers
 *          (./src/main/ui-files.ts): sender checks, the method allow-list, payload normalisation and caps, error
 *          envelopes, path confinement, response headers and the network allow-lists of both sessions.
 * Inputs: hostile senders, method names, payloads, URLs and a temporary UI folder with a symlink escape.
 * Security: covers plan section 9.3 (IPC sender check, no file://, deny-by-default requests) and section 4.6
 *           (payload caps, E_NOT_ALLOWED, E_TOO_LARGE, E_BAD_REQUEST, E_BUSY, E_INTERNAL); CWE-346, CWE-749,
 *           CWE-1321, CWE-20, CWE-400, CWE-22, CWE-59, CWE-918.
 * Dependencies: node:test, node:assert, node:fs.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { BRIDGE_METHODS, type BridgeMethod } from "../../claude-ui/src/bridge/methods.ts";
import type { Handler } from "../src/main/bridge.ts";
import { BridgeError } from "../src/main/errors.ts";
import { IpcDispatcher, MAX_INFLIGHT_CALLS, payloadCap, plainPayload, senderAllowed, type SenderInfo } from "../src/main/ipc.ts";
import { DEFAULT_PAYLOAD_BYTES } from "../src/main/limits.ts";
import { APP_ENTRY, isAppUrl, rendererRequestAllowed, resolveUiFile, safeDownloadName, securityHeaders, shellRequestAllowed } from "../src/main/ui-files.ts";
import { tempDir } from "./support/fakes.ts";

const GOOD: SenderInfo = { frameUrl: "app://nexus/index.html", isMainFrame: true, webContentsId: 7 };
const IDS = new Set([7]);

function handlers(impl: Partial<Record<BridgeMethod, Handler>> = {}): Record<BridgeMethod, Handler> {
  const all = {} as Record<BridgeMethod, Handler>;
  for (const m of BRIDGE_METHODS) all[m] = impl[m] ?? (async (p) => ({ echo: p }));
  return all;
}

/* ------------------------------------------------------------------ sender */

test("only the top frame of the app's own window on app://nexus/ may call", () => {
  assert.equal(senderAllowed(GOOD, IDS), true);
  const bad: [string, SenderInfo][] = [
    ["sub-frame", { ...GOOD, isMainFrame: false }],
    ["another window", { ...GOOD, webContentsId: 8 }],
    ["frame gone", { ...GOOD, frameUrl: null }],
    ["file page", { ...GOOD, frameUrl: "file:///home/user/evil.html" }],
    ["web page", { ...GOOD, frameUrl: "https://nexus.example/index.html" }],
    ["other host", { ...GOOD, frameUrl: "app://evil/index.html" }],
    ["port", { ...GOOD, frameUrl: "app://nexus:8080/index.html" }],
    ["credentials", { ...GOOD, frameUrl: "app://user:pw@nexus/index.html" }],
    ["data url", { ...GOOD, frameUrl: "data:text/html,hi" }],
    ["devtools", { ...GOOD, frameUrl: "devtools://devtools/bundled/inspector.html" }],
  ];
  for (const [why, s] of bad) assert.equal(senderAllowed(s, IDS), false, why);
});

test("the dispatcher refuses other senders before reading the payload", async () => {
  let called = false;
  const d = new IpcDispatcher(handlers({ "app.info": async () => (called = true) }), IDS);
  const payload = { get boom() {
    throw new Error("payload was read");
  } };
  const r = await d.dispatch({ ...GOOD, isMainFrame: false }, "app.info", payload);
  assert.deepEqual(r, { ok: false, code: "E_NOT_ALLOWED", error: "Only the NEXUS Desktop window can use the app's features." });
  assert.equal(called, false);
});

/* ------------------------------------------------------------------ methods */

test("unknown method names, including prototype keys, are refused", async () => {
  const d = new IpcDispatcher(handlers(), IDS);
  for (const m of ["nope", "__proto__", "constructor", "toString", "hasOwnProperty", "app.info ", "APP.INFO", "", 5, null, undefined, ["app.info"]]) {
    const r = await d.dispatch(GOOD, m, null);
    assert.equal(r.ok, false, String(m));
    assert.equal(r.ok ? "" : r.code, "E_NOT_ALLOWED", String(m));
  }
  const ok = await d.dispatch(GOOD, "app.info", null);
  assert.deepEqual(ok, { ok: true, value: { echo: null } });
});

/* ------------------------------------------------------------------ payloads */

test("payloads become plain JSON data", () => {
  assert.equal(plainPayload(undefined, 100), null);
  assert.equal(plainPayload(null, 100), null);
  const parsed = plainPayload(JSON.parse('{"__proto__":{"polluted":true},"a":1}'), 100) as Record<string, unknown>;
  assert.equal(Object.getPrototypeOf(parsed), Object.prototype, "a __proto__ key stays an own property, never a prototype");
  assert.equal(({} as Record<string, unknown>).polluted, undefined);
  assert.deepEqual(plainPayload({ m: new Map([["k", 1]]), d: new Date(0), u: undefined, f: () => 1 }, 1000), { m: {}, d: "1970-01-01T00:00:00.000Z" });
  assert.throws(() => plainPayload({ n: 1n }, 100), (e: unknown) => e instanceof BridgeError && e.code === "E_BAD_REQUEST");
  const cyc: Record<string, unknown> = {};
  cyc.self = cyc;
  assert.throws(() => plainPayload(cyc, 100), (e: unknown) => e instanceof BridgeError && e.code === "E_BAD_REQUEST");
  assert.throws(() => plainPayload({ s: "é".repeat(60) }, 100), (e: unknown) => e instanceof BridgeError && e.code === "E_TOO_LARGE", "the cap counts UTF-8 bytes");
});

test("each method has its own payload cap", async () => {
  assert.equal(payloadCap("app.info"), DEFAULT_PAYLOAD_BYTES);
  assert.ok(payloadCap("vault.write") > 8 * 1024 * 1024);
  assert.ok(payloadCap("config.importJson") >= 2 * 64 * 1024, "escaped JSON text fits");
  const d = new IpcDispatcher(handlers(), IDS);
  const big = await d.dispatch(GOOD, "services.start", { id: "x".repeat(DEFAULT_PAYLOAD_BYTES) });
  assert.equal(big.ok ? "" : big.code, "E_TOO_LARGE");
  const chat = await d.dispatch(GOOD, "chat.start", { model: "m", messages: [{ role: "user", content: "x".repeat(100_000) }] });
  assert.equal(chat.ok, true, "a 100,000-character message is within chat.start's cap");
  const proxy = await d.dispatch(GOOD, "proxy.call", { action: "health", body: "x".repeat(300 * 1024) });
  assert.equal(proxy.ok ? "" : proxy.code, "E_TOO_LARGE");
});

/* ------------------------------------------------------------------ errors */

test("errors become envelopes: bridge errors keep their code, others say nothing about internals", async () => {
  const logged: string[] = [];
  const d = new IpcDispatcher(
    handlers({
      "services.start": async () => {
        throw new BridgeError("E_BUSY", "Proxy is already starting.");
      },
      "app.info": async () => {
        throw new Error("ENOENT /home/alice/.config/secret/path at Object.<anonymous> (main.cjs:10:5)");
      },
      "chat.cancel": async () => undefined,
    }),
    IDS,
    (where, e) => logged.push(`${where}: ${(e as Error).message}`),
  );
  assert.deepEqual(await d.dispatch(GOOD, "services.start", { id: "proxy" }), { ok: false, code: "E_BUSY", error: "Proxy is already starting." });
  const internal = await d.dispatch(GOOD, "app.info", null);
  assert.equal(internal.ok ? "" : internal.code, "E_INTERNAL");
  assert.doesNotMatch(internal.ok ? "" : internal.error, /home|ENOENT|main\.cjs/);
  assert.equal(logged.length, 1, "the detail goes to the app log only");
  assert.deepEqual(await d.dispatch(GOOD, "chat.cancel", { streamId: "x" }), { ok: true, value: null }, "undefined becomes null");
});

test("at most 64 calls run at once", async () => {
  let release: () => void = () => undefined;
  const gate = new Promise<void>((r) => (release = r));
  const d = new IpcDispatcher(handlers({ "audit.list": async () => gate.then(() => []) }), IDS);
  const running = Array.from({ length: MAX_INFLIGHT_CALLS }, () => d.dispatch(GOOD, "audit.list", null));
  const extra = await d.dispatch(GOOD, "audit.list", null);
  assert.equal(extra.ok ? "" : extra.code, "E_BUSY");
  release();
  const done = await Promise.all(running);
  assert.ok(done.every((r) => r.ok));
  assert.equal((await d.dispatch(GOOD, "audit.list", null)).ok, true, "the slots are freed again");
});

/* ------------------------------------------------------------------ app:// files */

test("app:// URLs map only to files inside the UI folder", async (t) => {
  const { dir, cleanup } = tempDir();
  t.after(cleanup);
  const ui = join(dir, "ui");
  mkdirSync(join(ui, "assets"), { recursive: true });
  writeFileSync(join(ui, "index.html"), "<!doctype html>");
  writeFileSync(join(ui, "assets", "app.js"), "console.log(1)");
  writeFileSync(join(ui, "assets", "notes.bdic"), "x");
  writeFileSync(join(dir, "secret.txt"), "outside");
  symlinkSync(join(dir, "secret.txt"), join(ui, "assets", "escape.txt"));

  const ok = await resolveUiFile(ui, APP_ENTRY);
  assert.equal(ok?.type, "text/html; charset=utf-8");
  assert.equal((await resolveUiFile(ui, "app://nexus/"))?.path, ok?.path, "/ is index.html");
  assert.equal((await resolveUiFile(ui, "app://nexus/assets/app.js"))?.type, "text/javascript; charset=utf-8");
  for (const bad of [
    "app://nexus/../secret.txt",
    "app://nexus/%2e%2e/secret.txt",
    "app://nexus/assets/..%2f..%2fsecret.txt",
    "app://nexus/assets%5c..%5c..%5csecret.txt",
    "app://nexus/assets/%00app.js",
    "app://nexus/assets/escape.txt",
    "app://nexus/assets/notes.bdic",
    "app://nexus/assets",
    "app://evil/index.html",
    "app://nexus:1/index.html",
    "file:///etc/passwd",
    "app://nexus/%E0%A4%A",
    "not a url",
  ]) {
    assert.equal(await resolveUiFile(ui, bad), null, bad);
  }
});

test("every app:// response carries the strict security headers", () => {
  const h = securityHeaders("text/html; charset=utf-8");
  assert.match(h["content-security-policy"], /default-src 'self'/);
  assert.match(h["content-security-policy"], /frame-ancestors 'none'/);
  assert.doesNotMatch(h["content-security-policy"], /unsafe-eval|unsafe-inline/);
  assert.equal(h["x-content-type-options"], "nosniff");
  assert.equal(h["referrer-policy"], "no-referrer");
  assert.equal(h["cross-origin-opener-policy"], "same-origin");
  assert.equal(h["cache-control"], "no-store");
  assert.equal(isAppUrl("app://nexus/index.html"), true);
  assert.equal(isAppUrl("app://nexus.evil/index.html"), false);
});

test("the window may request only its own files; the shell session only the catalog hosts", () => {
  for (const ok of ["app://nexus/index.html", "app://nexus/assets/x.js", "blob:app://nexus/4b1c-uuid", "data:image/png;base64,AAAA"]) assert.equal(rendererRequestAllowed(ok), true, ok);
  for (const bad of ["https://example.com/", "http://127.0.0.1:11435/health", "ws://127.0.0.1:1/", "file:///etc/passwd", "data:text/html,<script>", "blob:https://evil/1", "devtools://devtools/x", "chrome://gpu"]) assert.equal(rendererRequestAllowed(bad), false, bad);
  assert.equal(rendererRequestAllowed("devtools://devtools/x", true), true, "development builds only");
  for (const ok of ["https://huggingface.co/api/models?search=x", "https://ollama.com/library"]) assert.equal(shellRequestAllowed(ok), true, ok);
  for (const bad of ["https://redirector.gvt1.com/edgedl/chrome/dict/en-us-10-2.bdic", "http://huggingface.co/", "https://huggingface.co:444/", "https://evil.huggingface.co/", "https://u:p@ollama.com/", "file:///x", "garbage"]) assert.equal(shellRequestAllowed(bad), false, bad);
});

test("download names cannot leave the chosen folder", () => {
  assert.equal(safeDownloadName("nexus-desktop-settings.json"), "nexus-desktop-settings.json");
  assert.equal(safeDownloadName("../../.bashrc"), "_.._.bashrc");
  assert.equal(safeDownloadName("..\\..\\x.json"), "_.._x.json");
  assert.equal(safeDownloadName("a\u0000b\nc.json"), "a_b_c.json");
  assert.equal(safeDownloadName("..."), "nexus-desktop-export.json");
  assert.ok(safeDownloadName("x".repeat(500)).length <= 100);
});
