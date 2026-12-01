#!/usr/bin/env node
/**
 * File: claude-ui/tests/mpi-desktop-click.mjs
 * Purpose: Desktop click-through of mid-prompt injection (MPI-12 of docs/roadmap/MID-PROMPT-INJECTION-PLAN.md),
 *          for the cloud where no Tauri webview can run. It drives the real built claude-ui in Chromium against the
 *          real desktop app core (claude-rust `App`, run by `claude-rust/core/examples/headless_bridge.rs`), which
 *          talks to a real nexus-proxy and native nexus-runtime with a real model. Steps: skip first-run setup, open
 *          Chat, pick the model, send a long request, click "Add to answer" while the reply streams, and check that
 *          the injected turn shows and the reply continues after it. Then (RCR-6 follow-up) a second reply: add a
 *          message and click "Undo added message"; the turn goes, the text returns to the composer, the model
 *          does not follow it.
 * Usage:   npm run build && node tests/mpi-desktop-click.mjs --bridge 11500 --model <name> [--out <dir>]
 *          --bridge <port>  loopback port of headless_bridge (required)
 *          --model <name>   model name as the proxy lists it (required)
 *          --out <dir>      where to write report.json and screenshots; default: a new temp folder.
 * Inputs:  dist/ (served by `vite preview` on 127.0.0.1:4173, started and stopped here); the bridge on loopback.
 * Outputs: report.json, events.json, screenshots; exit code 0 when every check passed, 1 otherwise.
 * Security: test only. The page keeps its real strict CSP. Calls leave the page through `page.exposeFunction`
 *           (Node side), never through a relaxed CSP. Both servers are loopback only. The bridge it talks to runs
 *           with `sender_ok = true` (see its header: INSECURE — DEV ONLY, throwaway data folder).
 * Dependencies: playwright (pre-installed, resolved with require); Node 22 fetch.
 */

import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const args = process.argv.slice(2);
const arg = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const bridgePort = Number(arg("--bridge"));
const model = arg("--model");
// SECURITY: the bridge port must be a plain port number; the host is fixed to loopback (CWE-918).
if (!Number.isInteger(bridgePort) || bridgePort < 1024 || bridgePort > 65535 || !model) {
  console.error("usage: node tests/mpi-desktop-click.mjs --bridge <port> --model <name> [--out <dir>]");
  process.exit(2);
}
const out = arg("--out") ? resolve(arg("--out")) : mkdtempSync(join(tmpdir(), "nexus-mpi-click-"));
mkdirSync(out, { recursive: true });
const BRIDGE = `http://127.0.0.1:${bridgePort}`;
const URL_BASE = "http://127.0.0.1:4173/";

const checks = [];
function check(name, ok, detail = "") {
  checks.push({ name, ok: Boolean(ok), detail });
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? ` (${detail})` : ""}`);
}

/** Starts `vite preview` and resolves once it answers. */
async function startPreview() {
  const child = spawn(process.execPath, [join(root, "node_modules/vite/bin/vite.js"), "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  child.stdout.on("data", (d) => (log += d));
  child.stderr.on("data", (d) => (log += d));
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(URL_BASE)).ok) return child;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  child.kill();
  throw new Error(`vite preview did not start:\n${log}`);
}

/** One bridge call through the harness; resolves the value or throws the bridge's error, like Tauri's invoke. */
async function bridgeCall(method, payload) {
  const r = await fetch(`${BRIDGE}/call`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ method, payload: payload ?? null }) });
  const j = await r.json();
  if (!j.ok) throw new Error(typeof j.error === "string" ? j.error : JSON.stringify(j.error));
  return j.value;
}

/**
 * Stand-in for the Tauri webview internals: `invoke("bridge_call")` goes to the Node side, and
 * `plugin:event|listen` stores the handler so events polled from the harness can be delivered.
 */
const INIT = `
(() => {
  const callbacks = new Map();
  let next = 1;
  const listeners = [];
  window.__TAURI_EVENT_PLUGIN_INTERNALS__ = { unregisterListener() {} };
  window.__TAURI_INTERNALS__ = {
    metadata: { currentWindow: { label: "main" }, currentWebview: { windowLabel: "main", label: "main" } },
    transformCallback(cb, once) {
      const id = next++;
      callbacks.set(id, (v) => { if (once) callbacks.delete(id); return cb(v); });
      return id;
    },
    unregisterCallback(id) { callbacks.delete(id); },
    async invoke(cmd, a) {
      if (cmd === "bridge_call") return window.__mpiBridgeCall(a.method, a.payload ?? null);
      if (cmd === "plugin:event|listen") { listeners.push({ event: a.event, handler: a.handler }); return listeners.length; }
      if (cmd === "plugin:event|unlisten") return null;
      throw new Error("not available in the click-through: " + cmd);
    },
    convertFileSrc(p) { return p; },
  };
  window.__mpiDeliver = (events) => {
    for (const e of events) for (const l of listeners) {
      if (l.event === "nexus://event") { const cb = callbacks.get(l.handler); if (cb) cb({ event: l.event, id: l.handler, payload: e }); }
    }
  };
})();
`;

const events = [];
let after = 0;
let polling = true;
/** Polls the harness for window events and hands them to the page, like the Tauri shell's emit. */
async function pump(page) {
  while (polling) {
    try {
      const got = await (await fetch(`${BRIDGE}/events?after=${after}`)).json();
      if (got.length) {
        after = got[got.length - 1].n;
        const evs = got.map((g) => g.event);
        events.push(...evs);
        await page.evaluate((e) => window.__mpiDeliver(e), evs);
      }
    } catch {
      /* page navigating or closed */
    }
    await new Promise((r) => setTimeout(r, 100));
  }
}

const shows = async (loc, ms = 5000) => {
  try {
    await loc.first().waitFor({ state: "visible", timeout: ms });
    return true;
  } catch {
    return false;
  }
};

const preview = await startPreview();
const browser = await chromium.launch();
let failed = false;
try {
  const page = await browser.newPage({ viewport: { width: 1360, height: 900 } });
  const consoleErrors = [];
  page.on("console", (m) => m.type() === "error" && consoleErrors.push(m.text()));
  page.on("pageerror", (e) => consoleErrors.push(String(e)));
  await page.exposeFunction("__mpiBridgeCall", bridgeCall);
  await page.addInitScript(INIT);
  // Only events from this run count: start after the newest event the harness already holds.
  const held = await (await fetch(`${BRIDGE}/events?after=0`)).json();
  after = held.length ? held[held.length - 1].n : 0;
  await page.goto(URL_BASE);
  const pumping = pump(page);

  // First-run setup: a fresh data folder shows the wizard. Skip it (nothing is started: the proxy already runs).
  if (await shows(page.getByRole("button", { name: "Skip setup" }), 8000)) {
    await page.getByRole("button", { name: "Skip setup" }).first().click();
    await page.getByRole("dialog", { name: "Skip setup?" }).getByRole("button", { name: "Skip setup" }).click();
  }
  check("Home opens on the real app core", await shows(page.getByRole("heading", { level: 1, name: "Home", exact: true }), 8000));
  await page.screenshot({ path: join(out, "01-home.png") });

  await page.getByRole("button", { name: "Chat", exact: true }).first().click();
  check("Chat opens", await shows(page.getByRole("heading", { level: 1, name: "Chat", exact: true })));
  // Pick the model in the chat's model list (a <select> labelled Model).
  const select = page.getByLabel("Model", { exact: true }).first();
  if (await shows(select, 8000)) {
    await page.waitForFunction((m) => [...document.querySelectorAll("select option")].some((o) => o.value === m || o.textContent?.includes(m)), model, { timeout: 15000 }).catch(() => {});
    await select.selectOption({ label: model }).catch(async () => select.selectOption(model));
  }
  await page.screenshot({ path: join(out, "02-chat.png") });

  const box = page.getByRole("textbox").last();
  await box.fill("Write the numbers from 1 to 300 in words, one per line, without stopping.");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  const addBtn = page.getByRole("button", { name: "Add to answer" });
  check("“Add to answer” shows while the reply streams", await shows(addBtn, 30000));
  check("The badge says the message is added live", await shows(page.getByText("Adds live")));
  // Let some of the reply arrive first, so the injection lands mid-answer. The runtime's output safety gate releases
  // text in checked windows (media_stream_gate.rs), so the first text can take a few seconds.
  const firstText = await (async () => {
    for (let i = 0; i < 600; i++) {
      if (events.some((e) => e?.type === "chat" && e.event?.type === "delta")) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    return false;
  })();
  check("Some of the reply showed before the message was added", firstText);
  const beforeText = events.filter((e) => e?.type === "chat" && e.event?.type === "delta").map((e) => e.event.content).join("");
  await page.screenshot({ path: join(out, "03-streaming.png") });
  await box.fill("Stop counting now and reply with only the single word BANANA.");
  await addBtn.click();
  const injectedAt = events.length;
  check("The added message shows as its own turn", await shows(page.getByText("Stop counting now and reply with only the single word BANANA.")));
  // Wait for the reply to finish (Send comes back).
  check("The reply finishes", await shows(page.getByRole("button", { name: "Send", exact: true }), 180000));
  await page.waitForTimeout(500);
  // The native runtime lists applied injections on its last line; the app core turns that into an `injected` event.
  check("The app core reports the injection was applied", events.some((e) => e?.type === "chat" && e.event?.type === "injected"));
  await page.screenshot({ path: join(out, "04-after.png"), fullPage: true });

  const chat = events.filter((e) => e?.type === "chat").map((e) => e.event);
  const streams = [...new Set(chat.map((e) => e.streamId))];
  const afterText = events
    .slice(injectedAt)
    .filter((e) => e?.type === "chat" && e.event?.type === "delta")
    .map((e) => e.event.content)
    .join("");
  // The UI splits the reply: the text before the added message stays in the first assistant turn, the rest goes into
  // a new assistant turn after the user turn.
  const turns = await page.locator("[data-role], .turn, article").allInnerTexts().catch(() => []);
  check("Exactly one stream served the whole reply (native, no restart)", streams.length === 1, streams.join(","));
  check("Text was generated after the injection", afterText.trim().length > 0, JSON.stringify(afterText.slice(0, 120)));
  check("The model followed the added message", /banana/i.test(afterText), "looked for BANANA after the injection");
  // RCR-6 follow-up: Undo. A second long reply; a message is added and taken back at once. The added turn must go,
  // its text must come back to the composer, and the model must not follow it.
  const undoFrom = events.length;
  await box.fill("Write the numbers from 1 to 300 in words, one per line, without stopping.");
  await page.getByRole("button", { name: "Send", exact: true }).click();
  check("Undo: a second reply streams with Add to answer", await shows(addBtn, 30000));
  for (let i = 0; i < 600 && !events.slice(undoFrom).some((e) => e?.type === "chat" && e.event?.type === "delta"); i++) await new Promise((r) => setTimeout(r, 100));
  const undoMsg = "Stop counting now and reply with only the single word PINEAPPLE.";
  await box.fill(undoMsg);
  await addBtn.click();
  const undoBtn = page.getByRole("button", { name: "Undo added message" });
  check("Undo: “Undo added message” shows after a message is added", await shows(undoBtn, 15000));
  await page.screenshot({ path: join(out, "05-before-undo.png") });
  await undoBtn.click();
  check("Undo: the added turn is removed", await (async () => {
    for (let i = 0; i < 100; i++) {
      if ((await page.locator("article").filter({ hasText: undoMsg }).count()) === 0) return true;
      await new Promise((r) => setTimeout(r, 100));
    }
    return false;
  })());
  check("Undo: the message text is back in the composer", (await box.inputValue()) === undoMsg, await box.inputValue());
  check("Undo: the reply finishes", await shows(page.getByRole("button", { name: "Send", exact: true }), 180000));
  await page.waitForTimeout(500);
  await page.screenshot({ path: join(out, "06-after-undo.png"), fullPage: true });
  const undoEvents = events.slice(undoFrom).filter((e) => e?.type === "chat").map((e) => e.event);
  const lastReply = (await page.locator('article[aria-label="Assistant"]').allInnerTexts()).pop() ?? "";
  check("Undo: the model did not follow the taken-back message", !/pineapple/i.test(lastReply), lastReply.slice(-160));
  const undoInfo = { rollbacks: undoEvents.filter((e) => e.type === "rollback"), lastReply: lastReply.slice(-300) };
  check("No console or page errors", consoleErrors.length === 0, consoleErrors.slice(0, 3).join(" | "));
  writeFileSync(join(out, "events.json"), JSON.stringify(events, null, 1));
  writeFileSync(join(out, "report.json"), JSON.stringify({ model, streams, checks, beforeText, afterText, turns: turns.slice(-6), undo: undoInfo, consoleErrors }, null, 1));
  polling = false;
  await pumping;
} catch (e) {
  check("click-through ran without an exception", false, String(e?.stack ?? e));
} finally {
  polling = false;
  failed = checks.some((c) => !c.ok);
  writeFileSync(join(out, "checks.json"), JSON.stringify(checks, null, 1));
  await browser.close();
  preview.kill();
}
console.log(`${checks.filter((c) => c.ok).length}/${checks.length} checks passed; output in ${out}`);
process.exit(failed ? 1 : 0);
