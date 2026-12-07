#!/usr/bin/env node
/**
 * File: claude-ui/tests/chat-render-bench.mjs
 * Purpose: LAT-D1 (docs/roadmap/LATENCY-PLAN.md) benchmark: how much main-thread work the Chat view spends per
 *          streamed reply once a conversation is long. Builds a chat of TURNS turns against the demo bridge, then
 *          streams REPLIES more replies and reads Chromium's own counters (ScriptDuration, TaskDuration,
 *          LayoutDuration through the DevTools protocol) for each one. The median per reply is the number to compare
 *          between builds; the demo reply and its timing are fixed, so the work differs only by how the UI renders.
 * Usage:   npm run build && node tests/chat-render-bench.mjs [--turns 50] [--replies 5] [--out result.json]
 *          --turns N    user+assistant turns before measuring (2..200, default 50; even numbers)
 *          --replies N  measured replies (1..20, default 5)
 *          --delta-ms N gap between the demo reply's streamed pieces (1..1000, default 45; 5 imitates a fast local
 *                       model with several pieces per frame, LC-64)
 *          --out FILE   also write the JSON result there
 * Inputs:  dist/ served by `vite preview` on 127.0.0.1:4173 (started and stopped here).
 * Outputs: one JSON line on stdout (medians and every sample); exit 0, or 1 when a reply did not arrive.
 * Security: the preview binds to 127.0.0.1 only; the page keeps its real CSP; arguments are parsed as bounded
 *           integers (CWE-20, CWE-400); no data leaves the machine.
 * Dependencies: playwright (pre-installed, resolved with require); no new packages.
 */

import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const URL_BASE = "http://127.0.0.1:4173/";

/** Reads `--name N` as an integer clamped to [lo, hi] (SECURITY: bounded input, CWE-20/CWE-400). */
function intArg(name, def, lo, hi) {
  const i = process.argv.indexOf(name);
  const v = i >= 0 ? Number.parseInt(process.argv[i + 1] ?? "", 10) : def;
  return Number.isFinite(v) ? Math.min(hi, Math.max(lo, v)) : def;
}
const TURNS = intArg("--turns", 50, 2, 200);
const REPLIES = intArg("--replies", 5, 1, 20);
const DELTA_MS = intArg("--delta-ms", 45, 1, 1000);
const outIdx = process.argv.indexOf("--out");
const OUT = outIdx >= 0 ? resolve(process.argv[outIdx + 1]) : null;

/** Starts `vite preview` and resolves once it answers. */
async function startPreview() {
  const child = spawn(process.execPath, [join(root, "node_modules/vite/bin/vite.js"), "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"], { cwd: root, stdio: "ignore" });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(URL_BASE)).ok) return child;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  child.kill();
  throw new Error("vite preview did not start");
}

const median = (v) => [...v].sort((a, b) => a - b)[Math.floor(v.length / 2)];

/** Sends one message and waits until its streamed reply is finished (the Regenerate button shows again). */
async function sendAndWait(page, text, n) {
  const composer = page.getByRole("textbox").last();
  await composer.fill(text);
  await composer.press("Enter");
  // Each finished assistant turn shows its receipt chips; the n-th one appearing means reply n is done.
  await page.waitForFunction((count) => document.querySelectorAll("article.msg.assistant .cursor").length === 0 && document.querySelectorAll("article.msg.assistant").length >= count, n, { timeout: 20000 });
}

const preview = await startPreview();
let code = 0;
try {
  const browser = await chromium.launch();
  const page = await (await browser.newContext({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 1 })).newPage();
  // The demo bridge reads this before its first reply (see demoDeltaMs in src/bridge/mock.ts).
  await page.addInitScript((ms) => { globalThis.__nexusDemoDeltaMs = ms; }, DELTA_MS);
  await page.goto(URL_BASE);
  await page.getByText("Demo data").first().waitFor();
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Chat" }).first().click();
  await page.getByRole("heading", { level: 1, name: "Chat", exact: true }).waitFor();
  let replies = 0;
  for (let i = 0; i < TURNS / 2; i++) await sendAndWait(page, `warm-up message ${i}`, ++replies);
  const cdp = await page.context().newCDPSession(page);
  await cdp.send("Performance.enable");
  const read = async () => Object.fromEntries((await cdp.send("Performance.getMetrics")).metrics.map((m) => [m.name, m.value]));
  const samples = [];
  for (let i = 0; i < REPLIES; i++) {
    const a = await read();
    await sendAndWait(page, `measured message ${i}`, ++replies);
    const b = await read();
    samples.push({
      script_ms: (b.ScriptDuration - a.ScriptDuration) * 1000,
      task_ms: (b.TaskDuration - a.TaskDuration) * 1000,
      layout_ms: (b.LayoutDuration - a.LayoutDuration) * 1000,
      style_ms: (b.RecalcStyleDuration - a.RecalcStyleDuration) * 1000,
    });
  }
  await browser.close();
  const result = {
    turns_before: TURNS,
    delta_ms: DELTA_MS,
    replies: REPLIES,
    median_script_ms: median(samples.map((s) => s.script_ms)),
    median_task_ms: median(samples.map((s) => s.task_ms)),
    median_layout_ms: median(samples.map((s) => s.layout_ms)),
    median_style_ms: median(samples.map((s) => s.style_ms)),
    samples,
  };
  console.log(JSON.stringify(result));
  if (OUT) writeFileSync(OUT, JSON.stringify(result, null, 2));
} catch (e) {
  console.error(String(e?.message ?? e));
  code = 1;
} finally {
  preview.kill();
}
process.exit(code);
