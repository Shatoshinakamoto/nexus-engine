#!/usr/bin/env node
/**
 * File: tests/real/desktop/tab-tour.mjs
 * Purpose: W6 real-run scenario "every view, every tab" (docs/qa/real-run-test-plan.md section 5.6). Opens each main
 *          view of the built shared UI in a real Chromium, clicks every tab of every tab list on it (including the
 *          Runtime, Models, Tools and Workflows sub-views), and checks that each tab shows content, that arrow-key
 *          navigation moves between tabs, and that nothing raises a console error, page error or CSP violation.
 *          Runs against the demo bridge, so it tests the window and its logic, not the runtime behind it (the Tauri
 *          window run, claude-rust/tests/e2e/tauri-smoke.mjs, covers the real shell).
 * Usage:   (cd claude-ui && npm run build) && node tests/real/desktop/tab-tour.mjs [--out <dir>] [--theme light|dark]
 * Inputs:  claude-ui/dist served by `vite preview` on 127.0.0.1:4174 (started and stopped here).
 * Outputs: report.json in --out (default: a new temp folder); exit code 0 when every check passed, 1 otherwise.
 * Security: loopback only; the page keeps its real strict CSP, so a CSP regression fails the run (CWE-1021).
 * Dependencies: playwright (pre-installed, resolved with require).
 */
import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");
const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../../claude-ui");
const args = process.argv.slice(2);
const opt = (name, dflt) => (args.includes(name) ? args[args.indexOf(name) + 1] : dflt);
const out = resolve(opt("--out", mkdtempSync(join(tmpdir(), "nexus-tab-tour-"))));
const themes = opt("--theme", "") ? [opt("--theme", "")] : ["light", "dark"];
mkdirSync(out, { recursive: true });
const BASE = "http://127.0.0.1:4174/";
const VIEWS = ["Home", "Chat", "Models", "Tools", "Workflows", "Memory", "Runtime", "API", "Connections", "Activity", "Help", "Settings"];

const report = { startedAt: new Date().toISOString(), checks: [], problems: [] };
const check = (name, ok, detail = "") => {
  report.checks.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};

async function startPreview() {
  const child = spawn(process.execPath, [join(root, "node_modules/vite/bin/vite.js"), "preview", "--host", "127.0.0.1", "--port", "4174", "--strictPort"], { cwd: root, stdio: "ignore" });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(BASE)).ok) return child;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  child.kill();
  throw new Error("vite preview did not start (is claude-ui/dist built?)");
}

async function tour(browser, theme) {
  const context = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: theme });
  const page = await context.newPage();
  await page.addInitScript(() => {
    window.__csp = [];
    document.addEventListener("securitypolicyviolation", (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  page.on("console", (m) => m.type() === "error" && report.problems.push(`[${theme}] console: ${m.text()}`));
  page.on("pageerror", (e) => report.problems.push(`[${theme}] page error: ${e.message}`));
  await page.goto(BASE);
  await page.getByText("Demo data").first().waitFor();
  for (const view of VIEWS) {
    await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: view }).first().click();
    await page.getByRole("heading", { level: 1, name: view, exact: true }).waitFor({ timeout: 5000 });
    // The Runtime view shows its tabs only while the runtime runs.
    if (view === "Runtime") await page.getByRole("button", { name: "Start runtime" }).click().catch(() => {});
    await page.waitForTimeout(300);
    const lists = page.getByRole("tablist");
    const nLists = await lists.count();
    let tabsClicked = 0;
    for (let l = 0; l < nLists; l++) {
      const names = await lists.nth(l).getByRole("tab").allInnerTexts();
      for (const raw of names) {
        const label = raw.replace(/\s+/g, " ").trim();
        const tab = page.getByRole("tablist").nth(l).getByRole("tab").filter({ hasText: label }).first();
        await tab.click();
        await page.waitForTimeout(150);
        const selected = (await tab.getAttribute("aria-selected")) === "true";
        const panelText = (await page.locator("main").innerText()).trim();
        check(`[${theme}] ${view} › ${label}: opens with content`, selected && panelText.length > 40, `${panelText.length} characters`);
        tabsClicked++;
      }
      // Arrow keys move between the tabs of a list (WAI-ARIA tabs pattern).
      if (names.length > 1) {
        await page.getByRole("tablist").nth(l).getByRole("tab").first().click();
        await page.keyboard.press("ArrowRight");
        await page.waitForTimeout(120);
        const second = await page.getByRole("tablist").nth(l).getByRole("tab").nth(1).evaluate((el) => el === document.activeElement);
        check(`[${theme}] ${view}: arrow key moves to the next tab (list ${l + 1})`, second, second ? "" : await page.evaluate(() => `focus is on ${document.activeElement?.textContent?.slice(0, 40)}`));
      }
    }
    check(`[${theme}] ${view}: visited ${tabsClicked} tab(s) in ${nLists} list(s)`, true);
  }
  const csp = await page.evaluate(() => window.__csp);
  check(`[${theme}] no CSP violations`, csp.length === 0, csp.join(" | "));
  await context.close();
}

const server = await startPreview();
let browser;
try {
  browser = await chromium.launch();
  for (const theme of themes) await tour(browser, theme);
} finally {
  await browser?.close();
  server.kill();
}
check("no console or page errors", report.problems.length === 0, report.problems.slice(0, 5).join(" | "));
const failed = report.checks.filter((c) => !c.ok).length;
writeFileSync(join(out, "report.json"), JSON.stringify(report, null, 2));
console.log(`\n${report.checks.length - failed} passed, ${failed} failed · report: ${join(out, "report.json")}`);
process.exit(failed ? 1 : 0);
