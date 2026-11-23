#!/usr/bin/env node
/**
 * File: claude-ui/tests/ui-smoke.mjs
 * Purpose: End-to-end smoke test of the built shared UI in a real Chromium, against the demo bridge: opens every
 *          view in light and dark themes, drives the main flows (chat, runtime tabs, audit check, help links,
 *          settings draft), and fails on console errors, page errors, Content-Security-Policy violations or
 *          serious/critical axe-core accessibility findings (WCAG 2.2 A/AA rule tags).
 * Usage:   npm run build && node tests/ui-smoke.mjs [--out <dir>] [--shots]
 *          --out <dir>  where to write report.json (and screenshots with --shots); default: a new temp folder.
 *          --shots      also save one screenshot per view and theme.
 * Inputs:  dist/ (served by `vite preview` on 127.0.0.1:4173, started and stopped by this script).
 * Outputs: report.json; exit code 0 when every check passed, 1 otherwise.
 * Security: the preview server binds to 127.0.0.1 only; the page runs with its real strict CSP (no bypass), so
 *           a CSP regression fails this test. axe-core is evaluated through the DevTools protocol, which the page
 *           CSP does not apply to, so no policy has to be relaxed for testing.
 * Dependencies: playwright (pre-installed, resolved with require), axe-core 4.14.1 (devDependency).
 */

import { spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, "..");
const args = process.argv.slice(2);
const outArg = args.indexOf("--out");
const out = outArg >= 0 ? resolve(args[outArg + 1]) : mkdtempSync(join(tmpdir(), "nexus-ui-smoke-"));
const shots = args.includes("--shots");
mkdirSync(out, { recursive: true });

const URL_BASE = "http://127.0.0.1:4173/";
const AXE = readFileSync(join(root, "node_modules/axe-core/axe.min.js"), "utf8");
const VIEWS = ["Home", "Chat", "Models", "Tools", "Workflows", "Memory", "Runtime", "Activity", "Help", "Settings"];

/** Starts `vite preview` and resolves once it answers. */
async function startPreview() {
  const child = spawn(process.execPath, [join(root, "node_modules/vite/bin/vite.js"), "preview", "--host", "127.0.0.1", "--port", "4173", "--strictPort"], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
  let log = "";
  child.stdout.on("data", (d) => (log += d));
  child.stderr.on("data", (d) => (log += d));
  for (let i = 0; i < 100; i++) {
    try {
      const r = await fetch(URL_BASE);
      if (r.ok) return child;
    } catch {
      /* not up yet */
    }
    await new Promise((r) => setTimeout(r, 150));
  }
  child.kill();
  throw new Error(`vite preview did not start:\n${log}`);
}

const report = { startedAt: new Date().toISOString(), checks: [], consoleErrors: [], pageErrors: [], cspViolations: [], axe: [] };
const check = (name, ok, detail = "") => {
  report.checks.push({ name, ok, detail });
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? `  (${detail})` : ""}`);
};

async function axe(page, label) {
  await page.evaluate(AXE);
  const result = await page.evaluate(async () => {
    // eslint-disable-next-line no-undef
    const r = await axe.run(document, { runOnly: { type: "tag", values: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"] }, resultTypes: ["violations"] });
    return r.violations.map((v) => ({ id: v.id, impact: v.impact, help: v.help, nodes: v.nodes.slice(0, 5).map((n) => n.target.join(" ")) }));
  });
  for (const v of result) report.axe.push({ where: label, ...v });
  const serious = result.filter((v) => v.impact === "serious" || v.impact === "critical");
  check(`axe ${label}`, serious.length === 0, serious.map((v) => `${v.id}: ${v.nodes.join(", ")}`).join(" | "));
}

async function openView(page, name) {
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name, exact: false }).first().click();
  // The top bar's h1 always names the current view.
  await page.getByRole("heading", { level: 1, name, exact: true }).waitFor({ timeout: 5000 });
}

async function run(theme) {
  const browser = await chromium.launch();
  const context = await browser.newContext({ viewport: { width: 1280, height: 860 }, deviceScaleFactor: 1, colorScheme: theme });
  const page = await context.newPage();
  await page.addInitScript(() => {
    window.__csp = [];
    document.addEventListener("securitypolicyviolation", (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  page.on("console", (m) => m.type() === "error" && report.consoleErrors.push(`[${theme}] ${m.text()}`));
  page.on("pageerror", (e) => report.pageErrors.push(`[${theme}] ${e.message}`));

  await page.goto(URL_BASE);
  await page.getByText("Demo data").first().waitFor();
  check(`[${theme}] app loads with demo banner`, true);

  for (const view of VIEWS) {
    await openView(page, view);
    await page.waitForTimeout(350);
    if (shots) await page.screenshot({ path: join(out, `${theme}-${view.toLowerCase()}.png`), fullPage: false });
    await axe(page, `[${theme}] ${view}`);
  }

  // Chat: a streamed demo reply arrives.
  await openView(page, "Chat");
  const composer = page.getByRole("textbox").last();
  await composer.fill("hello from the smoke test");
  await composer.press("Enter");
  const reply = await page.getByText("Here is what NEXUS did").first().waitFor({ timeout: 8000 }).then(() => true, () => false);
  check(`[${theme}] chat streams a reply`, reply);

  // Runtime: start it and visit every tab.
  await openView(page, "Runtime");
  await page.getByRole("button", { name: "Start runtime" }).click();
  await page.getByRole("tab", { name: "Overview" }).waitFor({ timeout: 5000 });
  for (const tab of ["Overview", "Device tuner", "Governor", "Safeguards", "Quorums", "P2P peers", "State commits"]) {
    await page.getByRole("tab", { name: tab }).click();
    await page.waitForTimeout(200);
    if (tab === "Device tuner") {
      await page.getByRole("button", { name: "Estimate" }).click();
      const disclaimer = await page.getByText("Analytic hardware memory/storage roofline upper bound only").waitFor({ timeout: 4000 }).then(() => true, () => false);
      check(`[${theme}] tuner shows the runtime's disclaimer verbatim`, disclaimer);
    }
    if (tab === "Quorums") {
      await page.getByRole("button", { name: "Simulate a vote" }).click();
      const approved = await page.getByText(/Approved at|Rejected at/).first().waitFor({ timeout: 4000 }).then(() => true, () => false);
      check(`[${theme}] quorum simulation returns a result`, approved);
    }
    if (shots && theme === "light") await page.screenshot({ path: join(out, `${theme}-runtime-${tab.toLowerCase().replace(/\s+/g, "-")}.png`) });
    await axe(page, `[${theme}] Runtime › ${tab}`);
  }

  // Activity: the demo log is a real hash chain.
  await openView(page, "Activity");
  await page.getByRole("button", { name: "Check the log" }).click();
  check(`[${theme}] audit chain verifies`, await page.getByText("The log is intact.").waitFor({ timeout: 4000 }).then(() => true, () => false));

  // Help: open a topic, then test the client connection.
  await openView(page, "Help");
  await page.getByRole("navigation", { name: "Help topics" }).getByRole("button", { name: "Using NEXUS with other apps" }).click();
  check(`[${theme}] help topic renders`, await page.getByRole("heading", { name: "Using NEXUS Engine with Popular Clients" }).waitFor({ timeout: 3000 }).then(() => true, () => false));
  await page.getByRole("tab", { name: "Connect a client" }).click();
  await page.getByRole("button", { name: "Test connection" }).click();
  check(`[${theme}] connection test reaches the proxy`, await page.getByText(/Proxy answers/).waitFor({ timeout: 4000 }).then(() => true, () => false));
  await axe(page, `[${theme}] Help › Connect a client`);

  // Settings: an argument change becomes a draft that "asks you" before saving.
  await openView(page, "Settings");
  await page.getByLabel("Extra arguments").first().fill("--log-json");
  await page.getByRole("button", { name: "Check changes" }).click();
  check(`[${theme}] settings flags argument changes as needing confirmation`, await page.getByText("Asks you").first().waitFor({ timeout: 3000 }).then(() => true, () => false));
  if (shots && theme === "light") await page.screenshot({ path: join(out, `${theme}-settings-draft.png`) });
  await axe(page, `[${theme}] Settings with draft`);
  await page.getByRole("button", { name: "Discard" }).click();

  const csp = await page.evaluate(() => window.__csp);
  report.cspViolations.push(...csp.map((c) => `[${theme}] ${c}`));
  await browser.close();
}

const preview = await startPreview();
try {
  await run("light");
  await run("dark");
} catch (e) {
  check("smoke run completed", false, e instanceof Error ? e.message.split("\n")[0] : String(e));
} finally {
  preview.kill();
}

check("no console errors", report.consoleErrors.length === 0, report.consoleErrors.slice(0, 3).join(" | "));
check("no page errors", report.pageErrors.length === 0, report.pageErrors.slice(0, 3).join(" | "));
check("no CSP violations", report.cspViolations.length === 0, report.cspViolations.slice(0, 3).join(" | "));
report.finishedAt = new Date().toISOString();
report.passed = report.checks.filter((c) => c.ok).length;
report.failed = report.checks.filter((c) => !c.ok).length;
writeFileSync(join(out, "report.json"), JSON.stringify(report, null, 2));
console.log(`\n${report.passed} passed, ${report.failed} failed · report: ${join(out, "report.json")}`);
process.exit(report.failed === 0 ? 0 : 1);
