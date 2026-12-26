#!/usr/bin/env node
/**
 * File: claude-ui/tests/keyboard-walk.mjs
 * Purpose: Walks through every view and every tab of the built interface with the Tab key alone (roadmap UIX-27), and
 *          fails when something can be clicked but not reached, when the focused thing does not show that it has the focus,
 *          when it is hidden behind something else, or when Tab gets stuck (WCAG 2.2: 2.1.1, 2.1.2, 2.4.7, 2.4.11).
 * Usage:   npm run build && node tests/keyboard-walk.mjs [--out <dir>] [--view <name>]
 *          --out <dir>    where to write keyboard.json; default: a new temporary folder.
 *          --view <name>  only this view, for a quick look while fixing something.
 * Inputs:  dist/, served by `vite preview` on 127.0.0.1:4178, which this script starts and stops; the demo bridge.
 * Outputs: keyboard.json with every screen and finding; exit code 0 without findings, 1 otherwise.
 * Security: the server listens on 127.0.0.1 only, and the page runs with its real Content-Security-Policy.
 * Dependencies: playwright (installed on the machine).
 */

import { spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const { chromium } = createRequire(import.meta.url)("playwright");
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const arg = (name) => (process.argv.includes(name) ? process.argv[process.argv.indexOf(name) + 1] : null);
const out = arg("--out") ? resolve(arg("--out")) : mkdtempSync(join(tmpdir(), "nexus-keyboard-"));
mkdirSync(out, { recursive: true });
const PORT = 4178;
const URL_BASE = `http://127.0.0.1:${PORT}/`;
const ALL = ["Home", "Chat", "Models", "Tools", "Workflows", "Memory", "Runtime", "API", "Connections", "Activity", "Help", "Settings", "Router", "Swarm & Graph", "Fourth mode", "IDE / ADE", "Studio", "Develop"];
const VIEWS = arg("--view") ? [arg("--view")] : ALL;
/** Windows over the page: the view, and the button that opens one. */
const WINDOWS = [["Chat", "New project"]];
/** More stops than any screen has; reaching it means that Tab goes round inside something. */
const MAX_STOPS = 600;

/** Runs in the page: marks what a mouse can use, and returns how many there are. */
function markTargets() {
  const seen = (el) => {
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && !el.closest("[inert],[aria-hidden=true],[hidden]") && el.checkVisibility({ opacityProperty: true });
  };
  // React keeps the handlers of an element in a property of the element, so a clickable <div> is found too.
  const handlers = (el) => el[Object.keys(el).find((k) => k.startsWith("__reactProps$")) ?? ""] ?? {};
  const native = "button,a[href],input,select,textarea,summary,[role=button],[role=tab],[role=switch],[role=checkbox],[role=radio],[role=link],[role=menuitem],[contenteditable=true]";
  for (const el of document.querySelectorAll("[data-kw]")) el.removeAttribute("data-kw");
  let n = 0;
  for (const el of document.querySelectorAll("body *")) {
    if (el.matches(":disabled,[aria-disabled=true]") || !seen(el)) continue;
    const usable = el.matches(native) || (handlers(el).onClick && !el.closest("label") && !el.querySelector(native) && !el.parentElement?.closest(native));
    if (usable) el.setAttribute("data-kw", String(n++));
  }
  return n;
}

/** Runs in the page: what has the focus now. */
function focused() {
  const el = document.activeElement;
  if (!el || el === document.body) return null;
  const look = (e) => {
    const s = getComputedStyle(e);
    return [s.outlineStyle === "none" ? "" : `${s.outlineStyle}${s.outlineWidth}${s.outlineColor}`, s.boxShadow, s.borderColor, s.backgroundColor, s.textDecorationLine].join("|");
  };
  // The ring may be drawn on the box around the field, up to three levels up.
  const around = [el, el.parentElement, el.parentElement?.parentElement, el.nextElementSibling].filter(Boolean);
  const withFocus = around.map(look).join("#");
  const r = el.getBoundingClientRect();
  const inWindow = r.bottom > 0 && r.right > 0 && r.top < innerHeight && r.left < innerWidth;
  const spots = [[0.5, 0.5], [0.1, 0.5], [0.9, 0.5], [0.5, 0.1], [0.5, 0.9]].map(([x, y]) => document.elementFromPoint(r.left + r.width * x, r.top + r.height * y));
  const covered = !spots.some((t) => t && (el.contains(t) || t.contains(el) || t.closest("label")?.contains(el)));
  const scrollers = el.scrollHeight > el.clientHeight || el.scrollWidth > el.clientWidth;
  const name = (el.getAttribute("aria-label") || el.labels?.[0]?.textContent || el.textContent || el.getAttribute("placeholder") || "").trim().replace(/\s+/g, " ").slice(0, 60);
  window.__kwLast = { el, around, withFocus, look };
  // Something drawn again since the marks were set has none, but is what a person can use.
  const usable = el.matches("button,a[href],input,select,textarea,summary,[role]") || el.matches("pre");
  return { mark: el.getAttribute("data-kw"), usable, what: `${el.tagName.toLowerCase()}${el.getAttribute("role") ? `[${el.getAttribute("role")}]` : ""}${el.className && typeof el.className === "string" ? `.${el.className.split(" ")[0]}` : ""} “${name}”`, inWindow, covered, scrollers, small: r.width < 1 || r.height < 1 };
}

/** Runs in the page after the focus moved on: did the last thing look different while it had the focus? */
function lookedFocused() {
  const last = window.__kwLast;
  if (!last || !last.el.isConnected) return true;
  return last.around.map(last.look).join("#") !== last.withFocus;
}

/** Runs in the page: marked things that Tab did not reach, apart from the members of a group that arrow keys move in. */
function notReached(reached) {
  const got = new Set(reached);
  const groups = "[role=tablist],[role=radiogroup],[role=listbox],[role=menu],[role=menubar],[role=toolbar],[role=tree],[role=grid],[role=treegrid]";
  const list = [];
  for (const el of document.querySelectorAll("[data-kw]")) {
    if (got.has(el.getAttribute("data-kw"))) continue;
    const g = el.closest(groups);
    if (g && [...g.querySelectorAll("[data-kw]")].some((m) => got.has(m.getAttribute("data-kw")))) continue;
    // A hidden file field is opened by the button beside it.
    if (el.matches("input[type=file].sr-only")) continue;
    // The small buttons of a field do what the arrow keys do in the field (components/pickers.tsx).
    if (el.matches(".combo-btn") && got.has(el.closest(".combo")?.querySelector("input")?.getAttribute("data-kw"))) continue;
    // Radio buttons of one name are one stop.
    if (el.matches("input[type=radio]") && [...document.getElementsByName(el.name)].some((m) => got.has(m.getAttribute("data-kw")))) continue;
    list.push(`${el.tagName.toLowerCase()}.${String(el.className).split(" ")[0]} “${(el.getAttribute("aria-label") || el.textContent || "").trim().replace(/\s+/g, " ").slice(0, 60)}”${el.tabIndex < 0 ? " (left out of the order)" : ""}`);
  }
  return list;
}

const findings = [];
const screens = [];

/** Waits until the screen has stopped changing for 300 ms (3 s at most), so that late lists are part of the walk. */
const settled = (page) =>
  page.evaluate(
    () =>
      new Promise((done) => {
        let quiet = setTimeout(done, 300);
        const watch = new MutationObserver(() => {
          clearTimeout(quiet);
          quiet = setTimeout(done, 300);
        });
        watch.observe(document.querySelector("#main") ?? document.body, { childList: true, subtree: true });
        setTimeout(done, 3000);
      }),
  );

/** One screen: presses Tab from the top until the focus leaves the page. */
async function walk(page, where) {
  const total = await page.evaluate(markTargets);
  // Start before the first stop.
  await page.evaluate(() => {
    document.activeElement?.blur?.();
    window.getSelection()?.removeAllRanges();
    window.__kwLast = null;
    const start = document.createElement("span");
    start.tabIndex = -1;
    document.body.prepend(start);
    start.focus();
    start.remove();
  });
  const reached = [];
  const add = (rule, what) => findings.push({ where, rule, what });
  let stops = 0;
  let before = null;
  let ended = false;
  for (; stops < MAX_STOPS; stops++) {
    await page.keyboard.press("Tab");
    if (before && !(await page.evaluate(lookedFocused))) add("no visible focus (2.4.7)", before.what);
    const now = await page.evaluate(focused);
    if (now === null || (now.mark !== null && now.mark === reached[0])) {
      ended = true;
      break;
    }
    if (now.mark !== null) reached.push(now.mark);
    if (!now.small && (!now.inWindow || now.covered)) add("focus is hidden (2.4.11)", now.what);
    if (now.mark === null && !now.scrollers && !now.usable) add("stop without a use", now.what);
    before = now;
  }
  if (!ended) add("Tab goes round and round (2.1.2)", before?.what ?? "");
  for (const w of await page.evaluate(notReached, reached)) add("cannot be reached (2.1.1)", w);
  screens.push({ where, targets: total, stops });
}

/** Text of the screens already walked: some views open the same screens as others. */
const seen = new Set();

/**
 * Walks the shown screen, or each tab of it when it has a row of tabs at this depth (tabs inside a tab included).
 * @param depth how many rows of tabs above are already chosen.
 */
async function everyTab(page, where, depth) {
  await settled(page);
  const row = page.locator("#main [role=tablist], #main ul:has(> li > .side-link)").nth(depth);
  const tabs = row.locator("[role=tab], .side-link");
  const names = (await row.count()) ? await tabs.allTextContents() : [];
  if (names.length === 0) {
    const text = await page.locator("#main").innerText();
    if (seen.has(text)) return;
    seen.add(text);
    return walk(page, where);
  }
  for (let i = 0; i < names.length; i++) {
    if (!(await tabs.nth(i).isVisible().catch(() => false)) || !(await tabs.nth(i).isEnabled())) continue;
    await tabs.nth(i).click();
    await everyTab(page, `${where} › ${names[i].trim()}`, depth + 1);
  }
}

/** A window over the page: the focus goes in, stays in, and returns to the button that opened it (2.1.2, 2.4.3). */
async function walkDialog(page, view, opener) {
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: view, exact: false }).first().click();
  await settled(page);
  const button = page.getByRole("button", { name: opener, exact: true }).first();
  const inside = () => page.evaluate(() => Boolean(document.activeElement?.closest("dialog,[role=dialog]")));
  await button.focus();
  await page.keyboard.press("Enter");
  await page.getByRole("dialog").waitFor({ timeout: 4000 });
  const where = `${view} › window “${opener}”`;
  if (!(await inside())) findings.push({ where, rule: "the focus does not go into the window (2.4.3)", what: opener });
  let out = 0;
  for (let i = 0; i < 60; i++) {
    await page.keyboard.press("Tab");
    // The browser's own frame is one stop of a modal window; the page behind it must never be one.
    if (await page.evaluate(() => document.activeElement !== document.body && !document.activeElement?.closest("dialog,[role=dialog]"))) out++;
  }
  if (out) findings.push({ where, rule: "the focus leaves the window (2.4.3)", what: opener });
  await page.keyboard.press("Escape");
  await page.waitForTimeout(150);
  if (await page.getByRole("dialog").isVisible().catch(() => false)) findings.push({ where, rule: "Escape does not close the window (2.1.2)", what: opener });
  else if (!(await button.evaluate((el) => el === document.activeElement))) findings.push({ where, rule: "the focus does not return (2.4.3)", what: opener });
  screens.push({ where, targets: 0, stops: 60 });
}

const child = spawn(process.execPath, [join(root, "node_modules/vite/bin/vite.js"), "preview", "--host", "127.0.0.1", "--port", String(PORT), "--strictPort"], { cwd: root, stdio: "ignore" });
let browser;
try {
  for (let i = 0; i < 100 && !(await fetch(URL_BASE).then((r) => r.ok, () => false)); i++) await new Promise((r) => setTimeout(r, 150));
  browser = await chromium.launch();
  // Four pages side by side; each takes the next view.
  const queue = [...VIEWS];
  const worker = async () => {
    const page = await (await browser.newContext({ viewport: { width: 1280, height: 860 }, reducedMotion: "reduce" })).newPage();
    await page.goto(URL_BASE);
    await page.getByText("Demo data").first().waitFor();
    // The runtime is off in a fresh demo, and most screens of it show only a start button then.
    await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Runtime" }).first().click();
    await page.getByRole("button", { name: "Start runtime" }).first().click({ timeout: 5000 });
    await page.waitForTimeout(500);
    for (let view = queue.shift(); view; view = queue.shift()) {
      await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: view, exact: false }).first().click();
      await page.getByRole("heading", { level: 1, name: view, exact: true }).waitFor({ timeout: 5000 });
      await page.waitForTimeout(400);
      if (view === "Settings") await page.getByRole("button", { name: "All", exact: true }).or(page.getByRole("radio", { name: "All", exact: true })).first().click();
      await everyTab(page, view, 0);
    }
  };
  const windows = async () => {
    const page = await (await browser.newContext({ viewport: { width: 1280, height: 860 }, reducedMotion: "reduce" })).newPage();
    await page.goto(URL_BASE);
    await page.getByText("Demo data").first().waitFor();
    for (const [view, opener] of WINDOWS) await walkDialog(page, view, opener);
  };
  await Promise.all([worker(), worker(), worker(), arg("--view") ? null : windows()]);
} finally {
  await browser?.close();
  child.kill();
}

// The frame around the views is on every screen, so one finding there is said once.
const once = new Map();
for (const f of findings) {
  const key = `${f.rule}|${f.what}`;
  const have = once.get(key);
  if (have) have.more++;
  else once.set(key, { ...f, more: 0 });
}
writeFileSync(join(out, "keyboard.json"), JSON.stringify({ screens, findings: [...once.values()] }, null, 2));
for (const f of once.values()) console.log(`FAIL  ${f.where}: ${f.rule}: ${f.what}${f.more ? ` (and on ${f.more} more)` : ""}`);
console.log(`${screens.length} screens, ${screens.reduce((n, s) => n + s.stops, 0)} stops, ${once.size} findings. Report: ${join(out, "keyboard.json")}`);
process.exit(once.size === 0 && screens.length > 0 ? 0 : 1);
