#!/usr/bin/env node
/**
 * File: claude-ui/tests/ui-smoke.mjs
 * Purpose: End-to-end smoke test of the built shared UI in a real Chromium, against the demo bridge: opens every
 *          view in light and dark themes, drives the main flows (chat, runtime tabs, audit check, help links,
 *          settings draft) and the first-run setup wizard (finish with a NEXUS Studio import, skip, and close a
 *          wizard opened again without saving), the Develop chat `@` palette and chat delete (NTI-38), the board's
 *          "Explain the changes" card (NTI-108), read-only mission runs (PRC-67: what the card says against what
 *          happens to a run, also with a proxy that does not confirm it), Models > Loaded (Eject on every row, Eject all),
 *          Develop › Teams with an answer that ends while its chat is closed, the installed community items (CSH-46/48:
 *          use, stop, remove, attach a skill in Develop; CSH-28: the signed test records of an item), and fails on console
 *          errors, page errors,
 *          Content-Security-Policy violations or serious/critical axe-core accessibility findings (WCAG 2.2 A/AA
 *          rule tags).
 * Usage:   npm run build && node tests/ui-smoke.mjs [--out <dir>] [--shots] [--only <part>]
 *          --out <dir>  where to write report.json (and screenshots with --shots); default: a new temp folder.
 *          --shots      also save one screenshot per view and theme.
 *          --only       one part: views-light, views-dark, flows-light or flows-dark. Each has its own port, so the four
 *                       can run at the same time.
 * Inputs:  dist/ (served by `vite preview` on 127.0.0.1:4173 (4174 to 4177 with --only), started and stopped by this script).
 * Outputs: report.json; exit code 0 when every check passed, 1 otherwise.
 * Security: the preview server binds to 127.0.0.1 only; the page runs with its real strict CSP (no bypass), so
 *           a CSP regression fails this test. axe-core is evaluated through the DevTools protocol, which the page
 *           CSP does not apply to, so no policy has to be relaxed for testing. The read-only-runs checks fail when
 *           the page calls a run sandboxed that the (demo) proxy did not confine, or shows the switch on when it is
 *           off (CWE-451, user interface misrepresentation of critical information).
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

// SECURITY: allow-listed part name; the port is fixed per part, so parts run side by side on loopback only (CWE-20).
const PARTS = ["views-light", "views-dark", "flows-light", "flows-dark"];
const onlyArg = args.indexOf("--only");
const only = onlyArg >= 0 ? args[onlyArg + 1] : null;
if (only !== null && !PARTS.includes(only)) {
  console.error(`--only takes one of: ${PARTS.join(", ")}`);
  process.exit(2);
}
const PORT = 4173 + (only === null ? 0 : 1 + PARTS.indexOf(only));
const URL_BASE = `http://127.0.0.1:${PORT}/`;
const AXE = readFileSync(join(root, "node_modules/axe-core/axe.min.js"), "utf8");
const VIEWS = ["Home", "Chat", "Models", "Tools", "Workflows", "Memory", "Runtime", "API", "Connections", "Activity", "Help", "Settings", "Router", "Swarm & Graph", "Fourth mode", "IDE / ADE"];

/** Starts `vite preview` and resolves once it answers. */
async function startPreview() {
  const child = spawn(process.execPath, [join(root, "node_modules/vite/bin/vite.js"), "preview", "--host", "127.0.0.1", "--port", String(PORT), "--strictPort"], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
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
  // Let finite CSS animations end first (at most 1 s): a toast that is still fading in has a lower opacity, so axe
  // measured its text below 4.5:1 once (run 2026-12-13_021615Z). Endless ones (spinners) are not waited for.
  await page.evaluate(() =>
    Promise.race([
      Promise.all(
        document
          .getAnimations()
          .filter((a) => Number.isFinite(a.effect?.getComputedTiming().endTime ?? Infinity))
          .map((a) => a.finished.catch(() => undefined)),
      ),
      new Promise((done) => setTimeout(done, 1000)),
    ]),
  );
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

/** Resolves true once the locator is visible, false after `timeout` ms. */
const shows = (locator, timeout = 4000) => locator.waitFor({ timeout }).then(() => true, () => false);
/** Resolves true once the locator is gone, false after `timeout` ms. */
const hides = (locator, timeout = 4000) => locator.first().waitFor({ state: "hidden", timeout }).then(() => true, () => false);

/**
 * The "Read-only runs" card on Workflows › Missions (PRC-67).
 * @param page the Playwright page, with the Missions tab open.
 * @returns `sw`, the switch "Run missions with read-only tools only"; `alert`, the card's warning, which is only there after a
 *          run the proxy did not confirm as sandboxed; and `says(checked, word)`, which resolves true once the
 *          switch is `checked` (true or false) and the card's badge says `word` and no other state word ("Off",
 *          "On" or "Not confirmed"), false after 4 s.
 * Security: both the switch state and the text a person reads are checked together, so a card whose switch and
 *           badge disagree fails (CWE-451).
 */
function sandboxCard(page) {
  const card = page.locator("section.card").filter({ has: page.getByRole("heading", { level: 3, name: "Read-only runs", exact: true }) });
  const name = "Run missions with read-only tools only";
  return {
    sw: card.getByRole("switch", { name }),
    alert: card.getByRole("alert"),
    says: async (checked, word) =>
      (await shows(card.getByRole("switch", { name, checked }))) &&
      (await shows(card.getByText(word, { exact: true }))) &&
      (await card.getByText(/^(Off|On|Not confirmed)$/).count()) === 1,
  };
}

/**
 * Opens a page in its own browser context that records console errors, page errors and CSP violations.
 * Each context starts with fresh demo data, so flows do not depend on each other.
 */
async function newPage(browser, theme, viewport = { width: 1280, height: 860 }) {
  const context = await browser.newContext({ viewport, deviceScaleFactor: 1, colorScheme: theme });
  const page = await context.newPage();
  await page.addInitScript(() => {
    window.__csp = [];
    document.addEventListener("securitypolicyviolation", (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
  });
  page.on("console", (m) => m.type() === "error" && report.consoleErrors.push(`[${theme}] ${m.text()}`));
  page.on("pageerror", (e) => report.pageErrors.push(`[${theme}] ${e.message}`));
  return page;
}

/** Adds the page's recorded CSP violations to the report. */
async function collectCsp(page, theme) {
  const csp = await page.evaluate(() => window.__csp);
  report.cspViolations.push(...csp.map((c) => `[${theme}] ${c}`));
}

async function run(theme) {
  const browser = await chromium.launch();
  const page = await newPage(browser, theme);

  await page.goto(URL_BASE);
  await page.getByText("Demo data").first().waitFor();
  check(`[${theme}] app loads with demo banner`, true);

  for (const view of VIEWS) {
    await openView(page, view);
    await page.waitForTimeout(350);
    if (shots) await page.screenshot({ path: join(out, `${theme}-${view.toLowerCase().replace(" / ", "-")}.png`), fullPage: false });
    await axe(page, `[${theme}] ${view}`);
  }

  // The whole menu can be reached with the mouse wheel, and its footer stays. Playwright's own click cannot show a fault
  // here: it also scrolls a box that a person cannot scroll (overflow: hidden cut off Settings until 2026-12-26).
  const menu = page.getByRole("navigation", { name: "Main" });
  const hit = (name) =>
    menu.getByRole("button", { name, exact: false }).last().evaluate((button) => {
      const box = button.getBoundingClientRect();
      return button.contains(document.elementFromPoint(box.x + box.width / 2, box.y + box.height / 2));
    });
  await menu.hover();
  await page.mouse.wheel(0, -100_000);
  await page.waitForTimeout(200);
  const atTop = [await hit("Home"), await hit("Collapse")];
  await page.mouse.wheel(0, 100_000);
  await page.waitForTimeout(200);
  const atEnd = [await hit("Activity"), await hit("Help"), await hit("Settings"), await hit("Collapse")];
  check(`[${theme}] the mouse wheel reaches every entry of the menu`, [...atTop, ...atEnd].every(Boolean), `top ${atTop}, end ${atEnd}`);

  // Models › Loaded: every loaded model has its own Eject button, and ejecting takes the row away.
  await openView(page, "Models");
  await page.getByRole("tab", { name: "Loaded", exact: true }).click();
  const loaded = page.getByTestId("loaded-models");
  const ejects = loaded.getByRole("button", { name: /^Eject / });
  await shows(ejects.first());
  const before = await ejects.count();
  check(`[${theme}] every loaded model has an Eject button`, before > 1 && before === (await loaded.locator("strong").count()), `${before} models`);
  await axe(page, `[${theme}] Models › Loaded`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-models-loaded.png`), fullPage: false });
  const first = (await ejects.first().getAttribute("aria-label")) ?? "";
  await ejects.first().click();
  check(`[${theme}] ejecting takes the model off the list`, (await hides(loaded.getByRole("button", { name: first, exact: true }))) && (await ejects.count()) === before - 1, first);
  await page.getByRole("button", { name: "Eject all" }).or(ejects.first()).first().click();
  check(`[${theme}] nothing is left after ejecting all`, await shows(loaded.getByText("No model is loaded")));

  // Chat: a streamed demo reply arrives.
  await openView(page, "Chat");
  const composer = page.getByRole("textbox").last();
  await composer.fill("hello from the smoke test");
  await composer.press("Enter");
  const reply = await page.getByText("Here is what NEXUS did").first().waitFor({ timeout: 8000 }).then(() => true, () => false);
  check(`[${theme}] chat streams a reply`, reply);
  // PC finding MM-4: the message just sent offers "Edit and resend" once the reply has finished (no reopen needed).
  const editBtn = page.getByRole("button", { name: "Edit and resend" });
  check(`[${theme}] a just-sent message offers Edit and resend`, await editBtn.first().waitFor({ timeout: 8000 }).then(() => true, () => false));

  // UIX-22: going back shows what would go, removes it, and gives it back.
  await page.getByRole("button", { name: "Go back to here" }).first().click();
  const goes = await page.getByRole("list", { name: "Messages that go" }).locator("li").count();
  await axe(page, `[${theme}] Chat › Go back to here`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-chat-go-back.png`) });
  await page.getByRole("dialog").getByRole("button", { name: "Go back", exact: true }).click();
  const replies = page.getByText("Here is what NEXUS did");
  const gone = await replies.first().waitFor({ state: "detached", timeout: 4000 }).then(() => true, () => false);
  await page.getByRole("button", { name: "Put it back" }).click();
  check(`[${theme}] Chat › go back removes ${goes} and Put it back returns it`, goes >= 1 && gone && (await replies.first().waitFor({ timeout: 4000 }).then(() => true, () => false)));
  await page.getByRole("button", { name: "Who wrote what" }).click();
  await axe(page, `[${theme}] Chat › Who wrote what`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-chat-writers.png`) });
  check(`[${theme}] Chat › Who wrote what lists you`, await page.getByRole("dialog").getByText("You", { exact: true }).first().isVisible());
  await page.keyboard.press("Escape");

  // UIX-19: make a project and see that new chats belong to it.
  await page.getByRole("button", { name: "New project" }).click();
  const project = page.getByRole("dialog");
  await project.locator("#proj-name").fill("Holiday plans");
  await project.locator("#proj-starter").selectOption({ index: 1 });
  await project.locator('input[type="file"]').setInputFiles({ name: "wishes.txt", mimeType: "text/plain", buffer: Buffer.from("Near the sea.") });
  check(`[${theme}] Chat project takes a file`, await shows(project.getByText("wishes.txt")));
  await axe(page, `[${theme}] Chat › Project`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-chat-project.png`) });
  await project.getByRole("button", { name: "Save project" }).click();
  check(`[${theme}] Chat project is saved and chosen`, await shows(page.locator("select").filter({ hasText: "Holiday plans" }).first()));
  await page.locator("select").filter({ hasText: "Holiday plans" }).first().selectOption({ index: 0 });

  // Narrator needs to hear which Mode and Tier are chosen (F10): each is a group of toggle buttons with aria-pressed.
  for (const group of ["Chat mode", "Quality tier"]) {
    const g = page.getByRole("group", { name: group });
    const pressed = await g.locator('button[aria-pressed="true"]').count();
    const total = await g.locator("button[aria-pressed]").count();
    check(`[${theme}] ${group}: ${total} toggle buttons, exactly one pressed`, total >= 3 && pressed === 1);
  }

  // Chat Workspace: attach the demo folder, add a file to the message, review and save an edit.
  await page.getByRole("button", { name: "Workspace: files from a folder" }).click();
  await page.getByLabel("Attach a folder").fill("/home/you/projects/demo-project");
  await page.getByRole("button", { name: "Attach", exact: true }).click();
  await page.getByRole("button", { name: "src/main.py" }).click();
  check(`[${theme}] workspace reads a file`, await page.getByText("def greet(name):").first().waitFor({ timeout: 4000 }).then(() => true, () => false));
  await axe(page, `[${theme}] Chat › Workspace`);
  // Scoped to the Workspace drawer: the streamed chat answer behind it has its own "Edit" button (NTI-31..37).
  await page.getByRole("dialog").getByRole("button", { name: "Edit", exact: true }).click();
  await page.getByLabel("New text").fill("def greet(name):\n    return f\"Hi, {name}\"\n");
  await page.getByRole("button", { name: "Show change" }).click();
  check(`[${theme}] workspace shows the change before saving`, await page.getByText("-    # TODO: say more").first().waitFor({ timeout: 4000 }).then(() => true, () => false));
  await page.getByRole("button", { name: "Save…" }).click();
  check(`[${theme}] workspace saves after review`, await page.getByText("Saved src/main.py").first().waitFor({ timeout: 4000 }).then(() => true, () => false));
  await page.keyboard.press("Escape");

  // API playground: run a read-only request and see the curl command.
  await openView(page, "API");
  await page.getByRole("button", { name: "metricsTokens" }).click();
  await page.getByRole("button", { name: "Run", exact: true }).click();
  check(`[${theme}] API playground runs a request`, await page.getByText(/"saved_tokens": 78100/).first().waitFor({ timeout: 4000 }).then(() => true, () => false));
  check(`[${theme}] API playground shows a loopback curl command`, await page.getByText(/curl -s 'http:\/\/127\.0\.0\.1:11435\/nexus\/metrics\/tokens/).first().waitFor({ timeout: 2000 }).then(() => true, () => false));
  {
    // The endpoint-family filter announces which family is chosen (Windows re-test finding).
    const g = page.getByRole("group", { name: "Endpoint family" });
    check(`[${theme}] API filter: 5 toggle buttons, "All" pressed`, (await g.locator("button[aria-pressed]").count()) === 5 && (await g.getByRole("button", { name: "All", pressed: true }).count()) === 1);
    await g.getByRole("button", { name: "Models & Build" }).click();
    check(`[${theme}] API filter: choosing a family moves the pressed state`, (await g.getByRole("button", { name: "Models & Build", pressed: true }).count()) === 1 && (await g.getByRole("button", { name: "All", pressed: true }).count()) === 0);
    await g.getByRole("button", { name: "All" }).click();
    await page.mouse.move(0, 0);
    await page.waitForTimeout(400); // let the hover colour transition finish before the contrast scan
  }
  await axe(page, `[${theme}] API`);

  // Tools › Share: the tool-share connector (Phase 10); nothing can start before the local tools are listed.
  await openView(page, "Tools");
  await page.getByRole("tab", { name: "Share", exact: true }).click();
  check(`[${theme}] tool sharing shows its form and starts nothing by itself`, (await page.getByText("Share tools into a P2P-AI project").first().isVisible()) && (await page.getByRole("button", { name: "Start sharing" }).isDisabled()));
  await axe(page, `[${theme}] Tools › Share`);

  // Workflows › Missions: save a template workflow, make a mission with a check, run it and see the verdict.
  await openView(page, "Workflows");
  await page.getByRole("tab", { name: /Templates/ }).click();
  await page.getByRole("button", { name: "Use template" }).first().click();
  await page.getByRole("button", { name: "Save", exact: true }).click();
  await page.getByRole("tab", { name: /Missions/ }).click();
  await page.getByLabel("Goal").fill("The router finds a tool");
  await page.getByRole("button", { name: "Save mission" }).click();
  await page.getByRole("button", { name: "Run and check" }).first().click();
  check(`[${theme}] mission run shows a verdict`, await page.getByText(/^(Passed|Not passed) /).first().waitFor({ timeout: 6000 }).then(() => true, () => false));
  // Read-only runs (PRC-67, commit 101113474): the switch can be used since 2026-12-16 (before that it was a
  // disabled placeholder, which this check used to assert). With fresh demo data nothing has turned it on, so the
  // card must show exactly that state: a usable switch that is not checked, the word "Off", and no warning. What
  // "On" does to a run is checked in sandboxedRuns() below.
  {
    const sandbox = sandboxCard(page);
    check(`[${theme}] read-only runs are shown off`, (await sandbox.says(false, "Off")) && (await sandbox.sw.isEnabled()) && (await sandbox.alert.count()) === 0);
  }
  await axe(page, `[${theme}] Workflows › Missions`);

  // UIX-11: a feature that is off leads to its switch; its values show only while it is on, and a stored key is named.
  await openView(page, "Settings");
  await page.getByRole("radio", { name: "All", exact: true }).or(page.getByRole("button", { name: "All", exact: true })).first().click();
  await page.getByRole("button", { name: "Extra features", exact: true }).click();
  const artex = page.getByRole("switch", { name: "ARTEX", exact: true });
  const startsOff = !(await artex.isChecked()) && (await page.getByLabel("ARTEX address").count()) === 0;
  await artex.click();
  await page.getByLabel("ARTEX address").fill("http://example.com");
  check(`[${theme}] Settings › Extra features: off at first, then refuses an open address`, startsOff && (await shows(page.getByText("This value must use https:// unless it is on this computer."))));
  await axe(page, `[${theme}] Settings › Extra features`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-extras.png`), fullPage: true });
  await page.getByRole("button", { name: "Discard", exact: true }).click();

  // Connections: add a P2P-AI gateway, switch Connections on, test it; the node helper checks the proxy.
  await openView(page, "Connections");
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await page.getByLabel("Name").fill("Lab gateway");
  await page.getByLabel("Address").fill("https://gateway.example.net");
  await page.getByRole("button", { name: "Save…" }).click();
  check(`[${theme}] connection is saved`, await page.getByText("https://gateway.example.net").first().waitFor({ timeout: 4000 }).then(() => true, () => false));
  await page.getByRole("switch", { name: "Let the app contact the services in Connections" }).click();
  await page.getByRole("button", { name: "Test", exact: true }).click();
  check(`[${theme}] connection test lists models`, await page.getByText(/2 models: llama3\.2:3b/).first().waitFor({ timeout: 4000 }).then(() => true, () => false));
  await page.getByRole("button", { name: "Check this app's proxy" }).click();
  check(`[${theme}] node helper reports the proxy's profile state`, await page.getByText(/does not run the P2P-AI profile/).first().waitFor({ timeout: 4000 }).then(() => true, () => false));
  await axe(page, `[${theme}] Connections`);

  // Runtime: start it and visit every tab.
  await openView(page, "Runtime");
  await page.getByRole("button", { name: "Start runtime" }).click();
  await page.getByRole("tab", { name: "Overview" }).waitFor({ timeout: 5000 });
  for (const tab of ["Overview", "Device tuner", "Governor", "Sessions", "Shared skills", "Safeguards", "Quorums", "P2P peers", "State commits"]) {
    await page.getByRole("tab", { name: tab }).click();
    await page.waitForTimeout(200);
    if (tab === "Device tuner") {
      await page.getByRole("button", { name: "Estimate" }).click();
      const disclaimer = await page.getByText("Analytic hardware memory/storage roofline upper bound only").waitFor({ timeout: 4000 }).then(() => true, () => false);
      check(`[${theme}] tuner shows the runtime's disclaimer verbatim`, disclaimer);
    }
    if (tab === "Shared skills") {
      // Honest preview: no mesh is set up here, so nothing can be made; a file can still be looked into.
      check(`[${theme}] Shared skills says what is missing and still takes a file`, (await shows(page.getByText("Sharing in a team is not set up"))) && (await page.getByLabel("Skill file").isEnabled()));
    }
    if (tab === "Quorums") {
      await page.getByRole("button", { name: "Simulate a vote" }).click();
      const approved = await page.getByText(/Approved at|Rejected at/).first().waitFor({ timeout: 4000 }).then(() => true, () => false);
      check(`[${theme}] quorum simulation returns a result`, approved);
    }
    if (shots && theme === "light") await page.screenshot({ path: join(out, `${theme}-runtime-${tab.toLowerCase().replace(/\s+/g, "-")}.png`) });
    await axe(page, `[${theme}] Runtime › ${tab}`);
  }

  // Models > Backends & Stores with the runtime running (F11): the taxonomy uses the runtime's real shape and
  // the window must not blank (React error #31).
  await openView(page, "Models");
  await page.getByRole("tab", { name: "Backends & Stores" }).click();
  check(`[${theme}] Backends & Stores shows the taxonomy formats`, await page.getByText("Known formats and capabilities").waitFor({ timeout: 4000 }).then(() => true, () => false));
  check(`[${theme}] Backends & Stores: the window is still there`, (await page.getByRole("tab", { name: "Installed" }).count()) === 1 && (await page.getByRole("alert").filter({ hasText: "hit a problem" }).count()) === 0);
  await axe(page, `[${theme}] Models › Backends & Stores`);

  // Activity: the demo log is a real hash chain.
  await openView(page, "Activity");
  await page.getByRole("button", { name: "Check the log" }).click();
  check(`[${theme}] audit chain verifies`, await page.getByText("The log is intact.").waitFor({ timeout: 4000 }).then(() => true, () => false));

  // UIX-13: background work in one list; stopping it and trying a failed one again.
  await page.getByRole("tab", { name: "Running" }).click();
  await page.getByRole("button", { name: "Stop: Convert a model" }).click();
  check(`[${theme}] Running: a stopped job can be tried again`, await shows(page.getByRole("button", { name: "Try again: Convert a model" })));
  await axe(page, `[${theme}] Activity › Running`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-activity-running.png`) });

  // UIX-16: the training data, its filter, one row, and taking a source out.
  await openView(page, "Memory");
  await page.getByRole("tab", { name: "Training data" }).click();
  check(`[${theme}] Training data: markup in a row stays text`, await shows(page.getByText("<b>17 is prime.</b>")));
  await axe(page, `[${theme}] Memory › Training data`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-training-data.png`) });
  await page.getByRole("button", { name: "Show the whole row" }).first().click();
  check(`[${theme}] Training data: a row shows the answer that failed`, await shows(page.getByText("a - b", { exact: false })));
  await axe(page, `[${theme}] Memory › Training row`);
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: "Remove this source" }).nth(1).click();
  await page.getByRole("dialog").getByRole("button", { name: "Remove", exact: true }).click();
  check(`[${theme}] Training data: a source is gone with all its rows`, (await hides(page.getByText("5050", { exact: false }))) && (await page.getByText("17 is prime").count()) === 0);
  await page.getByLabel("File", { exact: true }).fill("../x.csv");
  check(`[${theme}] Training data: a file outside the models folder is refused`, (await shows(page.getByText("must be inside the models folder", { exact: false }))) && (await page.getByRole("button", { name: "Check the file" }).isDisabled()));

  // UIX-14, UIX-15: the gallery, and a start from one of its pictures.
  await openView(page, "Studio");
  await page.getByRole("tab", { name: "Gallery" }).click();
  check(`[${theme}] Gallery shows a picture`, await shows(page.locator(".gallery img").first()));
  await axe(page, `[${theme}] Studio › Gallery`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-gallery.png`) });
  // UIX-38: a JPEG cannot hold the mark, so it is refused by its bytes, whatever its name says.
  await page.getByLabel("File to check").setInputFiles({ name: "a.png", mimeType: "image/png", buffer: Buffer.from([0xff, 0xd8, 0xff, 0xe0]) });
  check(`[${theme}] Gallery: a file that cannot hold the mark is not checked`, await shows(page.getByText("Only PNG, GIF and WAV files can hold the mark.", { exact: false })));
  for (const n of [0, 1]) await page.getByRole("checkbox", { name: /^Compare / }).nth(n).check();
  await page.getByRole("button", { name: "Compare (2 of 2)" }).click();
  check(`[${theme}] Gallery compares two pictures`, await shows(page.getByRole("dialog", { name: "Compare" }).locator("img").nth(1)));
  await page.keyboard.press("Escape");
  await page.getByRole("button", { name: /Open Picture/ }).first().click();
  await page.getByRole("button", { name: "Check where it came from" }).click();
  check(`[${theme}] Gallery checks the origin`, await shows(page.getByText("Made by NEXUS on this computer.", { exact: false })));
  await axe(page, `[${theme}] Studio › Picture`);
  await page.getByRole("button", { name: "Change this picture" }).click();
  check(`[${theme}] Studio starts from the chosen picture`, await shows(page.getByAltText("The picture to start from")));
  await page.locator("#studio-image-prompt").fill("the same place in winter");
  await page.locator("summary", { hasText: "More settings" }).first().click();
  check(`[${theme}] Studio is ready to change it`, await page.getByRole("button", { name: "Change picture", exact: true }).isEnabled());
  await axe(page, `[${theme}] Studio › Image`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-studio-image.png`) });

  // UIX-14: a photo from this computer is changed only with a consent record. UIX-23: text from a picture.
  const photo = { name: "me.png", mimeType: "image/png", buffer: Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==", "base64") };
  await page.getByRole("button", { name: "A photo from this computer" }).click();
  await page.getByLabel("Photo file").setInputFiles(photo);
  check(`[${theme}] Studio shows the photo`, await shows(page.getByAltText("The photo to start from")));
  check(`[${theme}] Studio waits for a consent`, await page.getByRole("button", { name: "Change picture", exact: true }).isDisabled());
  await page.getByRole("button", { name: "Record a consent…" }).click();
  const consent = page.getByRole("dialog", { name: "Record a consent" });
  await consent.locator("#consent-who").fill("Me");
  await consent.locator("#consent-what").fill("Change this picture for private use");
  check(`[${theme}] an unwritten consent is not recorded`, await consent.getByRole("button", { name: "Record", exact: true }).isDisabled());
  await consent.getByRole("checkbox").check();
  await axe(page, `[${theme}] Studio › Consent`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-studio-consent.png`) });
  await consent.getByRole("button", { name: "Record", exact: true }).click();
  check(`[${theme}] Studio offers to take the consent back`, await shows(page.getByRole("button", { name: "Take it back…" })));
  check(`[${theme}] Studio changes a photo with a consent`, await page.getByRole("button", { name: "Change picture", exact: true }).isEnabled());
  if (shots) await page.screenshot({ path: join(out, `${theme}-studio-photo.png`) });
  await page.getByRole("button", { name: "Take it back…" }).click();
  check(`[${theme}] a consent that was taken back no longer counts`, await shows(page.locator("#studio-consent").filter({ hasText: "None recorded yet" })));
  await page.getByLabel("Picture with text").setInputFiles(photo);
  check(`[${theme}] the preview makes up no text`, await shows(page.getByText("No text was read.")));

  // UIX-25: the models Studio needs, a licence that must be accepted first, and a download in sight.
  await page.locator("summary", { hasText: "Music" }).first().scrollIntoViewIfNeeded();
  await page.getByRole("button", { name: "Get Music" }).click();
  const licence = page.getByRole("dialog", { name: /Licence of/ });
  check(`[${theme}] Studio says what the licence asks`, await shows(licence.getByText("Not for commercial use", { exact: false })));
  check(`[${theme}] Studio waits for the licence tick`, await licence.getByRole("button", { name: /^Get / }).isDisabled());
  await axe(page, `[${theme}] Studio › Licence`);
  await licence.getByRole("checkbox").check();
  await licence.getByRole("button", { name: /^Get / }).click();
  check(`[${theme}] Studio shows the download`, await shows(page.getByRole("button", { name: "Pause Music" })));
  await axe(page, `[${theme}] Studio › Models`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-studio-models.png`) });

  // UIX-17: a memory limit for models; it is one setting, so Extra features shows the same value.
  await openView(page, "Runtime");
  await page.locator("#rt-memory-limit").fill("8");
  await page.getByRole("button", { name: "Set limit" }).click();
  check(`[${theme}] the memory limit is set`, await shows(page.getByText("8 GB for all loaded models together")));
  await axe(page, `[${theme}] Runtime › Memory for models`);

  // UIX-20: a conversion below the quality limit is not saved, says so, and can be kept.
  await openView(page, "Models");
  await page.getByRole("tab", { name: "Model Workshop" }).click();
  await page.locator("#ws-model").selectOption({ index: 1 });
  await page.locator("#ws-policy").selectOption("ternary-all");
  await page.getByRole("button", { name: "Convert", exact: true }).last().click();
  const keep = page.getByRole("button", { name: /^Keep it anyway: / });
  check(`[${theme}] a conversion below the quality limit is not saved and says why`, (await shows(page.getByText("Quality 0.912, below the limit of 0.97."))) && (await shows(keep)));
  await axe(page, `[${theme}] Model Workshop › Convert, held`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-convert-held.png`) });
  await keep.click();
  check(`[${theme}] "Keep it anyway" converts it again and keeps it`, await shows(page.getByLabel("Conversion queue").getByText("completed")));

  // UIX-23: the add-ons of a model are listed in the Workshop and chosen in a chat.
  await page.getByRole("button", { name: "Train LoRA" }).click();
  check(`[${theme}] the Workshop lists the add-ons for chats`, await shows(page.getByRole("button", { name: "Remove Friendly tone (demo)" })));
  await axe(page, `[${theme}] Model Workshop › Add-ons for chats`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-add-ons.png`), fullPage: true });
  // UIX-38: the parts of a combined model are changed, and the change is undone.
  await page.getByRole("button", { name: "Bundle .nxm" }).click();
  await page.locator("#cm-name").fill("vision-helper.nxm");
  await page.getByRole("button", { name: "Open", exact: true }).click();
  const partsOf = page.getByRole("table").filter({ hasText: "Main model" });
  check(`[${theme}] a combined model shows its parts, and the main model stays`, (await shows(partsOf.getByText("friendly-tone.gguf"))) && (await page.getByRole("button", { name: /^Take out qwen/ }).isDisabled()));
  await page.locator("#cm-file").fill("notes.gguf");
  await page.locator("#cm-role").selectOption("data");
  await page.getByRole("button", { name: "Add part" }).click();
  check(`[${theme}] a file becomes a part`, await shows(partsOf.getByText("notes.gguf")));
  await axe(page, `[${theme}] Model Workshop › Change a combined model`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-combined-model.png`), fullPage: true });
  await page.getByRole("button", { name: "Undo last change" }).click();
  await partsOf.getByText("notes.gguf").waitFor({ state: "detached", timeout: 5000 }).catch(() => undefined);
  check(`[${theme}] the last change is undone`, (await partsOf.getByText("notes.gguf").count()) === 0);
  await page.getByRole("button", { name: "Train LoRA" }).click();
  // UIX-07: a file box is filled from the Browse window; typing stays possible.
  await page.getByRole("button", { name: "Browse… LoRA training data" }).click();
  check(`[${theme}] Browse fills a file box`, await shows(page.getByLabel("LoRA training data", { exact: true }).and(page.locator('[value*="demo-model"]'))));
  await openView(page, "Chat");
  await page.getByLabel("Add-on", { exact: true }).selectOption({ label: "Friendly tone (demo)" });
  check(`[${theme}] a chat can choose an add-on of its model`, (await page.getByLabel("Add-on", { exact: true }).inputValue()).length === 64);
  await axe(page, `[${theme}] Chat › Add-on`);

  // UIX-24: a template runs as a small form, without the builder.
  await openView(page, "Workflows");
  await page.getByRole("tab", { name: /Templates/ }).click();
  await page.getByRole("button", { name: "Run Tools, then context" }).click();
  await page.getByLabel("What do you want to do? *").fill("read a spreadsheet");
  await axe(page, `[${theme}] Workflows › Run form`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-workflow-form.png`) });
  await page.getByRole("button", { name: "Run", exact: true }).click();
  check(`[${theme}] a workflow runs from its form`, await shows(page.getByRole("heading", { name: "Result" })));

  // UIX-18: schedule a task, pause it and remove it.
  await openView(page, "Workflows");
  await page.getByRole("tab", { name: "Scheduled" }).click();
  await page.getByRole("button", { name: "Summarise notes" }).click();
  await page.locator("#schedule-folder").fill("/home/demo/notes");
  await page.locator("#schedule-every").selectOption("6h");
  await page.getByRole("button", { name: "Schedule it…" }).click();
  check(`[${theme}] a scheduled task is listed`, await shows(page.getByText("Next due now")));
  await axe(page, `[${theme}] Workflows › Scheduled`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-scheduled.png`) });
  await page.getByRole("button", { name: /^Pause: / }).click();
  check(`[${theme}] a scheduled task pauses`, await shows(page.getByText("Paused", { exact: true })));
  await page.getByRole("button", { name: /^Remove: / }).click();
  check(`[${theme}] a scheduled task is removed`, await shows(page.getByText("Nothing is scheduled")));

  // An option is never "visible" to the browser test, so this waits until it is the chosen one.
  const chosen = (text) => page.locator("select option:checked", { hasText: text }).first().waitFor({ state: "attached", timeout: 5_000 }).then(() => true, () => false);
  // UIX-18: make an agent, give it a one-time task, and chat with it.
  await page.getByRole("tab", { name: "My agents" }).click();
  await page.getByRole("button", { name: /^Folder guide/ }).click();
  await page.locator("#agent-name").fill("Notes guide");
  await axe(page, `[${theme}] Workflows › My agents`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-agent-form.png`), fullPage: true });
  await page.getByRole("button", { name: "Save agent" }).click();
  await page.getByRole("button", { name: "Give a task to Notes guide" }).click();
  check(`[${theme}] the task form starts with the agent`, await chosen("Only once") && (await page.locator("#schedule-agent").inputValue()) === "my-notes-guide");
  await page.getByRole("button", { name: "Summarise notes" }).click();
  await page.locator("#schedule-folder").fill("/home/demo/notes");
  if (shots) await page.screenshot({ path: join(out, `${theme}-agent-task.png`), fullPage: true });
  await page.getByRole("button", { name: "Start it…" }).click();
  check(`[${theme}] a task for an agent is listed`, await shows(page.getByText(/Notes guide · one time/)));
  await page.getByRole("button", { name: /^Remove: / }).click();
  await page.getByRole("tab", { name: "My agents" }).click();
  await page.getByRole("button", { name: "Chat with Notes guide" }).waitFor();
  if (shots) await page.screenshot({ path: join(out, `${theme}-agents.png`) });
  await page.getByRole("button", { name: "Chat with Notes guide" }).click();
  check(`[${theme}] an agent opens as a chat project`, await chosen("Notes guide"));

  // Swarm: the community publish wizard (CSH-10): check a folder, see what is removed, consent, sign.
  await openView(page, "Swarm & Graph");
  for (const [label, value] of [["Folder", "/data/sql-helper"], ["Name", "sql-helper"], ["Title", "SQL helper"], ["Summary", "Writes careful SQL."], ["Licence", "MIT"]])
    await page.locator(`#publish-${label === "Folder" ? "source" : label.toLowerCase()}`).fill(value);
  const checkFolder = page.getByRole("button", { name: "Check folder" });
  check(`[${theme}] publish: no check before a kind is picked`, await checkFolder.isDisabled());
  await page.locator("#publish-kind").selectOption("skill");
  await checkFolder.click();
  check(`[${theme}] publish: the review names file, line and kind`, await shows(page.getByText("line 3: access token")));
  const signIt = page.getByRole("button", { name: "Sign package" });
  check(`[${theme}] publish: signing waits for consent to the cleaned copy`, await signIt.isDisabled());
  await axe(page, `[${theme}] Swarm › Publish review`);
  if (shots) await page.getByLabel("Review", { exact: true }).screenshot({ path: join(out, `${theme}-publish-review.png`) });
  await page.locator("#publish-title").fill("SQL helper 2");
  check(`[${theme}] publish: an edit drops the review`, await hides(signIt));
  await checkFolder.click();
  await page.getByRole("switch", { name: "Publish the cleaned copy" }).click();
  await signIt.click();
  check(`[${theme}] publish: the signed package is shown`, await shows(page.getByText("sql-helper-1.0.0 is signed")));

  // Swarm: every Community button can be seen (CSH-PC-3 found an invisible "Show README" on the PC).
  await page.getByRole("button", { name: "Search", exact: true }).click();
  check(`[${theme}] community: a pack shows the hub commons' replay votes`, await shows(page.getByText("Hub commons: 9 of 10 replays worked")));
  const showReadme = page.getByRole("button", { name: "Show README" }).first();
  const box = (await shows(showReadme)) ? await showReadme.boundingBox() : null;
  check(`[${theme}] community: "Show README" has visible text`, !!box && box.width > 60 && (await showReadme.innerText()).trim() === "Show README");
  await showReadme.click();
  check(`[${theme}] community: the README opens and the button turns to Hide`, (await shows(page.getByText("Ask for a query in plain words."))) && (await shows(page.getByRole("button", { name: "Hide README" }))));
  // CSH-44/45: the extra search filters open, and an adapter listing is graded against the person's own models.
  await page.getByRole("button", { name: "More filters", exact: true }).click();
  check(
    `[${theme}] community: "More filters" shows the fit switch, the sort list and the size cap`,
    (await shows(page.getByRole("switch", { name: "Only adapters that fit my models" }))) && (await shows(page.getByLabel("Sort", { exact: true }))) && (await shows(page.getByLabel("Largest size", { exact: true }))),
  );
  // CSH-36: packs by what their skills do.
  await page.getByLabel("What a pack can do", { exact: true }).selectOption({ label: "Print" });
  await page.getByRole("button", { name: "Search", exact: true }).click();
  check(`[${theme}] community: "What a pack can do" leaves the pack, with its skills in words`, (await hides(page.getByRole("heading", { name: "SQL adapter", exact: true }))) && (await shows(page.getByText("Create a file, Print", { exact: true }))));
  await page.getByLabel("What a pack can do", { exact: true }).selectOption({ label: "Anything" });
  await page.getByRole("switch", { name: "Only adapters that fit my models" }).click();
  await page.getByRole("button", { name: "Search", exact: true }).click();
  check(`[${theme}] community: "fits my models" leaves only the adapter and counts as one set filter`, (await hides(page.getByText("Invoice app screen atlas"))) && (await shows(page.getByRole("heading", { name: "SQL adapter", exact: true }))));
  await page.getByRole("button", { name: "Fewer filters", exact: true }).click();
  check(`[${theme}] community: the closed filter button says how many filters are set`, await shows(page.getByRole("button", { name: "More filters (1 set)", exact: true })));
  await page.getByRole("button", { name: "Check against my models" }).click();
  check(
    `[${theme}] community: an adapter is graded against each model, with the reason`,
    (await shows(page.getByText("Compatible variant", { exact: true }))) && (await shows(page.getByText("Does not fit this model", { exact: true }))) && (await shows(page.getByText("layer blk.0.attn_q is 1536x1536 in the model but 896x896 in the adapter"))),
  );
  await page.getByRole("button", { name: /^Check for an exact match/ }).first().click();
  check(`[${theme}] community: reading the model file once turns the grade into "Made for this model"`, await shows(page.getByText("Made for this model", { exact: true })));
  if (shots) await page.screenshot({ path: join(out, `${theme}-community-fit.png`), fullPage: true });
  // CSH-49: the listed model for this adapter, and the adapters for one of the person's models.
  await page.getByRole("button", { name: "Models for it: SQL adapter", exact: true }).first().click();
  check(
    `[${theme}] community: an adapter names the listed model it was made for, with its quant (CSH-34)`,
    (await shows(page.getByText("The adapter names this file as the one it was made for.").first())) && (await shows(page.getByText("v1.0.0 · model · Q4_K_M", { exact: false }).first())),
  );
  await page.getByRole("button", { name: "Adapters for one of my models", exact: true }).click();
  await page.getByRole("button", { name: "Find adapters", exact: true }).click();
  check(`[${theme}] community: one of my models finds its adapter`, await shows(page.getByText("1 listed adapter goes with this model, the best fit first.")));
  // CSH-55: the report form; nothing is sent before the reason is chosen.
  await page.getByRole("button", { name: "Report: SQL adapter", exact: true }).first().click();
  check(`[${theme}] community: the report form says who gets the report`, await shows(page.getByRole("combobox", { name: /reason/i }).first()));
  await axe(page, `[${theme}] Swarm › Works with, and the report form`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-community-related.png`), fullPage: true });
  // Back to every listing for the steps below.
  await page.getByRole("button", { name: "More filters (1 set)", exact: true }).click();
  await page.getByRole("switch", { name: "Only adapters that fit my models" }).click();
  // CSH-53: a collection shows its items and what of them is here.
  await page.getByLabel("Kind", { exact: true }).first().selectOption("collection");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await page.getByRole("button", { name: "What is in it: SQL starter kit", exact: true }).click();
  check(
    `[${theme}] community: a collection shows its items, what is here and what is not listed`,
    (await shows(page.getByText("4 items, 2 of them on this computer.", { exact: false }))) &&
      (await shows(page.getByRole("button", { name: "Get this: Demo small 0.5B", exact: true }))) &&
      (await shows(page.getByText("Not listed on this computer. Ask your hub for news."))),
  );
  await axe(page, `[${theme}] Swarm › What is in a collection`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-community-collection.png`), fullPage: true });
  // CSH-31: scores by kind of computer, the one like this computer first.
  await page.getByLabel("Kind", { exact: true }).first().selectOption("model");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await page.getByRole("button", { name: "On hardware like yours: Demo small 0.5B", exact: true }).click();
  check(
    `[${theme}] community: scores by hardware name how few computers stand behind them`,
    (await shows(page.getByText("Like yours", { exact: true }))) && (await shows(page.getByText("GSM8K: 34.7 % (2 computers, provisional)"))) && (await shows(page.getByText("GSM8K: 35.2 % (5 computers)"))),
  );
  await axe(page, `[${theme}] Swarm › On hardware like yours`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-community-hardware.png`), fullPage: true });
  await page.getByLabel("Kind", { exact: true }).first().selectOption("");
  // CSH-28: the filter for signed test records, and what they say. Every number names the key that signed it.
  await page.getByRole("switch", { name: "Only items with signed test records" }).click();
  await page.getByRole("button", { name: "Search", exact: true }).click();
  check(`[${theme}] community: "only items with signed test records" leaves only the adapter, with their number`, (await hides(page.getByText("Invoice app screen atlas"))) && (await shows(page.getByText("Has 5 signed test records").first())));
  await page.getByRole("button", { name: "What was measured: SQL adapter", exact: true }).first().click();
  check(
    `[${theme}] community: a listing shows what was measured and whose key signed it`,
    (await shows(page.getByText("41.2 percent (range 38.6 to 43.9) on 1,319 questions", { exact: false }).first())) &&
      (await shows(page.getByText("Signed with key 3434343434343434…, which is not on your list.").first())) &&
      (await shows(page.getByText("NEXUS checked the signature, not the measurement.", { exact: false }).first())),
  );
  await axe(page, `[${theme}] Swarm › What was measured`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-community-proof.png`), fullPage: true });
  await page.getByRole("button", { name: "Hide what was measured: SQL adapter", exact: true }).first().click();
  check(`[${theme}] community: the records close again`, await hides(page.getByText("41.2 percent", { exact: false })));
  await page.getByRole("switch", { name: "Only items with signed test records" }).click();
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await shows(page.getByText("Invoice app screen atlas"));
  // CSH-54/57: who signed an item, trusting that key, and the notice about what is new from a trusted key.
  const trusted = page.locator("section.card").filter({ has: page.getByRole("heading", { name: "Publishers you trust" }) });
  check(`[${theme}] publishers: a new item of a trusted publisher is announced`, (await shows(trusted.getByText("Release tools team"))) && (await shows(trusted.getByText("1 new", { exact: true }))) && (await shows(trusted.getByText("Release review quorum v2.1.0"))));
  await page.getByRole("button", { name: "About the publisher: Invoice app screen atlas", exact: true }).click();
  check(
    `[${theme}] publishers: the page of a key shows the whole key and what was signed twice`,
    (await shows(page.getByText("cd".repeat(32), { exact: true }))) && (await shows(page.getByText("Signed twice with different contents"))) && (await shows(page.getByText("The key is what identifies a publisher.", { exact: false }))),
  );
  await axe(page, `[${theme}] Swarm › About the publisher`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-community-publisher.png`), fullPage: true });
  await page.getByLabel("Your label for the publisher of Invoice app screen atlas").fill("Atlas makers");
  await page.getByRole("button", { name: "Trust this publisher", exact: true }).click();
  check(`[${theme}] publishers: a trusted key shows in the card under the person's own label`, await shows(trusted.getByText("Atlas makers", { exact: true })));
  await page.getByRole("switch", { name: "Only publishers I trust" }).click();
  await page.getByRole("button", { name: "Search", exact: true }).click();
  check(`[${theme}] publishers: "only publishers I trust" leaves out the others`, (await hides(page.getByRole("heading", { name: "SQL adapter", exact: true }))) && (await shows(page.getByRole("heading", { name: "Invoice app screen atlas", exact: true }))));
  await page.getByRole("switch", { name: "Only publishers I trust" }).click();
  await page.getByRole("button", { name: "Search", exact: true }).click();
  await shows(page.getByRole("heading", { name: "SQL adapter", exact: true }));
  await trusted.getByRole("button", { name: "Mark as seen: Release tools team" }).click();
  check(`[${theme}] publishers: a seen item is not new any more`, await hides(trusted.getByText("1 new", { exact: true })));
  await axe(page, `[${theme}] Swarm › Publishers you trust`);
  await page.getByRole("button", { name: "Get this" }).first().click();
  await shows(page.getByLabel("Signed manifest"));
  // No button on the page is an empty box, and each one's text stands out from its background (WCAG 1.4.3, 4.5:1).
  const dull = await page.evaluate(() => {
    const lum = (c) => {
      const [r, g, b] = c.match(/[\d.]+/g).slice(0, 3).map((x) => Number(x) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
      return 0.2126 * r + 0.7152 * g + 0.0722 * b;
    };
    const alpha = (c) => { const p = c.match(/[\d.]+/g); return p.length > 3 ? Number(p[3]) : 1; };
    const bg = (el) => { for (let e = el; e; e = e.parentElement) { const c = getComputedStyle(e).backgroundColor; if (alpha(c) > 0.9) return c; } return "rgb(255,255,255)"; };
    const bad = [];
    for (const b of document.querySelectorAll("main button:not([role=switch]):not([role=tab])")) {
      const r = b.getBoundingClientRect();
      if (r.width === 0) continue;
      const text = b.innerText.trim();
      if (!text && !b.querySelector("svg")) { bad.push(`empty: ${b.getAttribute("aria-label") ?? b.outerHTML.slice(0, 60)}`); continue; }
      if (!text || b.disabled) continue;
      const [a, c] = [lum(getComputedStyle(b).color), lum(bg(b))];
      const ratio = (Math.max(a, c) + 0.05) / (Math.min(a, c) + 0.05);
      if (ratio < 4.5) bad.push(`${text}: ${ratio.toFixed(1)}`);
    }
    return bad;
  });
  check(`[${theme}] community: no button is empty or hard to read`, dull.length === 0, dull.join(" | "));
  if (shots) await page.screenshot({ path: join(out, `${theme}-community-buttons.png`), fullPage: true });

  // Swarm: the community hub card (CSH-10): set a hub, get listings; the typed key does not stay on the page.
  await page.getByRole("button", { name: "Set up a hub" }).click();
  const saveHub = page.getByRole("button", { name: "Save hub" });
  await page.locator("#hub-url").fill("http://hub.example.org");
  check(`[${theme}] hub: a plain http address cannot be saved`, await saveHub.isDisabled());
  await page.locator("#hub-url").fill("https://hub.example.org");
  await page.locator("#hub-accessKey").fill("demo-key-12345678");
  check(`[${theme}] hub: the access key is a password field`, (await page.locator("#hub-accessKey").getAttribute("type")) === "password");
  await axe(page, `[${theme}] Swarm › Hub form`);
  await saveHub.click();
  check(`[${theme}] hub: saved and shown without the key`, (await shows(page.getByText("saved on this computer"))) && (await page.getByText("demo-key-12345678").count()) === 0);
  await page.getByRole("button", { name: "Get new listings" }).click();
  check(`[${theme}] hub: the sync result is shown`, await shows(page.getByText("2 new, 0 already known", { exact: false }), 9000));
  await page.getByRole("button", { name: "Change hub" }).click();
  check(`[${theme}] hub: the key field starts empty again`, (await page.locator("#hub-accessKey").inputValue()) === "");
  await page.getByRole("button", { name: "Cancel" }).click();
  if (shots) await page.locator("section, div").filter({ has: page.getByRole("heading", { name: "Community hub" }) }).last().screenshot({ path: join(out, `${theme}-hub.png`) });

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

  // PC finding 2026-12-13: the status-bar Offline pill follows Offline Mode at once when it is turned off and on.
  await page.getByRole("button", { name: "Privacy", exact: true }).click();
  const offlineSwitch = page.getByRole("switch", { name: "Runtime Offline Mode" });
  if (await offlineSwitch.count()) {
    // The pill's text is its label plus a screen-reader note, so compare the start of the button's text.
    const pill = page.getByLabel("Offline Mode status").getByRole("button");
    const pillSays = async (text) => {
      for (let i = 0; i < 30; i++) {
        const now = (await pill.textContent()) ?? "";
        if (now.startsWith(text) && (text !== "Offline" || !now.startsWith("Offline Mode: OFF"))) return true;
        await page.waitForTimeout(100);
      }
      return false;
    };
    const wasOn = (await offlineSwitch.getAttribute("aria-checked")) === "true";
    await offlineSwitch.click();
    check(`[${theme}] the Offline pill changes when Offline Mode is switched`, await pillSays(wasOn ? "Offline Mode: OFF" : "Offline"));
    await offlineSwitch.click();
    check(`[${theme}] the Offline pill changes back`, await pillSays(wasOn ? "Offline" : "Offline Mode: OFF"));
  } else check(`[${theme}] the runtime Offline Mode switch is shown in Settings › Privacy`, false);
  // UIX-21: the form for the roles of a shared computer writes text only; a hostile name gives no commands.
  await page.getByRole("button", { name: "Set up roles", exact: true }).click();
  const commands = page.getByLabel("Commands for the roles file");
  const made = (await commands.innerText()).includes("/etc/nexus/policy.json");
  await axe(page, `[${theme}] Settings › Privacy › Manager and members`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-roles.png`), fullPage: true });
  await page.getByLabel("Managers", { exact: true }).fill("a'; id #");
  check(`[${theme}] Settings › Privacy: the roles form shows the commands, and none for a name with a quote`, made && (await commands.count()) === 0);

  await collectCsp(page, theme);
  await browser.close();
}

/**
 * The first-run setup wizard (plan section 5.5), as a fresh install shows it (`?first-run` in the demo):
 * every step with axe, the NEXUS Studio import with the engine-state opt-in, choosing a program, the model
 * download, the private defaults, and Finish landing in a new chat with the proxy started.
 */
async function setupFinish(browser, theme) {
  const page = await newPage(browser, theme);
  const name = (s) => `[${theme}] Setup › ${s}`;
  /** Waits for a step's heading, checks it holds the focus (WCAG 2.4.3), then waits for `ready` and runs axe. */
  const step = async (heading, label, ready) => {
    const shown = await shows(page.getByRole("heading", { level: 2, name: heading, exact: true }), 5000);
    const focused = shown && (await page.evaluate((h) => document.activeElement?.tagName === "H2" && document.activeElement.textContent === h, heading));
    check(`${name(label)} shows, with focus on its heading`, focused);
    if (ready) check(`${name(label)} is ready`, await shows(ready, 5000));
    await page.waitForTimeout(250);
    if (shots) await page.screenshot({ path: join(out, `${theme}-setup-${label.toLowerCase().replace(/\s+/g, "-")}.png`), fullPage: true });
    await axe(page, name(label));
  };
  const next = () => page.getByRole("button", { name: "Next", exact: true }).click();

  await page.goto(`${URL_BASE}?first-run`);
  await step("Welcome to NEXUS Desktop", "Welcome");
  await page.getByRole("button", { name: "Get started" }).click();

  await step("Bring your settings over", "Import");
  await page.getByRole("button", { name: /NEXUS Studio/ }).click();
  check(`${name("Import")} previews the Studio settings`, await shows(page.getByText("What would come over")));
  const engine = page.getByRole("switch", { name: "Keep using your existing engine state" });
  check(`${name("Import")}: the engine state is not kept unless asked`, (await engine.getAttribute("aria-checked")) === "false");
  await engine.click();
  check(`${name("Import")}: the engine-state switch turns on`, (await engine.getAttribute("aria-checked")) === "true");
  await axe(page, name("Import preview"));
  await page.getByRole("button", { name: "Use these settings" }).click();

  await step("Find the NEXUS programs", "Find NEXUS");
  // PRC-77: the engine that was built beside the app is offered; its programs are listed only after the click.
  check(`${name("Find NEXUS")}: the checkout is only suggested`, (await shows(page.getByText("This app was built in a NEXUS checkout."))) && !(await page.getByText("nexus-engine/target/release/nexus-runtime").count()));
  await axe(page, name("Find NEXUS with a suggestion"));
  await page.getByRole("button", { name: "Look there" }).click();
  check(`${name("Find NEXUS")}: after the click its programs are listed`, await shows(page.getByText("nexus-engine/target/release/nexus-runtime").first()));
  check(`${name("Find NEXUS")}: a folder can be chosen in a dialog`, await shows(page.getByRole("button", { name: "Choose folder…" })));
  await page.getByRole("button", { name: "Check and use" }).first().click();
  check(`${name("Find NEXUS")}: a checked program is chosen`, await shows(page.getByText("Chosen").first()));
  await next();

  await step("Connect Ollama", "Ollama", page.getByText(/is running on port/));
  await next();

  await step("Choose a model", "Models", page.getByRole("button", { name: /Download llama3\.2:1b/ }));
  await page.getByRole("button", { name: /Download llama3\.2:1b/ }).click();
  // Offline Mode is on by default, so the download is refused; the wizard says why and where to change it (friction F1).
  check(`${name("Models")}: the refused download explains Offline Mode`, await shows(page.getByText("Offline Mode is on, so nothing was downloaded."), 5000));
  check(`${name("Models")}: nothing is chosen as the default model`, !(await page.getByRole("radio", { name: /^llama3\.2:1b/ }).count()));
  await axe(page, name("Models after the refused download"));
  await next();

  await step("Decide what may leave this computer", "Privacy");
  for (const sw of ["Search model catalogs", "Check for updates"]) {
    check(`${name("Privacy")}: "${sw}" starts off`, (await page.getByRole("switch", { name: sw }).getAttribute("aria-checked")) === "false");
  }
  await next();

  await step("Check and finish", "Done");
  check(`${name("Done")} marks the program and the engine state as asking first`, (await page.getByText("Asks you").count()) >= 2 && (await shows(page.getByText(/^Engine state file:/))));
  // Nothing started by itself before setup (plan section 5.5), so finishing is what starts the proxy.
  check(`${name("Done")} says the proxy starts when setup finishes`, await shows(page.getByText("NEXUS Proxy starts.")));
  await page.getByRole("button", { name: "Finish setup" }).click();
  check(`[${theme}] Setup › Finish opens a chat`, await shows(page.getByRole("heading", { level: 1, name: "Chat", exact: true }), 6000));
  check(`[${theme}] Setup › Finish confirms`, await shows(page.getByText("Setup finished")));
  check(`[${theme}] Setup › Finish without a download leaves the model to choose in Chat`, (await page.getByLabel("Model", { exact: true }).inputValue().catch(() => "")) !== "llama3.2:1b");
  check(`[${theme}] Setup › Finish starts the proxy`, await shows(page.getByRole("button", { name: /NEXUS proxy: Running/i }), 6000));
  await axe(page, `[${theme}] Chat after setup`);
  await collectCsp(page, theme);
  await page.context().close();
}

/**
 * Skipping the first-run setup, at a narrow window: the wizard must fit without sideways scrolling, the
 * Skip dialog passes axe, and skipping saves only "setup done" and then starts what starts with the app.
 */
async function setupSkip(browser, theme) {
  const page = await newPage(browser, theme, { width: 560, height: 860 });
  await page.goto(`${URL_BASE}?first-run`);
  await page.getByRole("button", { name: "Get started" }).click();
  await page.getByRole("button", { name: /NEXUS Studio/ }).click();
  // The preview's rows (long setting names and paths) are the widest content, so wait until they are in.
  check(`[${theme}] Setup at 560px shows the Studio preview`, await shows(page.getByText(/^Comes over/)));
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth - window.innerWidth);
  check(`[${theme}] Setup fits a 560px window without sideways scrolling`, overflow <= 0, `${overflow}px wider`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-setup-narrow.png`), fullPage: true });
  await axe(page, `[${theme}] Setup at 560px`);
  await page.getByRole("button", { name: "Skip setup" }).first().click();
  const dialog = page.getByRole("dialog", { name: "Skip setup?" });
  check(`[${theme}] Setup › Skip asks first`, await shows(dialog));
  await page.waitForTimeout(300); // the dialog fades in; axe would measure contrast mid-fade
  await axe(page, `[${theme}] Setup › Skip dialog`);
  await dialog.getByRole("button", { name: "Skip setup" }).click();
  await page.setViewportSize({ width: 1280, height: 860 });
  check(`[${theme}] Setup › Skip lands on Home`, await shows(page.getByRole("heading", { level: 1, name: "Home", exact: true }), 6000));
  check(`[${theme}] Setup › Skip keeps the default density (nothing imported)`, (await page.evaluate(() => document.documentElement.dataset.density)) === "comfortable");
  check(`[${theme}] Setup › Skip then starts the proxy`, await shows(page.getByRole("button", { name: /NEXUS proxy: Running/i }), 6000));
  await collectCsp(page, theme);
  await page.context().close();
}

/** Setup opened again from Home: changes made there are dropped when it is closed without saving. */
async function setupAgain(browser, theme) {
  const page = await newPage(browser, theme);
  await page.goto(URL_BASE);
  await page.getByRole("heading", { level: 1, name: "Home", exact: true }).waitFor({ timeout: 5000 });
  await page.getByRole("button", { name: "Run setup again" }).click();
  check(`[${theme}] Setup again opens from Home`, await shows(page.getByText("You are running setup again.")));
  await page.getByRole("button", { name: "Get started" }).click();
  await page.getByRole("button", { name: /NEXUS Studio/ }).click();
  await shows(page.getByText("What would come over"));
  await page.getByRole("button", { name: "Use these settings" }).click();
  await shows(page.getByRole("heading", { level: 2, name: "Find the NEXUS programs" }));
  await page.getByRole("button", { name: "Close setup" }).click();
  const dialog = page.getByRole("dialog", { name: "Close setup without saving?" });
  check(`[${theme}] Setup again › Close asks first when something changed`, await shows(dialog));
  await page.waitForTimeout(300); // the dialog fades in; axe would measure contrast mid-fade
  await axe(page, `[${theme}] Setup again › Close dialog`);
  await dialog.getByRole("button", { name: "Close without saving" }).click();
  check(`[${theme}] Setup again › Close returns to Home`, await shows(page.getByRole("heading", { level: 1, name: "Home", exact: true }), 5000));
  check(`[${theme}] Setup again › Close saves nothing`, (await page.evaluate(() => document.documentElement.dataset.density)) === "comfortable");
  await collectCsp(page, theme);
  await page.context().close();
}

/**
 * The approvals inbox in Activity and the "Left running from last session" offer on Home (PR 4c), with the demo's
 * `?pending-approval` and `?left-running` switches: what waits is listed and can be declined; a service taken over
 * from the last session is offered Stop / Keep, and Keep ends the offer.
 */
async function inboxAndLeftRunning(browser, theme) {
  const page = await newPage(browser, theme);
  await page.goto(`${URL_BASE}?pending-approval&left-running`);
  await page.getByRole("heading", { level: 1, name: "Home", exact: true }).waitFor({ timeout: 5000 });
  const offer = page.getByText("Left running from last session");
  check(`[${theme}] Home offers Stop / Keep for a service left running`, await shows(offer));
  check(`[${theme}] the offer names the service`, await shows(page.getByRole("button", { name: "Keep NEXUS Runtime running" })));
  if (shots) await page.screenshot({ path: join(out, `${theme}-home-left-running.png`), fullPage: false });
  await axe(page, `[${theme}] Home › Left running`);
  await page.getByRole("button", { name: "Keep NEXUS Runtime running" }).click();
  check(`[${theme}] Keep ends the offer`, await hides(offer));
  await openView(page, "Activity");
  const question = page.getByText("Run the tool filesystem:write_file?");
  check(`[${theme}] Activity lists the waiting confirmation`, await shows(question));
  check(`[${theme}] the inbox has no allow button`, (await page.getByRole("button", { name: /^(Allow( once)?|Run once|Approve)$/ }).count()) === 0);
  if (shots) await page.screenshot({ path: join(out, `${theme}-activity-inbox.png`), fullPage: false });
  await axe(page, `[${theme}] Activity › Inbox`);
  await page.getByRole("button", { name: "Decline: Run the tool filesystem:write_file?" }).click();
  check(`[${theme}] Decline removes it from the inbox`, await shows(page.getByText("Nothing is waiting")));
  check(`[${theme}] the decline is recorded`, await shows(page.getByText("Declined in Activity").first()));
  await collectCsp(page, theme);
  await page.context().close();
}

/**
 * Develop chat (NTI-38): the `@` palette lists the attached folder's files and skills, Tab attaches the first one, an
 * e-mail address does not open it, `/skill` is offered, and deleting the open chat shows the empty state instead of
 * crashing the view (hooks must run in the same order on every render; React error #300 before the fix).
 */
async function developPalette(browser, theme) {
  const page = await newPage(browser, theme);
  await page.goto(URL_BASE);
  await page.getByText("Demo data").first().waitFor();
  await openView(page, "Chat");
  await page.getByRole("button", { name: "Workspace: files from a folder" }).click();
  await page.getByLabel("Attach a folder").fill("/home/you/projects/demo-project");
  await page.getByRole("button", { name: "Attach", exact: true }).click();
  await page.getByRole("button", { name: "src/main.py" }).waitFor({ timeout: 4000 });
  await page.keyboard.press("Escape");
  await openView(page, "Develop");
  await page.getByText("NEXUS Engine").first().click();
  await page.getByText("Plan the Develop tab").first().click();
  const msg = page.getByRole("textbox", { name: "Message", exact: true });
  await msg.waitFor({ timeout: 5000 });
  await msg.fill("please look at @ma");
  const list = page.getByRole("list", { name: "Skills and files" });
  check(`[${theme}] Develop @ palette lists the folder's files`, (await shows(list)) && (await list.getByRole("button", { name: /src\/main\.py/ }).count()) === 1);
  // NTI-38: the first lines of the first item (the one Tab picks) are previewed as text.
  const preview = page.getByLabel("Preview of src/main.py");
  check(`[${theme}] the @ palette previews the first lines of the file`, (await shows(preview)) && (await preview.innerText()).startsWith("def greet(name):"));
  await axe(page, `[${theme}] Develop › @ palette`);
  await msg.press("Tab");
  check(`[${theme}] Tab attaches the picked file and writes @name`, await shows(page.getByLabel("Attachments").getByText("src/main.py")) && (await msg.inputValue()) === "please look at @src/main.py ");
  await msg.fill("mail me at someone@example.test");
  check(`[${theme}] an e-mail address does not open the palette`, await hides(list));
  await msg.fill("/sk");
  check(`[${theme}] /skill is offered`, await shows(page.getByRole("list", { name: "Commands" }).getByText("/skill")));
  await msg.fill("");
  // NTI-38: another app's skills folder (the demo stands in for ~/.claude/skills) attached next to the project: the
  // palette lists its skills, marked with the folder, and Tab attaches one as a labelled skill block.
  await openView(page, "Chat");
  await page.getByRole("button", { name: "Workspace: files from a folder" }).click();
  await page.getByLabel("Attach a folder").fill("/home/you/.claude/skills");
  await page.getByRole("button", { name: "Attach", exact: true }).click();
  await page.getByRole("button", { name: "review/SKILL.md" }).waitFor({ timeout: 4000 });
  await page.keyboard.press("Escape");
  await openView(page, "Develop");
  await page.getByText("NEXUS Engine").first().click();
  await page.getByText("Plan the Develop tab").first().click();
  await msg.waitFor({ timeout: 5000 });
  await msg.fill("use @rev");
  check(`[${theme}] the @ palette lists another app's skills, marked with their folder`, await shows(list.getByRole("button", { name: /review.*from skills/ })));
  await axe(page, `[${theme}] Develop › @ palette with another app's skills`);
  await msg.press("Tab");
  check(`[${theme}] Tab attaches another app's skill as a skill block`, (await shows(page.getByLabel("Attachments").getByText("skill review"))) && (await msg.inputValue()) === "use @review ");
  await msg.fill("");
  await page.getByRole("button", { name: "Delete chat", exact: true }).first().click();
  await page.getByRole("button", { name: "Delete chat", exact: true }).last().click();
  check(`[${theme}] deleting the open chat shows the empty state`, await shows(page.getByText("Open or start a chat")));
  // NTI-108: the board's "Explain the changes" card: an option-like range is refused, a range gives the outline
  // (the preview's fixed example), and "Code" shows the symbol's lines read from the attached folder.
  await page.getByRole("tab", { name: /^Work · / }).click();
  await page.getByRole("tab", { name: /Plan · Todos · Goals · Roadmap/ }).click();
  const range = page.getByLabel("Commit range");
  await range.waitFor({ timeout: 5000 });
  await range.fill("--output=/tmp/x");
  await page.getByRole("button", { name: "Explain", exact: true }).click();
  check(`[${theme}] explain refuses an option-like range`, await shows(page.getByRole("status").filter({ hasText: "the range must be BASE..HEAD" })));
  await range.fill("main..HEAD");
  await page.getByRole("button", { name: "Explain", exact: true }).click();
  check(`[${theme}] explain shows the outline with its marks`, (await shows(page.getByText("1 changed symbol: 0 checked, 0 reached, 0 assumed, 1 unexplained"))) && (await shows(page.getByRole("region", { name: "Changes in src/main.py" }))));
  await page.getByRole("button", { name: "Show the code of greet" }).click();
  const code = page.getByLabel("Code of greet", { exact: true });
  check(`[${theme}] explain shows a symbol's code from the folder`, (await shows(code)) && (await code.innerText()).includes("def greet(name):"));
  await axe(page, `[${theme}] Develop › Explain the changes`);
  await collectCsp(page, theme);
  await page.context().close();
}

/**
 * Develop › Teams, and answers that end while their chat is closed: a running chat is shown as answering, its board change
 * is applied once although another page is open (Auto), and in Plan mode it waits in a marked chat until it is applied.
 */
async function developTeams(browser, theme) {
  const page = await newPage(browser, theme);
  await page.goto(URL_BASE);
  await page.getByText("Demo data").first().waitFor();
  await openView(page, "Develop");
  await page.getByText("NEXUS Engine").first().click();
  await page.getByText("Subagent: credits scan").first().click();
  const msg = page.getByRole("textbox", { name: "Message", exact: true });
  await msg.waitFor({ timeout: 5000 });
  await msg.fill("add a demo goal");
  await msg.press("Enter");
  await page.getByRole("tab", { name: /^Work · Teams · Plan/ }).click();
  await page.getByRole("tab", { name: /Teams · Mission Control/ }).click();
  const teams = page.getByLabel("Teams Mission Control");
  check(`[${theme}] Teams shows a running chat as answering`, await shows(teams.getByText("answering", { exact: true }).first()));
  await axe(page, `[${theme}] Develop › Teams`);
  if (shots) await page.screenshot({ path: join(out, `${theme}-develop-teams.png`) });
  await openView(page, "Home");
  check(`[${theme}] an answer that ends on another page changes the board and says so`, await shows(page.getByText("The answer changed the board: 1 applied, 0 skipped."), 15000));
  await openView(page, "Develop");
  await page.getByText("NEXUS Engine").first().click();
  await page.getByRole("tab", { name: /^Work · Teams · Plan/ }).click();
  await page.getByRole("tab", { name: /Plan · Todos · Goals · Roadmap/ }).click();
  const goal = page.locator(".card", { hasText: "Today's focus" }).getByText("Demo goal from an answer", { exact: true });
  check(`[${theme}] the board change is there once`, (await shows(goal.first())) && (await goal.count()) === 1);
  // Plan mode: the same answer waits for the person, and the rail says which chat it is.
  await page.getByRole("tab", { name: /^Chat/ }).click();
  await page.getByText("Subagent: credits scan").first().click();
  await msg.waitFor({ timeout: 5000 });
  await msg.fill("/mode plan");
  await msg.press("Enter");
  await msg.fill("add a demo goal");
  await msg.press("Enter");
  await openView(page, "Home");
  check(`[${theme}] in Plan mode the change waits`, await shows(page.getByText("1 board change waits for you. Open the chat to decide."), 15000));
  await openView(page, "Develop");
  await page.getByText("NEXUS Engine").first().click();
  check(`[${theme}] the rail marks the chat that waits`, await shows(page.getByRole("img", { name: "Waits for your decision" }).first()));
  await page.getByText("Subagent: credits scan").first().click();
  await page.getByRole("button", { name: "Apply all" }).click();
  check(`[${theme}] applying takes the mark away`, await hides(page.getByRole("img", { name: "Waits for your decision" })));
  await collectCsp(page, theme);
  await page.context().close();
}

/**
 * "My community items" on the Swarm page (CSH-46, CSH-48): what is installed and what uses it; an adapter is stopped
 * and used again with the one model that fits, a quorum shows up in Runtime › Quorums, a skill is copied and attached
 * in Develop on its own, and a withdrawn item can only be stopped and removed.
 */
async function communityItems(browser, theme) {
  const page = await newPage(browser, theme);
  await page.goto(URL_BASE);
  await page.getByText("Demo data").first().waitFor();
  await openView(page, "Runtime");
  await page.getByRole("button", { name: "Start runtime" }).click();
  await page.getByRole("tab", { name: "Quorums", exact: true }).waitFor({ timeout: 8000 });
  await openView(page, "Swarm & Graph");
  const card = page.locator("section.card").filter({ has: page.getByRole("heading", { name: "My community items" }) });
  const item = (title) => card.getByRole("listitem").filter({ has: page.getByText(title, { exact: true }) });
  const button = (name) => card.getByRole("button", { name });
  check(`[${theme}] items: an adapter in use says so, with its strongest change`, (await shows(item("SQL adapter").getByText("In use", { exact: true }), 8000)) && (await shows(item("SQL adapter").getByText("Strongest change to one layer: 6.7 percent.", { exact: false }))));
  const old = item("Page scraper");
  check(
    `[${theme}] items: a withdrawn item shows its warnings and can only be stopped and removed`,
    (await shows(old.getByText("Withdrawn", { exact: true }))) && (await shows(old.getByText("Contains scripts", { exact: true }))) &&
      JSON.stringify(await old.getByRole("button").allInnerTexts()) === JSON.stringify(["Stop using", "Remove from this computer"]),
  );
  check(`[${theme}] items: a kind without a use shows its folder`, await shows(item("Careful reviewer").getByText("/home/you/.nexus/swarm/share/installed/", { exact: false })));
  await axe(page, `[${theme}] Swarm › My community items`);
  if (shots) await card.screenshot({ path: join(out, `${theme}-items.png`) });

  // CSH-28: the records of an installed adapter: the training, a second measurement, and one that does not count.
  await button("What was measured: SQL adapter").click();
  const adapter = item("SQL adapter");
  check(
    `[${theme}] items: the training of an adapter shows with who measured it again`,
    (await shows(adapter.getByText("Right answers: 71 of 200 before, 118 of 200 after (clearly better).", { exact: false }))) &&
      (await shows(adapter.getByText("Measured again with 1 other key: 1 agrees (1 of them on your list)."))),
  );
  check(`[${theme}] items: a record that does not count is shown with the reason`, (await shows(adapter.getByText("evidence/own-check.json"))) && (await shows(adapter.getByText("so it is no second opinion.", { exact: false }))));
  await axe(page, `[${theme}] Swarm › My community items, what was measured`);
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-proof.png`) });
  await button("Hide what was measured: SQL adapter").click();

  // An adapter: stop it, then use it again with the only model that was shown to fit.
  await button("Stop using SQL adapter (demo-small-0.5b-q4.gguf)").click();
  check(`[${theme}] items: a stopped adapter is not in use any more`, await hides(item("SQL adapter").getByText("In use", { exact: true })));
  await button("Use with a model: SQL adapter").click();
  const useIt = card.getByRole("button", { name: /^Use with this model/ });
  check(`[${theme}] items: only a model with a proven fit can be chosen`, (await shows(useIt)) && (await useIt.count()) === 1 && (await useIt.getAttribute("aria-label")) === "Use with this model: demo-small-0.5b-q4.gguf");
  await axe(page, `[${theme}] Swarm › My community items, models of an adapter`);
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-models.png`) });
  await useIt.click();
  const working = item("SQL adapter").getByText("Fitting the adapter to demo-small-0.5b-q4.gguf.", { exact: false });
  check(`[${theme}] items: while it works, the card says what is done and nothing else can be started`, (await shows(working)) && (await button("Add to my quorums: Release review quorum").isDisabled()) && (await button("Remove from this computer: SQL adapter").isDisabled()));
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-working.png`) });
  check(`[${theme}] items: the adapter is in use again and the page says so once`, (await shows(item("SQL adapter").getByText("In use", { exact: true }), 8000)) && (await shows(page.getByText("demo-small-0.5b-q4 now uses the adapter"))) && (await hides(working)));

  // A quorum and a skill: one click each.
  await button("Add to my quorums: Release review quorum").click();
  check(`[${theme}] items: a quorum is added`, await shows(item("Release review quorum").getByText("In your quorums", { exact: true }), 8000));
  await button("Add to my skills: SQL helper").click();
  check(`[${theme}] items: a skill is copied and its folder shown`, (await shows(item("SQL helper").getByText("In your skills", { exact: true }), 8000)) && (await shows(item("SQL helper").getByText("/home/you/.nexus/skills/sql-helper", { exact: true }))));
  await button("Attach in Develop: SQL helper").click();
  check(`[${theme}] items: the skill's folder is attached`, await shows(page.getByText("Attached sql-helper")));
  await button("Remove from this computer: Page scraper").click();
  check(`[${theme}] items: a removed item is gone`, await hides(old));
  await axe(page, `[${theme}] Swarm › My community items, in use`);
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-used.png`) });

  // CSH-47: a newer version is announced, got, compared and used, each only on a click.
  const council = item("Release review quorum");
  check(`[${theme}] update: the item says that a newer version is out and that nothing changes by itself`, (await shows(council.getByText("Version 2.1.0 is out", { exact: true }))) && (await shows(council.getByText("Nothing changes until you choose it.", { exact: false }))));
  await button("What changes: Release review quorum").click();
  check(`[${theme}] update: before the download the lines are not known, and the page says so`, await shows(council.getByText("Getting it replaces nothing.", { exact: false })));
  await axe(page, `[${theme}] Swarm › My community items, a newer version that is only listed`);
  await page.getByRole("button", { name: "Set up a hub" }).click();
  await page.locator("#hub-url").fill("https://hub.example.org");
  await page.getByRole("button", { name: "Save hub" }).click();
  await button("Get version 2.1.0: Release review quorum").click();
  await page.getByRole("button", { name: "Get from the hub", exact: true }).click();
  // Both versions are here now, so their names carry the version.
  const useNewer = button(/^Use version 2\.1\.0 instead: Release review quorum/);
  check(`[${theme}] update: once it is here, the changed lines are shown and the older one is still in use`, (await shows(useNewer, 12000)) && (await council.count()) === 2 && (await shows(card.getByRole("group", { name: /^From line / }).first())) && (await council.getByText("In your quorums", { exact: true }).count()) === 1);
  check(`[${theme}] update: characters that nobody can see are named`, await shows(card.getByText("This file has characters that you normally cannot see.")));
  await axe(page, `[${theme}] Swarm › My community items, what a newer version changes`);
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-update.png`) });
  await useNewer.click();
  check(`[${theme}] update: the newer version takes the place of the older one`, (await shows(card.getByText("You use version 2.1.0 now. You can remove this older one.", { exact: false }), 9000)) && (await council.getByText("In your quorums", { exact: true }).count()) === 1);

  // CSH-50: what others voted, and the person's own vote after a use. A hub is set by now.
  await button("Does it work? SQL adapter").click();
  check(`[${theme}] votes: nothing is asked before a click`, await shows(adapter.getByText("You have not asked your hub for votes about this item yet.")));
  await button("Ask my hub for votes: SQL adapter").click();
  check(
    `[${theme}] votes: the counts name the model of this computer and call votes a hint`,
    (await shows(adapter.getByText("demo-small-0.5b-q4.gguf: 11 of 12 keys say it works."))) && (await shows(adapter.getByText("a vote is a hint, not a proof", { exact: false }))),
  );
  check(`[${theme}] votes: what becomes public is said beside the buttons`, await shows(adapter.getByText("the fingerprint of the model file (not its name)", { exact: false })));
  await axe(page, `[${theme}] Swarm › My community items, votes`);
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-votes.png`) });
  await button("It works here: SQL adapter").click();
  check(`[${theme}] votes: the own vote is counted and shown`, (await shows(adapter.getByText("12 of 13 keys say it works.", { exact: false }))) && (await shows(adapter.getByText("You voted: it works", { exact: false }))));
  await button("Does it work? Careful reviewer").click();
  check(`[${theme}] votes: an item that was not used here takes no vote`, await shows(item("Careful reviewer").getByText("You can vote after you have used this item on this computer.")));

  // CSH-51/52: keeping an item available, who else does, and the space for shared items.
  await button("Keep available: SQL adapter").click();
  check(`[${theme}] keep: nothing is promised by itself`, await shows(adapter.getByText("This computer has not promised to keep this item.")));
  await button("Who else keeps it? SQL adapter").click();
  check(`[${theme}] keep: the others are counted`, await shows(adapter.getByText("2 keys have promised to keep this item", { exact: false })));
  await button("Keep it available: SQL adapter").click();
  check(`[${theme}] keep: the promise is shown with its end`, await shows(adapter.getByText(/Others can get this item from this computer until \d{4}-\d\d-\d\d\. Your hub knows it\./)));
  await card.getByRole("button", { name: "Space for sharing", exact: true }).click();
  await card.getByRole("textbox", { name: "Most space for shared items, 1 to 2000 GB" }).fill("5");
  await button("Save the space for sharing").click();
  check(`[${theme}] keep: the space is saved`, await shows(card.getByText("of 5 GB. You keep 1 item available.", { exact: false })));
  await axe(page, `[${theme}] Swarm › My community items, keeping an item`);
  await button("Items that need you").click();
  await button("Ask my hub which ones").click();
  const needs = card.getByRole("list", { name: "Items that need you" });
  check(`[${theme}] needed: an item nobody keeps is listed, a kept one is not`, (await shows(needs.getByText("Careful reviewer"))) && (await needs.getByText("SQL adapter").count()) === 0);
  await axe(page, `[${theme}] Swarm › My community items, items that need you`);
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-needed.png`) });
  await button("Keep it for 14 days: Careful reviewer").click();
  check(`[${theme}] needed: a kept item leaves the list`, await hides(needs.getByText("Careful reviewer")));
  const alone = await card.getByRole("switch", { name: "Keep such items by itself", checked: false }).count();
  await card.getByRole("switch", { name: "Keep such items by itself" }).click();
  check(`[${theme}] needed: help is off until it is switched on`, alone === 1 && await shows(card.getByRole("switch", { name: "Keep such items by itself", checked: true })));
  if (shots) await card.screenshot({ path: join(out, `${theme}-items-keep.png`) });
  await button("Stop keeping: SQL adapter").click();
  check(`[${theme}] keep: it can be stopped`, await shows(adapter.getByText("This computer has not promised to keep this item.")));

  await openView(page, "Runtime");
  await page.getByRole("tab", { name: "Quorums", exact: true }).click();
  check(`[${theme}] items: the quorum is in Runtime › Quorums`, await shows(page.getByText("Release review quorum").first()));
  await openView(page, "Develop");
  await page.getByText("NEXUS Engine").first().click();
  await page.getByText("Plan the Develop tab").first().click();
  const msg = page.getByRole("textbox", { name: "Message", exact: true });
  await msg.waitFor({ timeout: 5000 });
  await msg.fill("use @sql");
  check(`[${theme}] items: the Develop @ palette offers the attached skill`, await shows(page.getByRole("list", { name: "Skills and files" }).getByRole("button", { name: /sql-helper/ }).first()));
  await msg.press("Tab");
  check(`[${theme}] items: Tab attaches it as a skill block`, await shows(page.getByLabel("Attachments").getByText("skill sql-helper")));
  await collectCsp(page, theme);
  await page.context().close();
}

/**
 * UIX-07 to UIX-10: Home's goals and search open the exact tab, the pickers work from the keyboard and keep free
 * typing, a screen that needs a service starts it, and the top bar fits a small window.
 */
async function easyUse(browser, theme) {
  const page = await newPage(browser, theme);
  await page.goto(URL_BASE);
  await page.getByText("Demo data").first().waitFor();
  const selected = (name) => shows(page.getByRole("tab", { name, exact: true, selected: true }));
  await page.getByRole("button", { name: /^Have an agent use a website/ }).click();
  check(`[${theme}] a goal on Home opens the tab that does it`, await selected("Browser agent"));
  await page.keyboard.press("Control+k");
  await page.getByRole("combobox", { name: /Type a command/ }).fill("memory storage");
  await page.keyboard.press("Enter");
  check(`[${theme}] search opens a tab inside a screen`, await selected("Storage"));

  await openView(page, "Settings");
  const max = page.getByLabel("Port", { exact: true }).first();
  await max.focus();
  const before = Number(await max.inputValue());
  await page.getByRole("button", { name: /^(Increase|More|Add one)/ }).first().click();
  check(`[${theme}] a stepper adds one`, Number(await max.inputValue()) === before + 1);
  await page.getByRole("button", { name: "All", exact: true }).or(page.getByRole("radio", { name: "All", exact: true })).first().click();
  await page.getByRole("button", { name: "Keys", exact: true }).click();
  await page.getByRole("button", { name: /Add/ }).first().click();
  const key = page.getByRole("combobox", { name: "Name" });
  await key.click();
  await page.keyboard.type("hugging");
  check(`[${theme}] typing narrows a picker`, await shows(page.getByRole("option", { name: /HF_TOKEN/ }).first()));
  await axe(page, `[${theme}] a picker's open list`);
  await page.keyboard.press("ArrowDown");
  await page.keyboard.press("Enter");
  check(`[${theme}] Down and Enter pick the choice`, (await key.inputValue()) === "HF_TOKEN");
  await key.fill("MY_OWN_KEY");
  check(`[${theme}] any other text can still be typed`, (await key.inputValue()) === "MY_OWN_KEY");
  await page.keyboard.press("Escape");

  for (const width of [1024, 901, 880]) {
    await page.setViewportSize({ width, height: 800 });
    const over = await page.locator(".topbar").evaluate((el) => el.scrollWidth - el.clientWidth);
    check(`[${theme}] the top bar fits a ${width}px window`, over <= 0, `${over}px wider`);
  }
  await collectCsp(page, theme);
  await page.context().close();
}

/** A WAV file that the browser plays as the microphone, again and again: a word of 1 s, then 4 s of quiet. */
function microphoneFile() {
  const rate = 16_000;
  const wav = Buffer.alloc(44 + rate * 5 * 2);
  wav.write("RIFF", 0);
  wav.writeUInt32LE(wav.length - 8, 4);
  wav.write("WAVEfmt ", 8);
  wav.writeUInt32LE(16, 16);
  wav.writeUInt16LE(1, 20);
  wav.writeUInt16LE(1, 22);
  wav.writeUInt32LE(rate, 24);
  wav.writeUInt32LE(rate * 2, 28);
  wav.writeUInt16LE(2, 32);
  wav.writeUInt16LE(16, 34);
  wav.write("data", 36);
  wav.writeUInt32LE(wav.length - 44, 40);
  for (let i = 0; i < rate; i++) wav.writeInt16LE(Math.round(9000 * Math.sin((2 * Math.PI * 300 * i) / rate) * Math.sin((2 * Math.PI * 4 * i) / rate + 1)), 44 + i * 2);
  const path = join(out, "microphone.wav");
  writeFileSync(path, wav);
  return path;
}

/** UIX-39: Dictate, Read aloud and Talk in Chat, with a made-up microphone. */
async function voiceInChat(theme) {
  const browser = await chromium.launch({ args: ["--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream", `--use-file-for-fake-audio-capture=${microphoneFile()}`] });
  try {
    const page = await newPage(browser, theme);
    await page.goto(URL_BASE);
    await openView(page, "Chat");
    const box = page.getByRole("textbox", { name: "Message", exact: true });
    await page.getByRole("button", { name: "Dictate" }).click();
    await page.getByRole("button", { name: "Stop dictation" }).waitFor();
    await page.waitForTimeout(500);
    await page.getByRole("button", { name: "Stop dictation" }).click();
    await page.waitForFunction(() => document.querySelector('textarea[aria-label="Message"]')?.value.includes("Demo dictation"), null, { timeout: 5000 }).catch(() => undefined);
    check(`[${theme}] Chat › Dictate puts the words into the box and does not send them`, (await box.inputValue()).includes("Demo dictation") && (await page.getByRole("article").count()) === 0);
    await box.fill("");
    await page.getByRole("button", { name: "Talk", exact: true }).click();
    check(`[${theme}] Chat › Talk listens`, await shows(page.getByText("Microphone on")));
    if (shots) await page.screenshot({ path: join(out, `${theme}-talk.png`) });
    await axe(page, `[${theme}] Chat › Talk`);
    check(`[${theme}] Chat › Talk sends after a pause and reads the answer with the microphone off`, (await shows(page.getByText("Reading the answer aloud"), 20_000)) && (await shows(page.getByText("Microphone off"))));
    await page.getByRole("button", { name: "Skip and speak" }).click();
    check(`[${theme}] Chat › Skip and speak listens again`, await shows(page.getByText("Microphone on")));
    await page.getByRole("button", { name: "End conversation" }).click();
    check(`[${theme}] Chat › End conversation ends it`, await hides(page.getByText("Microphone on")));
    const read = page.getByRole("button", { name: "Read aloud" }).first();
    await read.click();
    const reading = await shows(page.getByRole("button", { name: "Stop reading" }));
    await page.getByRole("button", { name: "Stop reading" }).click();
    check(`[${theme}] Chat › Read aloud starts and stops`, reading && (await shows(read)));
    await collectCsp(page, theme);
  } finally {
    await browser.close();
  }
}

/**
 * Read-only mission runs (PRC-67), on Workflows › Missions: what the card says must be what happens to a run. The
 * mission's workflow has a read-only step and then a step that writes (the built-in virtual:task.update), which the
 * proxy runs unless the sandbox is on.
 *  1. Fresh demo data, switch off: both steps run, and the run is not called read-only.
 *  2. Switch on: the card says On; the proxy's read-only run policy stops the same mission at the write step; the run's
 *     record says Read-only; after leaving the view the state read back from the bridge is still On.
 *  3. `?old-proxy` (the demo proxy does not know the `sandboxed` field, like a nexus-proxy built before PRC-67):
 *     the write step runs although the switch is on, and the page says so: the mission does not pass, the card
 *     says "Not confirmed" with a warning instead of "On", and the run's record says "Not read-only".
 * Security: fails when the page claims a confinement the proxy did not apply or confirm (CWE-451), which is what the
 *           page did before this check existed: it took "On" from the switch alone.
 */
async function sandboxedRuns(browser, theme) {
  /** Opens a fresh demo page, saves the read-then-write workflow and a mission on it; ends on the Missions tab. */
  const missionThatWrites = async (query) => {
    const page = await newPage(browser, theme);
    await page.goto(`${URL_BASE}${query}`);
    await page.getByText("Demo data").first().waitFor();
    await openView(page, "Workflows");
    await page.getByRole("button", { name: "Add step" }).click();
    await page.getByLabel("Tool for step 2").selectOption("virtual:task.update");
    await page.getByLabel("Workflow name").fill("Read, then write");
    await page.getByRole("button", { name: "Save", exact: true }).click();
    await page.getByRole("tab", { name: /Missions/ }).click();
    await page.getByLabel("Goal").fill("Both steps run");
    await page.getByRole("button", { name: "Save mission" }).click();
    return page;
  };
  const runMission = (page) => page.getByRole("button", { name: "Run and check" }).first().click();
  /** Opens History and the newest (`nth` 0) or an older run of the workflow. */
  const openRun = async (page, nth) => {
    await page.getByRole("tab", { name: /History/ }).click();
    await page.getByRole("button", { name: /Read, then write/ }).nth(nth).click();
  };
  const sandboxWords = (page) => page.getByText(/^(Read-only|Not read-only)$/);

  // 1. Off: nothing is confined, and nothing says it is.
  const page = await missionThatWrites("");
  const card = sandboxCard(page);
  check(`[${theme}] Read-only runs › a fresh page shows the switch off`, (await card.says(false, "Off")) && (await card.sw.isEnabled()));
  await runMission(page);
  check(`[${theme}] Read-only runs › off: the mission's write step runs`, await shows(page.getByText(/^Passed /).first(), 6000));

  // 2. On: the card says so, and the proxy holds the write step back.
  await card.sw.click();
  check(`[${theme}] Read-only runs › turned on: the switch is checked and the card says On`, (await card.says(true, "On")) && (await card.alert.count()) === 0);
  await runMission(page);
  check(`[${theme}] Read-only runs › on: the mission stops at the write step`, (await shows(page.getByText(/^Not passed /).first(), 6000)) && (await card.says(true, "On")));
  await page.waitForTimeout(300); // let the result toast finish fading in before the contrast scan
  await axe(page, `[${theme}] Workflows › Missions with read-only runs on`);
  await openRun(page, 0);
  check(
    `[${theme}] Read-only runs › on: the run's record says Read-only and names the read-only run policy`,
    (await shows(page.getByText("Read-only", { exact: true }))) &&
      (await shows(page.getByText(/Workflow paused: read-only run policy has not granted write execution for virtual:task\.update/))) &&
      (await shows(page.getByText("Not run", { exact: true }))) &&
      (await page.getByText("Not read-only", { exact: true }).count()) === 0,
  );
  if (shots) await page.screenshot({ path: join(out, `${theme}-read-only-run.png`), fullPage: true });
  await axe(page, `[${theme}] Workflows › History of a read-only run`);
  await openRun(page, 1);
  check(`[${theme}] Read-only runs › off: that run's record is not called read-only`, (await shows(page.getByText("2 of 2 steps", { exact: false }).first())) && (await sandboxWords(page).count()) === 0);
  // The switch's state is saved through the bridge: leaving the view and coming back reads it again.
  await openView(page, "Memory");
  await openView(page, "Workflows");
  await page.getByRole("tab", { name: /Missions/ }).click();
  check(`[${theme}] Read-only runs › the saved state comes back from the bridge as On`, await card.says(true, "On"));
  await card.sw.click();
  check(`[${theme}] Read-only runs › turned off again: the card says Off`, await card.says(false, "Off"));
  await collectCsp(page, theme);
  await page.context().close();

  // 3. A proxy that does not confirm the sandbox: the page must not go on saying "On".
  const old = await missionThatWrites("?old-proxy");
  const oldCard = sandboxCard(old);
  await oldCard.sw.click();
  check(`[${theme}] Read-only runs › old proxy: On is shown until a run says otherwise`, await oldCard.says(true, "On"));
  await runMission(old);
  check(`[${theme}] Read-only runs › old proxy: the person is told at once that the run was not read-only`, await shows(old.getByRole("alert").filter({ hasText: "This run was not limited to read-only tools" }).first(), 6000));
  check(
    `[${theme}] Read-only runs › old proxy: the mission does not pass and says why`,
    (await shows(old.getByText(/^Not passed /).first())) && (await shows(old.getByText("The proxy confirmed read-only tools for this run", { exact: true }))) && (await old.getByText(/^Passed /).count()) === 0,
  );
  check(
    `[${theme}] Read-only runs › old proxy: the card says Not confirmed and warns, not On`,
    (await oldCard.says(true, "Not confirmed")) && (await shows(oldCard.alert.filter({ hasText: "The last read-only run was not limited to read-only tools." }))),
  );
  await old.waitForTimeout(300); // let the toast finish fading in before the contrast scan
  if (shots) await old.screenshot({ path: join(out, `${theme}-read-only-not-confirmed.png`), fullPage: true });
  await axe(old, `[${theme}] Workflows › Missions, sandbox not confirmed`);
  await openRun(old, 0);
  check(
    `[${theme}] Read-only runs › old proxy: the run's record says Not read-only, with the write step done`,
    (await shows(old.getByText("Not read-only", { exact: true }))) && (await shows(old.getByText("This run was not limited to read-only tools.", { exact: false }).first())) && (await old.getByText("Success", { exact: true }).count()) === 2 && (await old.getByText("Read-only", { exact: true }).count()) === 0,
  );
  await axe(old, `[${theme}] Workflows › History of a run that was not read-only`);
  // Turning the switch off ends the claim, so the warning about it goes too.
  await old.getByRole("tab", { name: /Missions/ }).click();
  await oldCard.sw.click();
  check(`[${theme}] Read-only runs › old proxy: off is shown as Off, without the warning`, (await oldCard.says(false, "Off")) && (await oldCard.alert.count()) === 0);
  await collectCsp(old, theme);
  await old.context().close();
}

async function setupFlows(theme) {
  await voiceInChat(theme);
  const browser = await chromium.launch();
  try {
    await easyUse(browser, theme);
    await setupFinish(browser, theme);
    await setupSkip(browser, theme);
    await setupAgain(browser, theme);
    await inboxAndLeftRunning(browser, theme);
    await developPalette(browser, theme);
    await developTeams(browser, theme);
    await communityItems(browser, theme);
    await sandboxedRuns(browser, theme);
  } finally {
    await browser.close();
  }
}

const preview = await startPreview();
try {
  if (only === null || only === "views-light") await run("light");
  if (only === null || only === "views-dark") await run("dark");
  if (only === null || only === "flows-light") await setupFlows("light");
  if (only === null || only === "flows-dark") await setupFlows("dark");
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
