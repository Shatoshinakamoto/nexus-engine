// Screenshot harness for the Develop tab against the mock bridge (vite preview on 127.0.0.1:4173).
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
const out = process.argv[2];
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 });
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
await page.goto("http://127.0.0.1:4173/");
await page.waitForTimeout(800);
// Skip the first-run wizard when it shows.
for (const name of ["Skip setup", "Skip", "Skip for now"]) {
  const b = page.getByRole("button", { name, exact: true });
  if (await b.count()) { await b.first().click(); await page.waitForTimeout(400); break; }
}
await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Develop" }).first().click();
await page.waitForTimeout(800);
const tabs = ["Threads", "Agents & swarm", "Brainstorm & Research", "Plan · Todos · Goals · Roadmap", "Checks", "Credits", "Project"];
const results = [];
for (const t of tabs) {
  await page.getByRole("tab", { name: new RegExp("^" + t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")) }).click();
  await page.waitForTimeout(500);
  const file = `${out}/develop-${t.split(" ")[0].toLowerCase()}.png`;
  await page.screenshot({ path: file, fullPage: true });
  results.push({ tab: t, ok: true, file });
}
// Model-driven change: queue a goal as the model via the Plan tab quick add (person) and move a model item.
await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "IDE" }).first().click();
await page.waitForTimeout(400);
await page.screenshot({ path: `${out}/ide-placeholder.png` });
// Turn on dev-orchestrator to reveal Routing.
await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Develop" }).first().click();
await page.waitForTimeout(400);
await page.getByRole("tab", { name: /^Project/ }).click();
await page.getByRole("switch", { name: /dev-orchestrator/ }).click().catch(async () => { await page.getByLabel(/dev-orchestrator/).click(); });
await page.waitForTimeout(500);
const routingTab = page.getByRole("tab", { name: /^Routing/ });
results.push({ tab: "Routing appears after dev-orchestrator on", ok: (await routingTab.count()) === 1 });
if (await routingTab.count()) { await routingTab.click(); await page.waitForTimeout(400); await page.screenshot({ path: `${out}/develop-routing.png`, fullPage: true }); }
console.log(JSON.stringify({ results, errors }, null, 2));
await browser.close();
