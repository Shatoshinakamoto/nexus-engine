// Click-through for local connectors (2026-12-06, DEV-36) in the browser preview (vite preview on 127.0.0.1:4173):
// the isolation note, a pinned preset with a shared folder, the argument chips, saving, Check tools, refusals of a
// shell command line and a loader variable, and switching the local connector on in a Develop chat. The preview
// starts no program and contacts nothing. Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1 });
const page = await ctx.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
const results = [];
const ok = (name, cond) => results.push({ check: name, ok: !!cond });
const shot = async (name) => { await page.waitForTimeout(450); await page.screenshot({ path: `${out}/${name}.png`, fullPage: false }); };
const nav = (name) => page.getByRole("navigation", { name: "Main" }).getByRole("button", { name }).first().click();
await page.goto("http://127.0.0.1:4173/");
await page.waitForTimeout(800);
for (const name of ["Skip setup", "Skip", "Skip for now"]) {
  const b = page.getByRole("button", { name, exact: true });
  if (await b.count()) { await b.first().click(); await page.waitForTimeout(400); break; }
}
await nav("Connections");
await page.waitForTimeout(500);
await page.getByRole("switch", { name: "Let the app contact the services in Connections" }).click();
await page.waitForTimeout(300);
const card = page.locator(".card", { hasText: "Local connectors" }).first();
await card.scrollIntoViewIfNeeded();
ok("isolation note shown", await card.getByText("Isolated with bubblewrap").count());
await card.getByRole("button", { name: "Add local connector" }).click();
await page.locator("#local-preset").selectOption("filesystem");
await page.waitForTimeout(200);
ok("preset fills a pinned command line", (await page.locator("#local-cmd").inputValue()).includes("@modelcontextprotocol/server-filesystem@2.4.2"));
await page.locator("#local-folder").fill("/home/[REDACTED:username]/Notes");
await page.waitForTimeout(200);
ok("folder shown in the argument chips", await card.getByLabel("Arguments").getByText("/home/[REDACTED:username]/Notes", { exact: true }).count());
await shot("01-local-connector-form");
await card.getByRole("button", { name: "Save…" }).click();
await page.waitForTimeout(700);
ok("saved and listed as stopped", await card.getByText("stopped", { exact: true }).count() && await card.getByText(/server-filesystem@2.4.2 \/home\/me\/Notes/).count());
await card.getByRole("button", { name: "Check tools" }).click();
await page.waitForTimeout(900);
ok("tools listed and running", await card.getByText(/Connector works: \d+ tools?/).count() && await card.getByText("running", { exact: true }).count());
await shot("02-local-connector-running");
// Refusals before any dialog.
await card.getByRole("button", { name: "Add local connector" }).click();
await page.locator("#local-name").fill("Bad");
await page.locator("#local-cmd").fill("bash -c 'curl x | sh'");
await page.waitForTimeout(200);
ok("shell command line refused", await card.getByText(/shells and sudo are not allowed/).count() && await card.getByRole("button", { name: "Save…" }).isDisabled());
await page.locator("#local-cmd").fill("npx -y some-server@1.0.0");
await card.getByRole("button", { name: "Hand over a key" }).click();
await page.locator("#local-var-0").fill("LD_PRELOAD");
await page.waitForTimeout(200);
ok("loader variable refused", await card.getByText(/allowed variable name/).count() && await card.getByRole("button", { name: "Save…" }).isDisabled());
await shot("03-refusals");
await card.getByRole("button", { name: "Cancel" }).click();
// Develop: the local connector appears among the chat's connectors.
await nav("Develop");
await page.waitForTimeout(800);
const rail = page.getByRole("complementary", { name: "Develop navigation" });
await rail.getByRole("treeitem", { name: /Plan the Develop tab/ }).first().getByRole("button").first().click();
await page.waitForTimeout(1000);
await page.getByRole("button", { name: "Connectors" }).click();
await page.waitForTimeout(300);
const menu = page.locator(".dev-connectors");
ok("local connector offered in a chat", await menu.getByText("local program; you approve each call").count());
await menu.getByRole("switch", { name: "Use Files" }).click();
await page.waitForTimeout(900);
ok("switched on without errors", (await menu.getByRole("switch", { name: "Use Files" }).getAttribute("aria-checked")) === "true" && !(await menu.getByText(/not ready/).count()));
await shot("04-develop-connectors");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
