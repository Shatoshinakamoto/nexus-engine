// Click-through for Compare (2026-12-07, DEV-17) in the browser preview (vite preview on 127.0.0.1:4173, mock
// bridge): the Compare button on the last answer, picking a second local model, both answers side by side with
// receipts, "Use this one" replacing the answer and the model, and no page errors. Usage: node shoot.mjs <out dir>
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
const shot = async (name) => { await page.waitForTimeout(300); await page.screenshot({ path: `${out}/${name}.png` }); };
await page.goto("http://127.0.0.1:4173/");
await page.waitForTimeout(800);
for (const name of ["Skip setup", "Skip", "Skip for now"]) {
  const b = page.getByRole("button", { name, exact: true });
  if (await b.count()) { await b.first().click(); await page.waitForTimeout(400); break; }
}
await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Develop" }).first().click();
await page.waitForTimeout(800);
const rail = page.getByRole("complementary", { name: "Develop navigation" });
await rail.getByRole("treeitem", { name: /Plan the Develop tab/ }).first().getByRole("button").first().click();
await page.waitForTimeout(1000);
await page.getByRole("textbox", { name: "Message", exact: true }).fill("Say hello in two sentences.");
await page.keyboard.press("Enter");
await page.waitForTimeout(5000);
const cmpBtn = page.getByRole("button", { name: "Compare", exact: true });
ok("Compare button on the last answer", await cmpBtn.count());
await cmpBtn.first().click();
await page.waitForTimeout(400);
const pane = page.getByRole("region", { name: "Compare models" });
ok("compare pane opens with a model picker", await pane.getByRole("combobox", { name: "Model to compare with" }).count());
const firstModel = await page.getByRole("combobox", { name: "Model", exact: true }).inputValue();
const picked = await pane.getByRole("combobox", { name: "Model to compare with" }).inputValue();
ok("picker offers a different local model", picked && picked !== firstModel);
await pane.getByRole("button", { name: "Compare", exact: true }).click();
await page.waitForTimeout(5000);
ok("two answers side by side", (await pane.locator(".dev-compare-col").count()) === 2);
ok("receipts shown for both", (await pane.locator(".dev-compare-col").filter({ hasText: " out" }).count()) === 2);
await shot("01-compare");
await pane.getByRole("button", { name: "Use this one" }).click();
await page.waitForTimeout(600);
ok("pane closed after choosing", !(await page.getByRole("region", { name: "Compare models" }).count()));
ok("chat now uses the second model", (await page.getByRole("combobox", { name: "Model", exact: true }).inputValue()) === picked);
await shot("02-used");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors, firstModel, picked }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
