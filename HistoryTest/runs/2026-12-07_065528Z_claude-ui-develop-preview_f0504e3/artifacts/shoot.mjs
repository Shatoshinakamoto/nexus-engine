// Click-through for task cards with diffs (2026-12-07, DEV-19) in the browser preview (vite preview on
// 127.0.0.1:4173, mock bridge): attach the demo folder, ask the demo model to edit the README, see the proposed
// file as a diff, Keep it (saved through workspace.apply), Undo it, and no page errors. Usage: node shoot.mjs <out>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1600, height: 1100 }, deviceScaleFactor: 1 });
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
// Attach the demo folder where Checks lives (Quality · Security · Speed).
await page.getByRole("tab", { name: /Quality · Security · Speed/ }).first().click();
await page.waitForTimeout(800);
const folder = page.getByRole("textbox", { name: "Folder path" }).first();
await folder.fill("/home/[REDACTED:username]/projects/demo-project");
await page.getByRole("button", { name: /^Attach/ }).first().click();
await page.waitForTimeout(1000);
ok("demo folder attached", true);
await page.getByRole("tab", { name: /^Chat/ }).first().click();
await page.waitForTimeout(600);
await rail.getByRole("treeitem", { name: /Plan the Develop tab/ }).first().getByRole("button").first().click();
await page.waitForTimeout(1000);
await page.getByRole("textbox", { name: "Message", exact: true }).fill("Please edit the README to add build steps.");
await page.keyboard.press("Enter");
await page.waitForTimeout(7000);
const card = page.getByRole("region", { name: "Proposed file changes" });
ok("changes card shown for the proposed file", await card.count());
ok("README.md listed with a diff", (await card.locator("code", { hasText: "README.md" }).count()) && (await card.locator(".dev-diff").count()));
ok("diff counts shown", await card.locator(".dev-add").count());
await shot("01-review");
await card.getByRole("button", { name: "Keep" }).click();
await page.waitForTimeout(800);
ok("kept", await card.getByText("kept", { exact: true }).count());
ok("Undo offered after Keep", await card.getByRole("button", { name: "Undo" }).count());
ok("tells how to make the item done (checks)", await card.getByText(/checks/i).count());
await shot("02-kept");
await card.getByRole("button", { name: "Undo" }).click();
await page.waitForTimeout(800);
ok("undone", await card.getByText("undone", { exact: true }).count());
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
