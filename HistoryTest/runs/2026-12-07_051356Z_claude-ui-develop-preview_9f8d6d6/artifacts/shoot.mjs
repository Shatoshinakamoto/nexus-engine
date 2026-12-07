// Click-through for Develop › Docs & summaries (2026-12-07, DOC-10/DOC-11) in the browser preview (vite preview on
// 127.0.0.1:4173, demo bridge): attach the demo folder, see the summary, roadmap goals and task ids, findings; writes
// refused while the documenter is off; turn it on, set up the layout (DK-C01 cleared), refresh the index, draft the
// changelog, put an open roadmap task on the plan (button becomes "On the plan"); no page errors.
// Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1600, height: 1100 }, deviceScaleFactor: 1 })).newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
const results = [];
const ok = (name, cond) => results.push({ check: name, ok: !!cond });
const shot = async (name) => { await page.waitForTimeout(300); await page.screenshot({ path: `${out}/${name}.png`, fullPage: true }); };
await page.goto("http://127.0.0.1:4173/");
await page.waitForTimeout(800);
for (const name of ["Skip setup", "Skip", "Skip for now"]) {
  const b = page.getByRole("button", { name, exact: true });
  if (await b.count()) { await b.first().click(); await page.waitForTimeout(400); break; }
}
await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Develop" }).first().click();
await page.waitForTimeout(800);
await page.getByRole("tab", { name: "Docs & summaries" }).click();
await page.waitForTimeout(800);
ok("asks to attach a folder first", await page.getByText("Attach the project's folder").count());
await page.getByRole("textbox", { name: "Folder path" }).fill("/home/[REDACTED:username]/projects/demo-project");
await page.getByRole("button", { name: "Attach", exact: true }).click();
await page.waitForTimeout(1200);
const panel = page.getByLabel("Docs and summaries", { exact: true });
ok("panel opens after attach", await panel.count());
ok("summary title shown", await page.getByText("Summary: demo-project").count());
ok("recent changes listed", await page.getByLabel("Recent changes").getByText("Sync button").count());
ok("failed run listed", await page.getByLabel("Latest failed or partial runs").getByText(/timeout on slow network/).count());
ok("goals listed", await page.getByLabel("Goals").getByText("G-01 | Works offline").count());
ok("missing changelog finding", await page.getByLabel("Findings").getByText("DK-C01").count());
ok("set-up button disabled while off", await page.getByRole("button", { name: "Set up the docs layout" }).isDisabled());
await shot("01-docs-summary");
await page.getByRole("switch", { name: "Documenter on for this project" }).click();
await page.waitForTimeout(700);
ok("documenter on", (await page.getByRole("switch", { name: "Documenter on for this project" }).getAttribute("aria-checked")) === "true");
await page.getByRole("button", { name: "Set up the docs layout" }).click();
await page.waitForTimeout(800);
ok("DK-C01 cleared after set-up", !(await page.getByLabel("Findings").getByText("DK-C01").count()));
await page.getByRole("button", { name: "Refresh the docs index" }).click();
await page.waitForTimeout(800);
ok("DK-C03 cleared after index", !(await page.getByLabel("Findings").getByText("DK-C03").count()));
await page.getByRole("textbox", { name: "Changes since (git revision)" }).fill("--output=/tmp/x");
await page.getByRole("button", { name: "Draft changelog" }).click();
await page.waitForTimeout(700);
ok("option-looking revision refused", await page.getByText("The base revision is not a plain revision name.").count());
await page.getByRole("textbox", { name: "Changes since (git revision)" }).fill("HEAD~3");
await page.getByRole("button", { name: "Draft changelog" }).click();
await page.waitForTimeout(700);
ok("draft preview shown", await page.getByText(/Add sync button \(abc1234\)/).count());
await shot("02-docs-draft");
const tasks = page.getByRole("list", { name: "Roadmap tasks" });
const row = tasks.locator("li").filter({ hasText: "T-3 | Offline mode" });
ok("open task listed", await row.count());
await row.getByRole("button", { name: "Add to plan" }).click();
await page.waitForTimeout(900);
ok("task now on the plan", await row.getByRole("button", { name: "On the plan" }).count());
await page.getByRole("tab", { name: /Plan/ }).first().click();
await page.waitForTimeout(800);
ok("plan board shows the roadmap item", await page.getByText("[T-3] Offline mode").count());
await shot("03-plan-with-roadmap-item");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
