// Click-through for QAH-15/16 (2026-12-07) in the browser preview (vite preview on 127.0.0.1:4173, demo bridge):
// Develop › Quality Overview shows the current commit and the .gitignore notice; "Add to .gitignore" clears it;
// the after-commit option, once on, re-runs approved checks when the demo folder gets a new commit (one 60 s poll);
// the choice survives a reload; no page errors.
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
const openQuality = async () => {
  await page.goto("http://127.0.0.1:4173/");
  await page.waitForTimeout(800);
  for (const name of ["Skip setup", "Skip", "Skip for now"]) {
    const b = page.getByRole("button", { name, exact: true });
    if (await b.count()) { await b.first().click(); await page.waitForTimeout(400); break; }
  }
  await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Develop" }).first().click();
  await page.waitForTimeout(800);
  await page.getByRole("tablist", { name: "Develop sections" }).getByRole("tab", { name: /Quality/ }).click();
  await page.waitForTimeout(800);
};
await openQuality();
await page.getByRole("textbox", { name: "Folder path" }).fill("/home/[REDACTED:username]/projects/demo-project");
await page.getByRole("button", { name: "Attach", exact: true }).click();
await page.waitForTimeout(1500);
ok("current commit shown", await page.getByLabel("Current commit").getByText(/Current commit 4e8915b0/).count());
ok(".gitignore notice shown", await page.getByText("Audit reports are not in .gitignore").count());
await shot("01-overview-commit-gitignore");
await page.getByRole("button", { name: "Add to .gitignore" }).click();
await page.waitForTimeout(800);
ok(".gitignore notice gone", !(await page.getByText("Audit reports are not in .gitignore").count()));
ok("activity log notes the .gitignore line", await page.getByText("Added nexus-audit-*.sarif to .gitignore").count());
// Approve and run one security check so a re-audit has something to run.
const hub = page.getByRole("tablist", { name: "Quality sections" });
await hub.getByRole("tab", { name: /^Security/ }).click();
await page.waitForTimeout(600);
await page.getByRole("button", { name: /Add 3 installed tools as checks/ }).click();
await page.waitForTimeout(1200);
const tools = page.getByRole("list", { name: "Security tools" });
await tools.locator("li").filter({ hasText: "Secret scan (gitleaks)" }).getByRole("button", { name: "Approve…" }).click();
await page.waitForTimeout(800);
await hub.getByRole("tab", { name: /^Overview/ }).click();
await page.waitForTimeout(600);
const box = page.getByRole("checkbox", { name: "Re-audit after each commit" });
ok("after-commit option off by default", !(await box.isChecked()));
await box.check();
await page.waitForTimeout(600);
ok("option on noted", await page.getByText("Re-audit after each new commit while this page is open").count());
await page.evaluate(() => window.__nexusMockCommit());
await page.waitForTimeout(65_000);
ok("new commit triggers re-audit", await page.getByText(/New commit [0-9a-f]{8}: re-running approved checks/).count());
ok("approved check ran", await page.getByText("Finished: Audit · Security · Secret scan (gitleaks)").count());
await shot("02-after-commit-reaudit");
// The demo bridge forgets attached folders on reload, so the kept choice is read from the page's storage.
await page.reload();
await page.waitForTimeout(800);
const kept = await page.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith("nexus.develop.quality.aftercommit.") && localStorage.getItem(k) === "1").length);
ok("choice kept after reload", kept === 1);
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
console.log(results.map((r) => `${r.ok ? "PASS" : "FAIL"} ${r.check}`).join("\n"));
console.log(errors.length ? `errors: ${errors.join(" | ")}` : "no page errors");
await browser.close();
process.exit(results.every((r) => r.ok) && !errors.length ? 0 : 1);
