// Click-through for DEV-12 credit comparison in the browser preview (vite preview on 127.0.0.1:4173, mock bridge):
// attach the demo folder, open Quality › Credits, paste an upstream GitHub file link, Compare, see the matching
// file with lines and share, Suggest credit, and no page errors. Usage: node shoot.mjs <out>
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
await page.getByRole("tab", { name: /Quality · Security · Speed/ }).first().click();
await page.waitForTimeout(800);
await page.getByRole("textbox", { name: "Folder path" }).first().fill("/home/[REDACTED:username]/projects/demo-project");
await page.getByRole("button", { name: /^Attach/ }).first().click();
await page.waitForTimeout(1000);
await page.getByRole("tab", { name: /^Credits/ }).first().click();
await page.waitForTimeout(1000);
const input = page.getByRole("textbox", { name: /Upstream file or page/ });
ok("upstream field shown", await input.count());
const cmpBtn = page.getByRole("button", { name: "Compare with folder" });
ok("Compare disabled until a link is pasted", await cmpBtn.isDisabled());
await input.fill("https://example.com/x/y/blob/main/a.rs");
await cmpBtn.click();
await page.waitForTimeout(900);
ok("other hosts refused", await page.getByText(/Only GitHub, GitLab, Codeberg and Gitea/).count());
await input.fill("https://github.com/ggml-org/ggml/blob/master/src/ggml-quants.c");
await cmpBtn.click();
await page.waitForTimeout(1200);
const table = page.getByRole("table").filter({ has: page.getByRole("columnheader", { name: "Share of upstream" }) });
ok("matching file listed", await table.getByText("crates/nexus-ternary-kernels/src/dequant.rs").count());
ok("lines and share shown", (await table.getByText("12-41").count()) && (await table.getByText("91%").count()));
ok("raw source shown", await page.getByText("https://raw.githubusercontent.com/ggml-org/ggml/master/src/ggml-quants.c").count());
await shot("01-match");
await table.getByRole("button", { name: "Suggest credit" }).click();
await page.waitForTimeout(900);
const credits = page.getByRole("table").filter({ has: page.getByRole("columnheader", { name: /Evidence|Used in|Status/ }) });
ok("credit suggested with winnowing evidence", (await page.getByText(/Winnowing match/).count()) || (await credits.getByText("ggml-org/ggml").count()));
await shot("02-suggested");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
