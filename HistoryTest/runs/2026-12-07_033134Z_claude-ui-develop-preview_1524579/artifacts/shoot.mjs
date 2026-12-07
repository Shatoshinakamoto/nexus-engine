// Click-through for read aloud (2026-12-07, DEV-29b) in the browser preview (vite preview on 127.0.0.1:4173):
// the Read aloud button on an answer, the playing state, audio actually started through Web Audio (counted by
// wrapping AudioBufferSourceNode.start), Stop reading, and no page errors. Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch({ args: ["--autoplay-policy=no-user-gesture-required"] });
const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1 });
const page = await ctx.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
const results = [];
const ok = (name, cond) => results.push({ check: name, ok: !!cond });
const shot = async (name) => { await page.waitForTimeout(300); await page.screenshot({ path: `${out}/${name}.png` }); };
await page.addInitScript(() => {
  window.__starts = 0;
  const orig = AudioBufferSourceNode.prototype.start;
  AudioBufferSourceNode.prototype.start = function (...a) { window.__starts++; return orig.apply(this, a); };
});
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
let read = page.getByRole("button", { name: "Read aloud" });
if (!(await read.count())) {
  // No answer in the demo thread yet: send a message and wait for the demo answer.
  await page.getByRole("textbox", { name: "Message", exact: true }).fill("Say hello in two sentences.");
  await page.keyboard.press("Enter");
  await page.waitForTimeout(4000);
  read = page.getByRole("button", { name: "Read aloud" });
}
ok("Read aloud button on an answer", await read.count());
await read.last().click();
await page.waitForTimeout(450);
ok("playing state shown (Stop reading)", await page.getByRole("button", { name: "Stop reading" }).count());
ok("audio started through Web Audio", await page.evaluate(() => window.__starts > 0));
await shot("01-reading");
await page.getByRole("button", { name: "Stop reading" }).click();
await page.waitForTimeout(500);
ok("stopped, back to Read aloud", !(await page.getByRole("button", { name: "Stop reading" }).count()));
await shot("02-stopped");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
