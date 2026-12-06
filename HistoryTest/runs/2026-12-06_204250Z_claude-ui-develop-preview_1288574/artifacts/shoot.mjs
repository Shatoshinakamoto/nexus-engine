// Click-through for dictation (2026-12-06, DEV-29) in the browser preview (vite preview on 127.0.0.1:4173) with
// Chromium's fake microphone: the Dictate button, recording state, stop, the demo transcript landing in the
// message box (not sent), and the microphone track ending. Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch({ args: ["--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream"] });
const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1, permissions: ["microphone"] });
const page = await ctx.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
const results = [];
const ok = (name, cond) => results.push({ check: name, ok: !!cond });
const shot = async (name) => { await page.waitForTimeout(400); await page.screenshot({ path: `${out}/${name}.png` }); };
await page.addInitScript(() => {
  // Count live microphone tracks so the check can see that recording stops them.
  const orig = navigator.mediaDevices.getUserMedia.bind(navigator.mediaDevices);
  window.__tracks = [];
  navigator.mediaDevices.getUserMedia = async (c) => { const s = await orig(c); window.__tracks.push(...s.getTracks()); return s; };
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
const dictate = page.getByRole("button", { name: "Dictate" });
ok("Dictate button shown", await dictate.count());
await page.getByRole("textbox", { name: "Message", exact: true }).fill("Please add");
await dictate.click();
await page.waitForTimeout(1500);
ok("recording state shown", await page.getByRole("button", { name: "Stop dictation" }).count());
ok("microphone track live while recording", await page.evaluate(() => window.__tracks.some((t) => t.readyState === "live")));
await shot("01-recording");
await page.getByRole("button", { name: "Stop dictation" }).click();
await page.waitForTimeout(1200);
const msg = await page.getByRole("textbox", { name: "Message", exact: true }).inputValue();
ok("transcript added to the message box, not sent", msg.startsWith("Please add (Demo dictation"));
ok("microphone tracks ended", await page.evaluate(() => window.__tracks.length > 0 && window.__tracks.every((t) => t.readyState === "ended")));
ok("back to Dictate", await page.getByRole("button", { name: "Dictate" }).count());
await shot("02-transcribed");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
