// Click-through for Settings › Backup › Export & share / Import (settings export thread, 2026-12-07) in the
// browser preview (vite preview on 127.0.0.1:4173, demo bridge: no stores, no network). Checks: both cards render,
// file + offline code made, share code + revoke token shown, preview shows a plan, apply reports done, the
// passphrase field appears when keys are included and blocks short passphrases; no page errors.
// Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1400, height: 1000 }, deviceScaleFactor: 1 })).newPage();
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
const nav = page.getByRole("navigation", { name: "Main" });
await nav.getByRole("button", { name: "Settings" }).first().click();
await page.waitForTimeout(600);
await page.getByText("Backup", { exact: true }).first().click();
await page.waitForTimeout(600);
ok("export card shown", await page.getByText("Export & share project settings").count());
ok("import card shown", await page.getByText("Import project settings").count());
await shot("01-backup");
await page.getByRole("button", { name: "Make file and offline code" }).click();
await page.waitForTimeout(900);
ok("offline code shown", await page.getByText("NXS:", { exact: false }).count());
ok("save plain file offered", await page.getByRole("button", { name: "Save plain file" }).count());
await page.getByRole("button", { name: "Make share code" }).click();
await page.waitForTimeout(900);
ok("share code shown", await page.getByText(/Share code: [0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}/).count());
ok("revoke token shown", await page.getByText(/Revoke token/).count());
await shot("02-shared");
// Keys need a passphrase: the buttons stay off until it is long enough.
await page.getByRole("switch", { name: "Include my saved keys (encrypted with a passphrase)" }).click();
ok("section switches have visible names", await page.getByText("Include my saved keys", { exact: true }).count());
await page.waitForTimeout(300);
const pass = page.getByRole("textbox", { name: "Passphrase" }).or(page.locator('input[aria-label="Passphrase"]'));
ok("passphrase field appears", await pass.count());
await pass.first().fill("short");
ok("short passphrase blocks share", await page.getByRole("button", { name: "Make share code" }).isDisabled());
await pass.first().fill("a much longer passphrase");
ok("long passphrase allows share", await page.getByRole("button", { name: "Make share code" }).isEnabled());
await shot("03-keys");
await page.getByRole("textbox", { name: "Share code, offline code or settings" }).fill("3f9a-1c02-77be-d410");
await page.getByRole("button", { name: "Preview", exact: true }).click();
await page.waitForTimeout(900);
ok("plan shown", await page.getByText(/Settings file: profile/).count());
await page.getByRole("button", { name: "Import…", exact: true }).click();
await page.waitForTimeout(900);
ok("apply reports what changed", await page.getByText(/nothing changed/).count());
await shot("04-imported");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`checks: ${results.length - failed.length}/${results.length} passed`);
for (const r of results) console.log(`${r.ok ? "PASS" : "FAIL"} ${r.check}`);
for (const e of errors) console.log("page error:", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
