// NTI-41 click-through (2026-12-12) in the browser preview (vite preview on 127.0.0.1:4173, demo bridge that runs
// nothing): Develop › Quality › Overview has the "Speed up this project" card; Speed up shows the 5-step pipeline;
// scan → ranked list → port with the model → verify → switch on → disable; switch-on is disabled until verify passed.
// The demo cannot show the native dialogs (the desktop shell shows them; bridge tests prove they are asked).
// Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1600, height: 1100 }, deviceScaleFactor: 2 })).newPage();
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
await page.getByRole("tablist", { name: "Develop sections" }).getByRole("tab", { name: /Quality/ }).click();
await page.waitForTimeout(800);
await page.getByRole("textbox", { name: "Folder path" }).fill("/home/[REDACTED:username]/projects/demo-project");
await page.getByRole("button", { name: "Attach", exact: true }).click();
await page.waitForTimeout(1500);
ok("overview card shown", await page.getByText("Speed up this project").count());
await page.getByRole("button", { name: "Open Speed up" }).click();
await page.waitForTimeout(800);
const steps = page.getByRole("list", { name: "Speed up steps" });
ok("five steps", (await steps.locator("li").count()) === 5);
await shot("01-speed-up-empty");
await page.getByRole("textbox", { name: "App command" }).fill('python3 "app.py"');
await page.getByRole("button", { name: "Scan", exact: true }).click();
await page.waitForTimeout(1000);
const ranked = page.getByRole("table", { name: "Ranked functions" });
ok("ranked list shows worth-porting first", (await ranked.locator("tbody tr").first().innerText()).includes("fuzzy.find_duplicates"));
ok("why-not text shown", await ranked.getByText("does I/O: print").count());
await page.getByRole("textbox", { name: "Local model that writes the port" }).fill("qwen2.5-coder-7b-instruct");
await shot("02-ranked");
await ranked.getByRole("button", { name: "Port with the model" }).click();
await page.waitForTimeout(1200);
const ports = page.getByRole("table", { name: "Ports" });
ok("port listed as verified", await ports.getByText(/Passed/).count());
await ports.getByRole("button", { name: "Verify" }).click();
await page.waitForTimeout(800);
ok("switch-on offered after verify", await ports.getByRole("button", { name: "Switch on…" }).isEnabled());
await shot("03-port-verified");
await ports.getByRole("button", { name: "Switch on…" }).click();
await page.waitForTimeout(1000);
ok("port on", await ports.getByText("On", { exact: true }).count());
ok("enable step done", (await steps.locator("li").last().innerText()).includes("Done"));
await shot("04-switched-on");
await ports.getByRole("button", { name: "Disable" }).click();
await page.waitForTimeout(800);
ok("disable switches back", await ports.getByText("Off", { exact: true }).count());
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
console.log(results.map((r) => `${r.ok ? "PASS" : "FAIL"} ${r.check}`).join("\n"));
console.log(errors.length ? `errors: ${errors.join(" | ")}` : "no page errors");
await browser.close();
process.exit(results.every((r) => r.ok) && !errors.length ? 0 : 1);
