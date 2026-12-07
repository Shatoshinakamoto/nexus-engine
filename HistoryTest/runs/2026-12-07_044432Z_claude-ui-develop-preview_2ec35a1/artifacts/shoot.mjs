// Click-through for the Coordinator panel (2026-12-07, CWF-9) in the browser preview (vite preview on
// 127.0.0.1:4173, demo bridge): open Develop › Coordinator, see threads, the PC queue, rules and the open decision;
// reorder the queue, free the PC (next thread gets "your turn"), answer the irreversible decision with the
// recommended option, send a directive, accept a suggested rule, turn on auto-decide; no page errors.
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
await page.getByRole("tab", { name: "Coordinator" }).click();
await page.waitForTimeout(800);
const panel = page.getByLabel("Coordinator", { exact: true });
ok("panel opens", await panel.count());
ok("threads listed with coordinator", await page.getByRole("list", { name: "Coordinated threads" }).getByText("coordinator").count());
const queue = page.getByLabel("Owner PC queue");
ok("PC holder shown", await queue.getByText("GPU benchmark").count());
ok("open irreversible decision shown", await page.getByRole("group", { name: /Delete the old 600B/ }).getByText("cannot be undone").count());
await shot("01-coordinator");
// Reorder: move the native runtime thread up.
await page.getByRole("button", { name: "Move Native runtime up" }).click();
await page.waitForTimeout(500);
const firstWaiting = await queue.locator(".row").nth(1).innerText();
ok("queue reordered (native runtime now first in line)", firstWaiting.includes("Native runtime"));
// Free the PC: the next thread gets its turn and the coordinator a handoff note.
await queue.getByRole("button", { name: "Free it now" }).click();
await page.waitForTimeout(600);
ok("next thread now holds the PC", (await queue.locator(".row").first().innerText()).includes("Native runtime"));
const msgs = page.getByRole("list", { name: "Coordinator messages" });
ok("turn message posted", await msgs.getByText(/Your turn on Owner PC/).count());
ok("handoff note to coordinator", await msgs.getByText(/released Owner PC; next/).count());
await shot("02-after-release");
// Answer the decision with the recommended option.
await page.getByRole("button", { name: /Keep them \(recommended\)/ }).click();
await page.waitForTimeout(600);
ok("decision answered, card gone", !(await page.getByText(/Decisions waiting for you/).count()));
ok("answer delivered as your words", await msgs.getByText(/Decision "Delete the old 600B/).count());
// Directive to every thread, kept as a rule.
await page.getByRole("textbox", { name: "Directive" }).fill("Desktop checks before GPU work; keep coding in the cloud while you wait.");
await page.getByRole("switch", { name: "Also keep it as a standing rule" }).click();
await page.getByRole("button", { name: "Send to all threads" }).click();
await page.waitForTimeout(600);
ok("directive sent to 4 threads", (await msgs.getByText("Desktop checks before GPU work; keep coding in the cloud while you wait.").count()) === 4);
ok("directive kept as rule", await page.getByRole("list", { name: "Standing rules" }).getByText("Desktop checks before GPU work").count());
// Accept the model's suggested rule.
await page.getByRole("list", { name: "Standing rules" }).getByRole("button", { name: "Accept" }).click();
await page.waitForTimeout(500);
ok("suggested rule accepted", !(await page.getByText(/suggested by/).count()));
// Auto-decide switch.
await page.getByRole("switch", { name: "Auto-decide" }).click();
await page.waitForTimeout(500);
ok("auto-decide on", (await page.getByRole("switch", { name: "Auto-decide" }).getAttribute("aria-checked")) === "true");
await shot("03-directive-rules");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
