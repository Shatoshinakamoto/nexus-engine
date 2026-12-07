// Click-through for Develop › Quality and the app-wide hubs (2026-12-07, plan QAH-5..QAH-8) in the browser preview
// (vite preview on 127.0.0.1:4173, demo bridge). Checks: the Quality tab replaces Checks/Credits/Docs tabs, attach
// the demo folder, overview shows Now/Next for three kinds, Security lists tools/references, add installed tools as
// checks, approve one, run approved (pipeline turns done), start the AI review (chat opens with the prompt), Docs and
// Checks sub-panels embed the old panels, "Show beside" shows a second panel, the Runtime hub strip switches views,
// the "Merged hubs" preset hides member entries; no page errors.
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
const nav = page.getByRole("navigation", { name: "Main" });
await nav.getByRole("button", { name: "Develop" }).first().click();
await page.waitForTimeout(800);
const modes = page.getByRole("tablist", { name: "Develop sections" });
ok("Quality tab present", await modes.getByRole("tab", { name: /Quality/ }).count());
ok("old Checks tab folded into Quality", !(await modes.getByRole("tab", { name: /^Checks/ }).count()));
ok("Agents/Brainstorm/Coordinator folded into Work", !(await modes.getByRole("tab", { name: /^Agents|^Brainstorm|^Coordinator/ }).count()));
await modes.getByRole("tab", { name: /Quality/ }).click();
await page.waitForTimeout(800);
// Attach through the Docs sub-panel's attach form is not shown before a folder exists; use Chat workspace attach via Docs.
ok("asks to attach a folder first", await page.getByText("Attach the project's folder").count());
await page.getByRole("textbox", { name: "Folder path" }).fill("/home/[REDACTED:username]/projects/demo-project");
await page.getByRole("button", { name: "Attach", exact: true }).click();
await page.waitForTimeout(1200);
const hub = page.getByRole("tablist", { name: "Quality sections" });
ok("hub opens after attach", await hub.count());
ok("stacks shown", await page.getByText(/Rust · JavaScript \/ TypeScript · CI workflows/).count());
for (const t of ["Overview", "Security", "Optimization", "Latency", "Docs & summaries", "Checks", "Credits"]) ok(`sub-panel tab ${t}`, await hub.getByRole("tab", { name: new RegExp(`^${t.replace(/[&]/g, "&")}`) }).count());
ok("overview has Now for three kinds", (await page.getByLabel("Now and next").count()) === 3);
await shot("01-quality-overview");
await hub.getByRole("tab", { name: /^Security/ }).click();
await page.waitForTimeout(600);
const tools = page.getByRole("list", { name: "Security tools" });
ok("security tools listed", (await tools.locator("li").count()) === 5);
ok("not-installed tool flagged", await tools.locator("li").filter({ hasText: "OSV-Scanner" }).getByText("not installed").count());
ok("references listed", await page.getByRole("list", { name: "Security references" }).getByText("RustSec advisory database").count());
ok("allow-listed link has Open", await page.getByRole("list", { name: "Security references" }).locator("li").filter({ hasText: "GitHub Advisory Database" }).getByRole("button", { name: "Open" }).count());
ok("other link offers Copy", await page.getByRole("list", { name: "Security references" }).locator("li").filter({ hasText: "OWASP Top 10" }).getByRole("button", { name: "Copy link" }).count());
ok("now = first tool", await page.getByLabel("Now and next").getByText(/Secret scan \(gitleaks\)/).count());
await page.getByRole("button", { name: /Add 3 installed tools as checks/ }).click();
await page.waitForTimeout(1200);
ok("tools became checks (Approve buttons)", (await tools.getByRole("button", { name: "Approve…" }).count()) === 3);
await tools.locator("li").filter({ hasText: "Secret scan (gitleaks)" }).getByRole("button", { name: "Approve…" }).click();
await page.waitForTimeout(800);
ok("approved shows", await tools.locator("li").filter({ hasText: "Secret scan (gitleaks)" }).getByText("approved").count());
await page.getByRole("button", { name: "Run approved checks" }).click();
await page.waitForTimeout(1800);
ok("ran: gitleaks passed", await tools.locator("li").filter({ hasText: "Secret scan (gitleaks)" }).getByText("passed").count());
ok("now moved past gitleaks", !(await page.getByLabel("Now and next").getByText(/Now:.*gitleaks/).count()));
ok("findings table shows CWE-798 (QAH-9)", await page.getByRole("table", { name: "Security findings" }).getByText("CWE-798").count());
await shot("02-quality-security");
await page.getByLabel("Quality sections: panel shown beside").selectOption("checks");
await page.waitForTimeout(900);
ok("Checks shown beside", await page.getByRole("region", { name: "Checks (beside)" }).count());
await shot("03-security-beside-checks");
await page.getByLabel("Quality sections: panel shown beside").selectOption("");
await hub.getByRole("tab", { name: /^Docs/ }).click();
await page.waitForTimeout(900);
ok("Docs panel embedded", await page.getByText("Summary: demo-project").count());
await hub.getByRole("tab", { name: /^Security/ }).click();
await page.waitForTimeout(500);
await page.getByRole("button", { name: "Start AI review" }).click();
await page.waitForTimeout(1500);
ok("review chat opened with the prompt", await page.getByText(/You are the NEXUS security auditor/).count());
ok("review prompt carries parsed findings", await page.getByText(/Findings parsed from the tools' SARIF reports/).count());
await shot("04-security-review-chat");
// Scheduled re-audits (QAH-10) and the Work hub (QAH-12).
await modes.getByRole("tab", { name: /Quality/ }).click();
await page.waitForTimeout(700);
await page.getByRole("tablist", { name: "Quality sections" }).getByRole("tab", { name: /^Overview/ }).click();
await page.waitForTimeout(400);
await page.getByLabel("Re-audit schedule").selectOption("6");
await page.waitForTimeout(300);
ok("schedule shows next run (QAH-10)", await page.getByLabel("Next scheduled run").count());
await shot("06-quality-overview-schedule");
await modes.getByRole("tab", { name: /^Work/ }).click();
await page.waitForTimeout(900);
const work = page.getByRole("tablist", { name: "Work sections" });
ok("work hub has four sub-panels (QAH-12)", (await work.getByRole("tab").count()) === 4);
await work.getByRole("tab", { name: /^Coordinator/ }).click();
await page.waitForTimeout(900);
ok("coordinator opens inside Work", (await work.getByRole("tab", { name: /^Coordinator/ }).getAttribute("aria-selected")) === "true");
await shot("07-work-hub-coordinator");
// App-wide hubs.
await nav.getByRole("button", { name: "Runtime" }).first().click();
await page.waitForTimeout(900);
const strip = page.getByRole("tablist", { name: "Runtime & slicing views" });
ok("runtime hub strip shown", await strip.count());
await strip.getByRole("tab", { name: "Fourth mode" }).click();
await page.waitForTimeout(900);
ok("strip switched to Fourth mode", (await strip.getByRole("tab", { name: "Fourth mode" }).getAttribute("aria-selected")) === "true");
await shot("05-runtime-hub-fourth");
await nav.getByRole("button", { name: "Tools" }).first().click();
await page.waitForTimeout(700);
ok("tools hub strip shown", await page.getByRole("tablist", { name: "Tools & connections views" }).count());
await nav.getByRole("button", { name: "Chat" }).first().click();
await page.waitForTimeout(700);
ok("no strip on Chat", !(await page.locator(".hub-strip").count()));
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
ok("no page errors", errors.length === 0);
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
await browser.close();
process.exit(failed.length ? 1 : 0);
