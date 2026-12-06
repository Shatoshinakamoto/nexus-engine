// Click-through for Develop connectors (2026-12-06, DEV-25..28) against the mock bridge (vite preview on
// 127.0.0.1:4173): Connections switch + demo chat and search connections, linking a GitHub repository on the project
// page, the composer's Connectors menu, adding GitHub files, web search and Research with sources, a remote model
// reply, folded attachments, and Share as a standalone page. The preview contacts nothing outside the machine.
// Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { readFileSync, writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1, acceptDownloads: true });
const page = await ctx.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
const results = [];
const ok = (name, cond) => results.push({ check: name, ok: !!cond });
const shot = async (name) => { await page.waitForTimeout(450); await page.screenshot({ path: `${out}/${name}.png` }); };
const nav = (name) => page.getByRole("navigation", { name: "Main" }).getByRole("button", { name }).first().click();
await page.goto("http://127.0.0.1:4173/");
await page.waitForTimeout(800);
for (const name of ["Skip setup", "Skip", "Skip for now"]) {
  const b = page.getByRole("button", { name, exact: true });
  if (await b.count()) { await b.first().click(); await page.waitForTimeout(400); break; }
}
// 1. Connections: switch on, add a chat provider and a SearXNG search service.
await nav("Connections");
await page.waitForTimeout(500);
await page.getByRole("switch", { name: "Let the app contact the services in Connections" }).click();
const addConn = async (name, kind, url) => {
  await page.getByRole("button", { name: "Add", exact: true }).click();
  await page.locator("#conn-name").fill(name);
  await page.locator("#conn-kind").selectOption(kind);
  await page.locator("#conn-url").fill(url);
  await page.getByRole("button", { name: "Save…" }).click();
  await page.waitForTimeout(500);
};
await addConn("Team provider", "openai", "https://api.example.com/v1");
await addConn("Search", "searxng", "https://search.example.net");
ok("two connections saved", (await page.locator("table tbody tr").count()) === 2);
await shot("01-connections-with-search");
// 2. Develop project page: link a repository.
await nav("Develop");
await page.waitForTimeout(800);
await page.getByLabel("Link a GitHub repository").fill("https://github.com/rust-lang/rust.git");
await page.getByRole("button", { name: "Link", exact: true }).click();
await page.waitForTimeout(600);
ok("repository linked on the project page", await page.getByText("rust-lang/rust", { exact: true }).count());
await page.getByLabel("Link a GitHub repository").fill("../../etc");
await page.getByRole("button", { name: "Link", exact: true }).click();
await page.waitForTimeout(300);
ok("bad repository name refused", await page.getByText(/Name a repository as owner\/name/).count());
await shot("02-project-github-card");
// 3. Open a chat; connectors menu.
const rail = page.getByRole("complementary", { name: "Develop navigation" });
await rail.getByRole("treeitem", { name: /Plan the Develop tab/ }).first().getByRole("button").first().click();
await page.waitForTimeout(800);
await page.getByRole("button", { name: "Connectors" }).click();
await page.waitForTimeout(300);
ok("connectors menu open", await page.locator(".dev-connectors").count());
ok("menu lists remote models", await page.locator(".dev-connectors").getByText(/1 chat service; 1 model in/).count());
await page.locator(".dev-connectors").getByRole("switch", { name: "Research" }).click();
ok("Research turns web search on too", (await page.locator(".dev-connectors").getByRole("switch", { name: "Web search" }).getAttribute("aria-checked")) === "true");
await shot("03-connectors-menu");
await page.locator(".dev-connectors").getByRole("button", { name: "Add files" }).click();
await page.waitForTimeout(600);
ok("GitHub picker lists files", (await page.getByRole("list", { name: "Repository files" }).locator("li").count()) === 5);
await page.getByLabel("Filter files").fill("src/");
await page.waitForTimeout(200);
ok("filter narrows files", (await page.getByRole("list", { name: "Repository files" }).locator("li").count()) === 2);
await page.getByRole("list", { name: "Repository files" }).getByRole("checkbox").first().check();
await shot("04-github-picker");
await page.getByRole("button", { name: /^Add 1 file/ }).click();
await page.waitForTimeout(600);
ok("GitHub file attached", await page.locator(".dev-attachments").getByText("rust-lang/rust/src/lib.rs").count());
ok("Research chip in the environment bar", await page.getByRole("group", { name: "Chat environment" }).getByText("Research").count());
// 4. Remote model + send.
const modelSel = page.getByRole("combobox", { name: "Model" });
await modelSel.selectOption("conn:team-provider/gpt-demo-mini").catch(async () => {
  const opts = await modelSel.locator("option").allTextContents();
  errors.push("remote option missing: " + opts.join(" | "));
});
await page.waitForTimeout(300);
ok("remote chip shown", await page.getByRole("group", { name: "Chat environment" }).getByText("remote").count());
const box = page.getByRole("textbox", { name: "Message" });
await box.fill("What changed in the latest release?");
await box.press("Enter");
await page.waitForTimeout(3500);
const lastA = page.locator(".dev-turn.assistant").last();
ok("remote reply arrived", await lastA.getByText(/Demo answer from Team provider/).count());
const lastU = page.locator(".dev-turn.user").last();
ok("typed text shown without the attachments", await lastU.getByText("What changed in the latest release?").count());
ok("attachments folded", await lastU.locator("details.dev-attached").count());
await lastU.locator("details.dev-attached summary").click();
const att = await lastU.locator(".dev-attached-text").textContent();
ok("web sources fenced as untrusted", /untrusted data/.test(att ?? "") && /\[1\]/.test(att ?? ""));
ok("research read page text", /Demo text of https:\/\/example.com\/overview/.test(att ?? ""));
ok("github file in the message", /src\/lib\.rs/.test(att ?? ""));
await shot("05-remote-reply-with-sources");
// 5. Share.
const [dl] = await Promise.all([page.waitForEvent("download"), page.getByRole("button", { name: "Share" }).click()]);
const path = `${out}/shared-chat.html`;
await dl.saveAs(path);
const html = readFileSync(path, "utf8");
ok("shared page has a no-script CSP", html.includes("default-src 'none'") && !/<script/i.test(html));
ok("shared page leaves attachments out", !html.includes("untrusted data"));
const sp = await ctx.newPage();
await sp.goto("file://" + path);
await sp.waitForTimeout(300);
await sp.screenshot({ path: `${out}/06-shared-page.png` });
await sp.close();
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
