// Click-through for local model servers, GitHub alternatives and connectors from other apps (2026-12-06, DEV-33..35)
// (vite preview on 127.0.0.1:4173): Browse providers (9router list), Browse connectors (Claude's defaults first,
// Google ones disabled), adding Notion as a connector, sign-in, tool count, switching it on in a Develop chat, a
// remote demo model asking for a tool, the result going back folded, and the follow-up answer. Contacts nothing
// outside the machine. Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
import { writeFileSync } from "node:fs";
const out = process.argv[2];
const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1600, height: 1000 }, deviceScaleFactor: 1 });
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
await nav("Connections");
await page.waitForTimeout(500);
await page.getByRole("switch", { name: "Let the app contact the services in Connections" }).click();
// 1. Local model server from Browse providers.
await page.getByRole("button", { name: "Browse providers" }).click();
await page.waitForTimeout(200);
ok("local servers listed first", await page.getByRole("list", { name: "Local model servers" }).getByText("LM Studio").count());
ok("AnythingLLM listed", await page.getByRole("button", { name: "Use AnythingLLM" }).count());
ok("9router registry providers featured", await page.getByRole("list", { name: "Well-known providers" }).getByText("Venice AI").count());
await shot("01-local-servers");
await page.getByRole("button", { name: "Use LM Studio" }).click();
await page.waitForTimeout(200);
ok("LM Studio fills a local draft", (await page.locator("#conn-kind").inputValue()) === "local" && (await page.locator("#conn-url").inputValue()) === "http://127.0.0.1:1234/v1");
await page.getByRole("button", { name: "Save…" }).click();
await page.waitForTimeout(500);
const lmRow = page.locator("table tbody tr", { hasText: "LM Studio" });
await lmRow.getByRole("button", { name: "Test" }).click();
await page.waitForTimeout(700);
ok("local server lists its models", await lmRow.getByText(/2 models: qwen2.5-7b-instruct/).count());
// A public http address is refused for a local server.
await page.getByRole("button", { name: "Add", exact: true }).click();
await page.locator("#conn-name").fill("Bad");
await page.locator("#conn-kind").selectOption("local");
await page.locator("#conn-url").fill("http://llm.example.com/v1");
await page.getByRole("button", { name: "Save…" }).click();
await page.waitForTimeout(500);
ok("public http refused for a local server", (await page.locator("table tbody tr").count()) === 1);
await page.getByRole("button", { name: "Cancel" }).click();
// 2. A self-hosted Gitea as a code server.
await page.getByRole("button", { name: "Add", exact: true }).click();
await page.locator("#conn-name").fill("Home Gitea");
await page.locator("#conn-kind").selectOption("gitea");
await page.locator("#conn-url").fill("https://git.example.org");
await page.getByRole("button", { name: "Save…" }).click();
await page.waitForTimeout(500);
const gRow = page.locator("table tbody tr", { hasText: "Home Gitea" });
await gRow.getByRole("button", { name: "Test" }).click();
await page.waitForTimeout(700);
ok("code server answers", await gRow.getByText("Code server answered.").count());
await shot("02-local-and-code-server");
// 3. Connectors from other apps.
await page.getByRole("button", { name: "Browse connectors" }).click();
await page.getByLabel("Search connectors").fill("neon");
await page.waitForTimeout(200);
ok("Neon offered, marked as also in Antigravity", await page.getByRole("list", { name: "More connectors" }).getByText(/also in Antigravity/).count());
await page.getByLabel("Search connectors").fill("");
ok("55+ connectors", (await page.locator(".provider-catalog .provider-row").count()) >= 55);
await shot("03-connectors-also-in");
await page.getByRole("button", { name: "Close connectors" }).click();
// 4. Develop: link repositories on other hosts; local models in the picker.
await nav("Develop");
await page.waitForTimeout(800);
const link = async (name) => {
  await page.getByLabel("Link a GitHub repository").fill(name);
  await page.getByRole("button", { name: "Link", exact: true }).click();
  await page.waitForTimeout(600);
};
await link("https://codeberg.org/forgejo/forgejo.git");
ok("Codeberg repository linked with its host", await page.getByText("codeberg.org/forgejo/forgejo", { exact: true }).count() && await page.getByText("Codeberg (Forgejo)", { exact: true }).count());
await link("gitlab.com/gitlab-org/gitlab-runner");
ok("GitLab repository linked", await page.getByText("gitlab.com/gitlab-org/gitlab-runner", { exact: true }).count());
await link("git.example.org/me/app");
ok("self-hosted Gitea repository linked through its connection", await page.getByText("git.example.org/me/app", { exact: true }).count());
await link("git.unknown.org/me/app");
ok("unknown host asks for a connection", await page.getByText(/Add git.unknown.org under Connections/).count());
await link("codeberg.org/a/..");
ok("traversal refused", await page.getByText(/host\/owner\/name/).count());
await shot("04-repositories-other-hosts");
const rail = page.getByRole("complementary", { name: "Develop navigation" });
await rail.getByRole("treeitem", { name: /Plan the Develop tab/ }).first().getByRole("button").first().click();
await page.waitForTimeout(1000);
const opts = await page.getByRole("combobox", { name: "Model" }).locator("option").allTextContents();
ok("local server models in the model picker", opts.some((o) => o.includes("qwen2.5-7b-instruct · LM Studio")));
await page.getByRole("button", { name: "Connectors" }).click();
await page.waitForTimeout(300);
await page.locator(".dev-connectors").getByRole("button", { name: "Add files" }).click();
await page.waitForTimeout(700);
ok("file picker opens for a non-GitHub repository", (await page.getByRole("list", { name: "Repository files" }).locator("li").count()) > 0);
await shot("05-picker-and-models");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
