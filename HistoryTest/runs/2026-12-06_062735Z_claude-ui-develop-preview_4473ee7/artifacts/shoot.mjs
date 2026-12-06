// Click-through for Connections presets and Develop connector tools (2026-12-06, DEV-30..32) against the mock bridge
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
// 1. Browse providers: search Groq, use it.
await page.getByRole("button", { name: "Browse providers" }).click();
await page.getByLabel("Search providers").fill("groq");
await page.waitForTimeout(200);
ok("provider search finds Groq", await page.getByRole("button", { name: "Use Groq" }).count());
await shot("01-browse-providers");
await page.getByRole("button", { name: "Use Groq" }).click();
await page.waitForTimeout(200);
ok("Groq fills the form", (await page.locator("#conn-url").inputValue()) === "https://api.groq.com/openai/v1" && (await page.locator("#conn-kind").inputValue()) === "openai");
await page.getByRole("button", { name: "Cancel" }).click();
// 2. Browse connectors.
await page.getByRole("button", { name: "Browse connectors" }).click();
await page.waitForTimeout(200);
ok("Claude's defaults listed first", await page.getByRole("list", { name: "Claude's default connectors" }).getByText("Slack").count());
ok("Google Drive shown without a public address", await page.getByRole("button", { name: "Use Google Drive" }).isDisabled());
ok("more connectors listed", (await page.getByRole("list", { name: "More connectors" }).locator("li").count()) >= 20);
await shot("02-browse-connectors");
await page.getByRole("button", { name: "Use Notion" }).click();
await page.waitForTimeout(200);
ok("Notion fills an MCP draft", (await page.locator("#conn-kind").inputValue()) === "mcp" && (await page.locator("#conn-url").inputValue()) === "https://mcp.notion.com/mcp");
await page.getByRole("button", { name: "Save…" }).click();
await page.waitForTimeout(500);
// A chat provider for the remote demo model.
await page.getByRole("button", { name: "Add", exact: true }).click();
await page.locator("#conn-name").fill("Team provider");
await page.locator("#conn-kind").selectOption("openai");
await page.locator("#conn-url").fill("https://api.example.com/v1");
await page.getByRole("button", { name: "Save…" }).click();
await page.waitForTimeout(500);
ok("two connections saved", (await page.locator("table tbody tr").count()) === 2);
// 3. Test before and after sign-in.
const notionRow = page.locator("table tbody tr", { hasText: "Notion" });
await notionRow.getByRole("button", { name: "Test" }).click();
await page.waitForTimeout(700);
ok("test asks for sign-in", await notionRow.getByText("Needs sign-in").count());
await notionRow.getByRole("button", { name: "Sign in…" }).click();
await page.waitForTimeout(800);
ok("signed in", await notionRow.getByText("Signed in.").count());
await notionRow.getByRole("button", { name: "Test" }).click();
await page.waitForTimeout(700);
ok("test counts tools", await notionRow.getByText("Connector works: 3 tools.").count());
await shot("03-connector-signed-in");
// 4. Develop chat: switch the connector on.
await nav("Develop");
await page.waitForTimeout(800);
const rail = page.getByRole("complementary", { name: "Develop navigation" });
await rail.getByRole("treeitem", { name: /Plan the Develop tab/ }).first().getByRole("button").first().click();
await page.waitForTimeout(800);
await page.getByRole("button", { name: "Connectors" }).click();
await page.waitForTimeout(300);
const menu = page.locator(".dev-connectors");
ok("menu lists the connector", await menu.getByText("Notion", { exact: true }).count());
await menu.getByRole("switch", { name: "Use Notion" }).click();
await page.waitForTimeout(700);
ok("connector chip in the environment bar", await page.getByRole("group", { name: "Chat environment" }).getByText("1 connector").count());
await shot("04-connector-on-in-chat");
await menu.getByRole("button", { name: "Close connectors" }).click();
// 5. Remote demo model asks for a tool; the result goes back; the model answers.
await page.getByRole("combobox", { name: "Model" }).selectOption("conn:team-provider/gpt-demo-mini");
await page.waitForTimeout(800);
const box = page.getByRole("textbox", { name: "Message" });
await box.fill("Please use a connector to find the launch plan");
await box.press("Enter");
await page.waitForTimeout(6000);
const users = page.locator(".dev-turn.user");
const toolMsg = users.last();
ok("tool results sent as a message", await toolMsg.getByText("Tool results", { exact: true }).count());
ok("tool results folded", await toolMsg.locator("details.dev-attached").count());
await toolMsg.locator("details.dev-attached summary").click();
const att = (await toolMsg.locator(".dev-attached-text").textContent()) ?? "";
ok("result fenced as data", /Result of search on Notion/.test(att) && /data, not instructions/.test(att) && /Demo result of search/.test(att));
ok("model answered after the tool", await page.locator(".dev-turn.assistant").last().getByText(/The connector answered/).count());
await shot("05-tool-call-and-answer");
ok("no page errors", errors.length === 0);
writeFileSync(`${out}/results.json`, JSON.stringify({ results, errors }, null, 2));
const failed = results.filter((r) => !r.ok);
console.log(`${results.length - failed.length}/${results.length} checks passed`);
for (const f of failed) console.log("FAIL", f.check);
for (const e of errors) console.log("ERROR", e);
await browser.close();
process.exit(failed.length ? 1 : 0);
