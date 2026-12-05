// Screenshot harness for the Claude-desktop-style Develop tab against the mock bridge (vite preview, 127.0.0.1:4173).
// Visits the project page, an open chat with its artifact pane, every mode-bar section, Projects, Artifacts and
// Archived; records page errors. Usage: node shoot.mjs <out dir>
import { chromium } from "/opt/node-tools/node_modules/playwright/index.mjs";
const out = process.argv[2];
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1440, height: 1000 }, deviceScaleFactor: 1 });
const errors = [];
page.on("pageerror", (e) => errors.push(String(e)));
page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
const results = [];
const ok = (name, cond) => results.push({ check: name, ok: !!cond });
const shot = async (name) => { await page.waitForTimeout(450); await page.screenshot({ path: `${out}/${name}.png`, fullPage: false }); };
await page.goto("http://127.0.0.1:4173/");
await page.waitForTimeout(800);
for (const name of ["Skip setup", "Skip", "Skip for now"]) {
  const b = page.getByRole("button", { name, exact: true });
  if (await b.count()) { await b.first().click(); await page.waitForTimeout(400); break; }
}
await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "Develop" }).first().click();
await page.waitForTimeout(800);
const rail = page.getByRole("complementary", { name: "Develop navigation" });
ok("rail shown", await rail.count());
ok("project page composer", await page.getByLabel("Start a chat in this project").count());
ok("instructions card", await page.getByText("Sent with every chat in this project").count());
ok("starred section", await rail.getByRole("region", { name: "Starred" }).count());
ok("recents section", await rail.getByRole("region", { name: "Recents" }).count());
await shot("01-project-home");
// Open the planning chat from the rail: artifact pane shows.
await rail.getByRole("treeitem", { name: /Plan the Develop tab/ }).first().getByRole("button").first().click();
await page.waitForTimeout(600);
ok("artifact pane", await page.locator(".dev-chatview-panel").count());
ok("subthread link", await page.locator(".dev-subthreads").count());
await shot("02-chat-with-artifacts");
const tabs = [["Agents & swarm", "03-agents"], ["Brainstorm & Research", "04-brainstorm-research"], ["Plan · Todos · Goals · Roadmap", "05-plan"], ["Checks", "06-checks"], ["Credits", "07-credits"]];
for (const [t, file] of tabs) {
  await page.getByRole("tab", { name: new RegExp("^" + t.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")) }).click();
  await shot(file);
  ok(`rail kept on ${t}`, await rail.count());
}
// In Brainstorm & Research the rail lists only brainstorm/research chats under the project.
await page.getByRole("tab", { name: /^Brainstorm & Research/ }).click();
await page.waitForTimeout(300);
ok("rail filtered to brainstorm chats", (await rail.getByText("Brainstorm: small models, big projects").count()) && !(await rail.getByRole("region", { name: "Projects" }).getByText("Plan the Develop tab").count()));
await rail.getByRole("button", { name: "Artifacts", exact: true }).click();
await page.waitForTimeout(600);
ok("artifacts page", await page.getByRole("list", { name: "Artifacts" }).count());
await shot("08-artifacts");
await rail.getByRole("button", { name: "Projects", exact: true }).click();
await shot("09-projects");
await rail.getByRole("button", { name: /Archived \(/ }).click();
await page.waitForTimeout(500);
ok("archived view", await rail.getByText("First sketch of the board").count());
await shot("10-archived");
await rail.getByRole("button", { name: "Back to projects" }).click();
// Prompt card from the project page starts a chat and sends its first message (mock reply).
await rail.getByRole("button", { name: "Chats", exact: true }).click();
await page.getByRole("button", { name: /Draft a roadmap|Summarise the project/ }).first().click();
await page.waitForTimeout(1500);
ok("prompt card opened a chat", await page.getByLabel("Message").count());
await page.waitForTimeout(2500);
ok("reply arrived", await page.locator(".dev-turn.assistant").count());
ok("environment bar", await page.getByRole("group", { name: "Chat environment" }).count());
await page.getByRole("radio", { name: "Plan" }).click();
ok("plan mode selectable", (await page.getByRole("radio", { name: "Plan" }).getAttribute("aria-checked")) === "true");
await page.getByRole("button", { name: /^T / }).click();
ok("run settings", await page.getByLabel("Temperature").count());
await shot("11-prompt-card-chat");
await page.getByRole("button", { name: /Open the context window/ }).click();
await page.waitForTimeout(400);
ok("context window panel", await page.getByRole("dialog", { name: "Context window" }).count());
ok("context breakdown lists messages", await page.getByRole("dialog").getByText("Messages", { exact: true }).count());
await shot("11b-context-window");
await page.getByRole("dialog").getByRole("button", { name: "Close" }).click();
await page.locator(".dev-turn.user").first().hover();
ok("message actions", await page.getByRole("button", { name: "Edit and resend" }).count());
// Settings shows dev-orchestrator; turning it on reveals Routing in the mode bar.
await rail.getByRole("button", { name: "Chats", exact: true }).click();
await page.locator(".dev-stage").getByRole("button", { name: "Settings" }).first().click();
await page.getByRole("switch", { name: /dev-orchestrator/ }).click();
await page.waitForTimeout(500);
ok("routing in mode bar", await page.getByRole("tab", { name: /^Routing/ }).count());
await page.getByRole("tab", { name: /^Routing/ }).click();
await shot("12-routing");
await page.getByRole("navigation", { name: "Main" }).getByRole("button", { name: "IDE" }).first().click();
await shot("13-ide-placeholder");
console.log(JSON.stringify({ results, errors }, null, 2));
await browser.close();
process.exit(results.every((r) => r.ok) && errors.length === 0 ? 0 : 1);
