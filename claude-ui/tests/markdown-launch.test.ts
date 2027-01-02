/**
 * File: claude-ui/tests/markdown-launch.test.ts
 * Purpose: Unit tests for the Markdown renderer used for model replies and help pages (src/lib/markdown.tsx), the
 *          fuzzy matcher (src/lib/fuzzy.ts) and the service launch plans (src/shared/launch.ts).
 * Inputs: hostile Markdown, configs and paths. Outputs: node:test results.
 * Security: model output can never become HTML or a navigable link (CWE-79, CWE-601); parsing is bounded
 *           (CWE-400, CWE-1333). Launch plans bind 127.0.0.1, refuse reserved flags (NIST SC-7), pass arguments as
 *           an array (CWE-78), and never put a secret into a preview (CWE-532, CWE-798).
 * Dependencies: node:test, node:assert, react and react-dom/server (already app dependencies) for static rendering.
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { MAX_MARKDOWN_CHARS, Markdown, headingSlugs, parseBlocks, runnableLang, slugify, splitRow } from "../src/lib/markdown.tsx";
import { fuzzyFilter, fuzzyScore } from "../src/lib/fuzzy.ts";
import { buildLaunchPlan, launchPreview, reservedFlagIn } from "../src/shared/launch.ts";
import { defaultConfig, validateConfig } from "../src/shared/config.ts";
import type { DesktopConfig } from "../src/bridge/types.ts";

const html = (text: string, opts: Record<string, unknown> = {}) => renderToStaticMarkup(createElement(Markdown, { text, ...opts }));

/* ----------------------------------------------------------- Markdown */

test("block parsing: headings, lists, code, quotes, rules and tables", () => {
  const blocks = parseBlocks(["# Title", "", "Some *text*", "continues", "", "- a", "- b", "1. one", "2) two", "```bash", "echo | x", "```", "> quoted", "---", "| A | B |", "|---|:--:|", "| `a|b` | c \\| d |", "<!-- editor note -->", "end"].join("\n"));
  assert.deepEqual(blocks, [
    { kind: "h", level: 1, text: "Title" },
    { kind: "p", text: "Some *text* continues" },
    { kind: "ul", items: ["a", "b"] },
    { kind: "ol", items: ["one", "two"] },
    { kind: "code", lang: "bash", text: "echo | x" },
    { kind: "quote", text: "quoted" },
    { kind: "hr" },
    { kind: "table", head: ["A", "B"], rows: [["`a|b`", "c | d"]] },
    { kind: "p", text: "end" },
  ]);
  assert.deepEqual(splitRow("| 1 | 2 | 3 |"), ["1", "2", "3"]);
  assert.equal(splitRow(`|${"x|".repeat(40)}`).length, 16, "columns are capped");
});

test("parsing is bounded for huge or pathological input", () => {
  const started = Date.now();
  const blocks = parseBlocks(`${"*".repeat(50_000)}\n${"[".repeat(50_000)}\n${"`".repeat(50_000)}\n${"| a ".repeat(20_000)}\n${"x".repeat(MAX_MARKDOWN_CHARS)}`);
  html(`${"**a".repeat(20_000)} ${"[x](".repeat(10_000)}`);
  // Regression (found by this suite): long runs of spaces after a fence or a delimiter cell used to backtrack
  // quadratically (about 17 s for 200,000 characters).
  parseBlocks("```" + " ".repeat(199_000) + "!");
  parseBlocks("| a |\n|---" + " ".repeat(199_000) + "!");
  assert.ok(Date.now() - started < 2_000, `linear-time parsing (${Date.now() - started} ms)`);
  assert.ok(blocks.length > 0);
  const table = parseBlocks(["| a |", "|---|", ...Array.from({ length: 1_000 }, () => "| r |")].join("\n"));
  assert.equal((table[0] as { rows: unknown[] }).rows.length, 400, "table rows are capped");
});

test("markup in model output is shown as text, never as HTML", () => {
  const out = html('<script>alert(1)</script> <img src=x onerror=alert(1)> **<b>bold</b>** `<i>code</i>`');
  assert.ok(!out.includes("<script>") && !out.includes("<img") && !out.includes("<b>") && !out.includes("<i>"), out);
  assert.match(out, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(out, /<strong>&lt;b&gt;bold&lt;\/b&gt;<\/strong>/);
  assert.match(out, /<code class="code-inline">&lt;i&gt;code&lt;\/i&gt;<\/code>/);
});

test("only http(s) links become anchors; other schemes stay plain text", () => {
  const out = html("[docs](https://github.com/x) [bad](javascript:alert(1)) [data](data:text/html,x) [file](file:///etc/passwd) [vb](vbscript:x)");
  assert.equal((out.match(/<a /g) ?? []).length, 1, out);
  assert.match(out, /<a href="https:\/\/github.com\/x" rel="noreferrer noopener">docs<\/a>/);
  assert.ok(!/href="(javascript|data|file|vbscript):/.test(out), out);
});

test("relative links are anchors only when the Help view can handle them", () => {
  assert.equal((html("[next](../features/nexus-proxy.md#usage)").match(/<a /g) ?? []).length, 0, "no handler: plain text");
  const out = html("[next](../features/nexus-proxy.md#usage) [`code label`](x.md)", { onDocLink: () => {} });
  assert.equal((out.match(/<a href="#"/g) ?? []).length, 2, out);
  assert.match(out, /<a href="#"[^>]*><code class="code-inline">code label<\/code><\/a>/);
});

test("help headings get GitHub-style, unique anchors", () => {
  assert.equal(slugify("Step 1 — Install the `proxy`"), "step-1--install-the-proxy");
  assert.equal(slugify("Using [Continue](https://continue.dev) with NEXUS"), "using-continue-with-nexus");
  assert.equal(slugify("NEXUS_DB_PATH & friends!"), "nexus_db_path--friends");
  const blocks = parseBlocks("## Setup\ntext\n## Setup\n## Setup");
  assert.deepEqual([...headingSlugs(blocks).values()], ["setup", "setup-1", "setup-2"]);
  const out = html("# Title\n## Setup\n## Setup", { headings: "doc" });
  assert.match(out, /<h3 id="md-title">Title<\/h3><h4 id="md-setup">Setup<\/h4><h4 id="md-setup-1">Setup<\/h4>/);
  assert.match(html("# Title"), /^<h4>Title<\/h4>$/, "chat replies use one small heading level and no ids");
});

/* ----------------------------------------------------------- fuzzy */

test("fuzzy matching prefers direct and early matches and keeps order on ties", () => {
  assert.equal(fuzzyScore("", "anything"), 0);
  assert.equal(fuzzyScore("xyz", "proxy"), null);
  assert.ok((fuzzyScore("set", "Settings") ?? 0) > (fuzzyScore("set", "Reset tuning") ?? 0));
  assert.ok((fuzzyScore("gw", "Gateway") ?? -1) > 0, "subsequence match");
  const items = ["Open chat", "Open models", "Restart proxy"];
  assert.deepEqual(fuzzyFilter(items, "open", (x) => x), ["Open chat", "Open models"]);
  assert.deepEqual(fuzzyFilter(items, " ", (x) => x, 2), ["Open chat", "Open models"]);
  assert.equal(fuzzyFilter(Array.from({ length: 200 }, (_, i) => `item ${i}`), "item", (x) => x).length, 50);
});

/* ----------------------------------------------------------- launch plans */

const PATHS = { dataDir: "/data/nexus-desktop/", gatewayScript: "/app/gateway/gateway.js" };
const TOKEN = "a".repeat(64);

function withGateway(): DesktopConfig {
  const r = validateConfig({
    services: { gateway: { enabled: true } },
    mcp: {
      servers: [
        { name: "gh", type: "stdio", command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_TOKEN: "${secret:GITHUB_TOKEN}", LOG_LEVEL: "info" } },
        { name: "remote", type: "sse", url: "http://127.0.0.1:9000/sse" },
      ],
      allowedTools: ["gh:search_repositories"],
      toolPolicies: { "gh:search_repositories": "readonly" },
    },
  });
  assert.ok(r.ok, r.ok ? "" : r.error);
  return r.config;
}

test("the proxy always binds 127.0.0.1 with the app's own port, database and upstream", () => {
  const c = defaultConfig();
  // Demo replies are an explicit opt-in since 2026-11-29; the default plan must not carry --mock-ollama.
  assert.equal(c.mockUpstream, false);
  assert.ok(!(buildLaunchPlan(c, "proxy", PATHS) as { plan: { args: string[] } }).plan.args.includes("--mock-ollama"));
  c.mockUpstream = true;
  c.services.proxy.args = ["--log-json"];
  const r = buildLaunchPlan(c, "proxy", PATHS);
  assert.ok(r.ok);
  assert.deepEqual(r.plan, {
    service: "proxy",
    program: "nexus-proxy",
    args: ["--host", "127.0.0.1", "--port", "11435", "--db-path", "/data/nexus-desktop/services/nexus_state.db", "--ollama-url", "http://127.0.0.1:11434", "--runtime-url", "http://127.0.0.1:11436", "--mock-ollama", "--log-json"],
    // UIX-21: closed to the other accounts of this computer unless the person opens it.
    env: [{ name: "NEXUS_ONLY_MY_ACCOUNT", value: "1", secret: false }],
    cwd: "/data/nexus-desktop/",
    port: 11435,
    healthUrl: "http://127.0.0.1:11435/health",
  });
  c.mockUpstream = false;
  assert.ok(!(buildLaunchPlan(c, "proxy", PATHS) as { plan: { args: string[] } }).plan.args.includes("--mock-ollama"));
});

test("reserved flags are refused even if a config skipped validation", () => {
  const c = defaultConfig();
  c.services.proxy.args = ["--host=0.0.0.0"];
  assert.deepEqual(buildLaunchPlan(c, "proxy", PATHS), { ok: false, error: "--host is set by NEXUS Desktop itself and cannot be added as an argument." });
  assert.equal(reservedFlagIn("runtime", ["serve", "--models-dir=/tmp"]), "--models-dir");
  assert.equal(reservedFlagIn("gateway", ["--host"]), null, "the gateway takes its bind address from the environment");
});

test("the runtime serves the first model folder, or the app's own", () => {
  const c = defaultConfig();
  const own = buildLaunchPlan(c, "runtime", { dataDir: "C:\\Users\\x\\AppData\\NEXUS", sep: "\\" });
  assert.ok(own.ok);
  assert.deepEqual(own.plan.args, ["serve", "--models-dir", "C:\\Users\\x\\AppData\\NEXUS\\models", "--host", "127.0.0.1", "--port", "11436"]);
  c.modelRoots = ["/models/a", "/models/b"];
  const r = buildLaunchPlan(c, "runtime", PATHS);
  assert.ok(r.ok);
  assert.equal(r.plan.args[2], "/models/a");
});

test("a separate data folder gives the runtime, and only the runtime, its own publisher keys and peer swarm", () => {
  // PC finding 2026-12-22 (CSH-PC-3b): a test copy wrote its signing key into the person's usual key folder.
  const env = (r: ReturnType<typeof buildLaunchPlan>, name: string) => (r.ok ? r.plan.env.find((e) => e.name === name) : undefined);
  const c = defaultConfig();
  assert.equal(env(buildLaunchPlan(c, "runtime", { dataDir: "/data/", sep: "/" }), "NEXUS_SHARE_KEY_DIR"), undefined, "the usual folder keeps ~/.nexus/share-keys");
  assert.equal(env(buildLaunchPlan(c, "runtime", { dataDir: "/data/", sep: "/", separateDataDir: false }), "NEXUS_SHARE_KEY_DIR"), undefined);
  assert.deepEqual(env(buildLaunchPlan(c, "runtime", { dataDir: "/data/", sep: "/", separateDataDir: true }), "NEXUS_SHARE_KEY_DIR"), { name: "NEXUS_SHARE_KEY_DIR", value: "/data/share-keys", secret: false });
  assert.equal(env(buildLaunchPlan(c, "runtime", { dataDir: "A:\\nexus-tests\\desk\\", sep: "\\", separateDataDir: true }), "NEXUS_SHARE_KEY_DIR")?.value, "A:\\nexus-tests\\desk\\share-keys");
  assert.equal(env(buildLaunchPlan(c, "proxy", { dataDir: "/data/", sep: "/", separateDataDir: true }), "NEXUS_SHARE_KEY_DIR"), undefined);
  // SWM-20: the same copy must not join the peer swarm as the person, so it gets a swarm folder of its own.
  assert.equal(env(buildLaunchPlan(c, "runtime", { dataDir: "/data/", sep: "/" }), "NEXUS_SWARM_SETTINGS"), undefined, "the usual swarm folder is kept");
  assert.deepEqual(env(buildLaunchPlan(c, "runtime", { dataDir: "/data/", sep: "/", separateDataDir: true }), "NEXUS_SWARM_SETTINGS"), { name: "NEXUS_SWARM_SETTINGS", value: "/data/peer-swarm/swarm.json", secret: false });
  assert.equal(env(buildLaunchPlan(c, "runtime", { dataDir: "A:\\nexus-tests\\desk\\", sep: "\\", separateDataDir: true }), "NEXUS_SWARM_SETTINGS")?.value, "A:\\nexus-tests\\desk\\peer-swarm\\swarm.json");
  assert.equal(env(buildLaunchPlan(c, "proxy", { dataDir: "/data/", sep: "/", separateDataDir: true }), "NEXUS_SWARM_SETTINGS"), undefined);
  // The hub access key is never part of a plan (it is typed in the app, or given to a runtime started by hand).
  const plan = buildLaunchPlan(c, "runtime", { dataDir: "/data/", sep: "/", separateDataDir: true });
  assert.ok(plan.ok && plan.plan.env.every((e) => e.name !== "NEXUS_SHARE_HUB_KEY"));
});

test("the gateway needs a server, an allowed tool, a long token and every key it uses", () => {
  assert.match((buildLaunchPlan(defaultConfig(), "gateway", PATHS) as { error: string }).error, /at least one MCP server and tool/);
  const c = withGateway();
  assert.match((buildLaunchPlan(c, "gateway", PATHS, { gatewayToken: "short", resolveSecret: () => "x" }) as { error: string }).error, /at least 32 bytes/);
  assert.match((buildLaunchPlan(c, "gateway", PATHS, { gatewayToken: TOKEN, resolveSecret: () => null }) as { error: string }).error, /GITHUB_TOKEN used by gh is not in the keychain/);
});

test("a real gateway launch runs the bundled script with resolved keys", () => {
  const c = withGateway();
  const r = buildLaunchPlan(c, "gateway", PATHS, { gatewayToken: TOKEN, resolveSecret: (n) => (n === "GITHUB_TOKEN" ? "ghp_real" : null) });
  assert.ok(r.ok, r.ok ? "" : r.error);
  assert.equal(r.plan.program, "node");
  assert.deepEqual(r.plan.args, ["/app/gateway/gateway.js"], "args[0] is always the script");
  const env = Object.fromEntries(r.plan.env.map((e) => [e.name, e]));
  assert.equal(env.NEXUS_MCP_GATEWAY_HOST.value, "127.0.0.1");
  assert.equal(env.NEXUS_MCP_GATEWAY_PORT.value, "11437");
  assert.deepEqual(env.NEXUS_MCP_GATEWAY_TOKEN, { name: "NEXUS_MCP_GATEWAY_TOKEN", value: TOKEN, secret: true });
  assert.equal(env.NEXUS_MCP_SERVERS.secret, true, "the server list holds a resolved key");
  const servers = JSON.parse(env.NEXUS_MCP_SERVERS.value);
  assert.equal(servers[0].options.env.GITHUB_TOKEN, "ghp_real");
  assert.deepEqual(servers[1], { name: "remote", options: { type: "sse", url: "http://127.0.0.1:9000/sse" } });
  assert.equal(env.NEXUS_MCP_ALLOWED_TOOLS.value, "gh:search_repositories");
  const withNode = buildLaunchPlan(c, "gateway", { ...PATHS, nodePath: "/opt/node22/bin/node" }, { gatewayToken: TOKEN, resolveSecret: () => "x" });
  assert.ok(withNode.ok);
  assert.equal(withNode.plan.program, "/opt/node22/bin/node");
  assert.deepEqual(buildLaunchPlan(c, "gateway", { dataDir: "/d" }, { gatewayToken: TOKEN, resolveSecret: () => "x" }).ok && (buildLaunchPlan(c, "gateway", { dataDir: "/d" }, { gatewayToken: TOKEN, resolveSecret: () => "x" }) as { plan: { args: string[] } }).plan.args, ["/d/gateway/gateway.js"]);
});

test("the proxy learns the gateway address and token only when the gateway is on", () => {
  const c = withGateway();
  const r = buildLaunchPlan(c, "proxy", PATHS, { gatewayToken: TOKEN });
  assert.ok(r.ok);
  assert.deepEqual(r.plan.env.map((e) => [e.name, e.secret]), [
    ["NEXUS_MCP_GATEWAY_URL", false],
    ["NEXUS_MCP_GATEWAY_TOKEN", true],
    ["NEXUS_MCP_TOOL_POLICIES", false],
    ["NEXUS_ONLY_MY_ACCOUNT", false],
  ]);
});

test("previews never contain or ask for a secret", () => {
  const c = withGateway();
  let asked = false;
  const preview = launchPreview(c, "gateway", PATHS);
  const real = buildLaunchPlan(c, "gateway", PATHS, { gatewayToken: TOKEN, resolveSecret: () => ((asked = true), "ghp_real") }, true);
  assert.equal(asked, false, "a preview never resolves keychain entries");
  for (const r of [preview, real]) {
    assert.ok(r.ok);
    const text = JSON.stringify(r.plan);
    assert.ok(!text.includes("ghp_real") && !text.includes(TOKEN), text);
    assert.match(text, /•••• \(keychain: GITHUB_TOKEN\)/);
    assert.match(text, /•••• \(new random token each start\)/);
  }
});

/* ------------------------------------------------------- NTI-89 Run button */

test("NTI-89: only python/js/sh blocks get a Run button, and only when the caller passes onRunCode", () => {
  const text = "```python\nprint(1)\n```\n\n```ruby\nputs 1\n```\n\n```html\n<script>alert(1)</script>\n```";
  const run = async () => ({ ok: true, passed: true, output: "1" });
  const withRun = html(text, { onRunCode: run });
  assert.equal((withRun.match(/aria-label="Run in sandbox"/g) ?? []).length, 1, "python only; ruby and html are not runnable");
  assert.ok(!withRun.includes("<script>"), "code stays text (CWE-79)");
  assert.ok(!html(text).includes("Run in sandbox"), "no Run button without onRunCode (help pages, streaming answers)");
  for (const t of ["python", "py", "JS", "javascript", "sh", "bash", " shell "]) assert.equal(runnableLang(t), true, t);
  for (const t of ["", "ruby", "html", "powershell", "cmd", "python;rm"]) assert.equal(runnableLang(t), false, t);
});
