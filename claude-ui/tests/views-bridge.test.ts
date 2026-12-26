/**
 * File: claude-ui/tests/views-bridge.test.ts
 * Purpose: Unit tests for the pure helpers exported by the views (Runtime, Activity, Help, Settings, Workflows,
 *          Memory, Tools), the bundled help topics and their links, the typed bridge over a shell transport
 *          (src/bridge/transport.ts) and the demo bridge (src/bridge/mock.ts).
 * Inputs: hostile peer URLs and settings, log streams, workflow drafts, every toolkit in registry/mcp-toolkits.json,
 *         and the repository docs bundled into Help.
 * Security: peer URLs follow the runtime's SSRF guard (CWE-918); client snippets only ever point at 127.0.0.1;
 *           unknown tools fail closed to "destructive"; toolkit credentials become keychain references
 *           (CWE-798); exported run records are redacted (CWE-532); the bridge only uses allow-listed method
 *           names and drops malformed events (CWE-749, CWE-20); the demo audit log is a verifiable chain.
 * Dependencies: node:test, node:assert, node:fs (checks that linked repository files exist).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { PEER_ID, governorProblem, peerProblem, peerUrlProblem, type GovernorConfig, type PeerDraft } from "../src/views/Runtime.tsx";
import { actionLabel, mergeLogs } from "../src/views/Activity.tsx";
import { clientSnippets, searchTopics } from "../src/views/Help.tsx";
import { SECRET_NAME, linesToArgs } from "../src/views/Settings.tsx";
import { VIRTUAL_TOOLS, buildSteps, runMarkdown, toolLevel, type RunRecord } from "../src/views/Workflows.tsx";
import { taxonomyLabels } from "../src/views/Models.tsx";
import { structureSummary } from "../src/views/Memory.tsx";
import { downloadsAtRuntime, toolkitToServer } from "../src/views/Tools.tsx";
import { HELP_TOPICS, topicByPath } from "../src/views/help-topics.ts";
import { headingSlugs, parseBlocks } from "../src/lib/markdown.tsx";
import { resolveDocLink } from "../src/lib/doclinks.ts";
import { BRIDGE_METHODS, createBridge, type BridgeMethod } from "../src/bridge/transport.ts";
import { createMockBridge } from "../src/bridge/mock.ts";
import { defaultConfig, validateConfig } from "../src/shared/config.ts";
import registry from "../../registry/mcp-toolkits.json";
import type { LogEntry } from "../src/bridge/types.ts";

/* ----------------------------------------------------------- Runtime view */

test("peer URLs follow the runtime's own SSRF guard", () => {
  for (const ok of ["http://192.168.1.20:11436", "https://gpu.lab.example/api", "http://[fd00::1]:8080", "HTTP://Peer.Example"]) assert.equal(peerUrlProblem(ok), null, ok);
  const cases: [string, RegExp][] = [
    ["", /at most 256/],
    ["x".repeat(257), /at most 256/],
    ["http://a\n.example", /at most 256/],
    ["ftp://peer", /http:\/\/ or https:\/\//],
    ["peer:8080", /http:\/\/ or https:\/\//],
    ["http://user:pw@peer", /user name or password/],
    ["http:///path", /needs a host/],
    ["http://0.0.0.0:11436", /blocks the host 0\.0\.0\.0/],
    ["http://[::]:1", /blocks the host ::/],
    ["http://169.254.169.254/latest/meta-data", /blocks the host 169\.254/],
    ["http://metadata.google.internal/", /blocks the host metadata/],
  ];
  for (const [url, why] of cases) assert.match(peerUrlProblem(url) ?? "accepted", why, url);
});

test("peer and governor drafts use the runtime's ranges", () => {
  const peer: PeerDraft = { peer_id: "lab-1", display_name: "Lab GPU", endpoint_url: "http://10.0.0.2:11436", trust_tier: "private", slice_size_b: 0.5, concurrency_m: 4, target_cpu_pct: 70, target_gpu_pct: 80, target_ram_mb: 4096 };
  assert.equal(peerProblem(peer), null);
  assert.match(peerProblem({ ...peer, peer_id: "lab/1" }) ?? "", /Peer id/);
  assert.match(peerProblem({ ...peer, display_name: " " }) ?? "", /name/);
  assert.match(peerProblem({ ...peer, trust_tier: "root" as PeerDraft["trust_tier"] }) ?? "", /trust/);
  assert.match(peerProblem({ ...peer, concurrency_m: 65 }) ?? "", /Concurrency/);
  assert.match(peerProblem({ ...peer, target_cpu_pct: 4 }) ?? "", /CPU/);
  assert.match(peerProblem({ ...peer, target_ram_mb: Number.NaN }) ?? "", /Memory/);
  assert.ok(PEER_ID.test("a.b_c-1") && !PEER_ID.test("a b"));

  const gov: GovernorConfig = {
    enabled: true,
    model_id: "nexus-7b",
    total_model_b: 7,
    core_trunk_b: 0.5,
    base_slice_size_b: 0.5,
    base_concurrency_m: 4,
    target_cpu_pct: 70,
    target_gpu_pct: 0,
    target_ram_mb: 4096,
    project_context_tokens: 0,
    mamba_spatial_graph_enabled: false,
    overload_auto_trigger: true,
    anti_hallucination_guard: true,
    preferred_policy: "balanced",
    allowed_policies: ["balanced"],
    allow_p2p_sweep_offload: false,
    quorum_mode: "single_slice",
    round_robin_cursor: 0,
  };
  assert.equal(governorProblem(gov), null);
  assert.match(governorProblem({ ...gov, model_id: "" }) ?? "", /Model id/);
  assert.match(governorProblem({ ...gov, total_model_b: 60_000 }) ?? "", /Total model size/);
  assert.match(governorProblem({ ...gov, project_context_tokens: 1.5 }) ?? "", /Project context/);
  assert.match(governorProblem({ ...gov, allowed_policies: [] }) ?? "", /at least one/);
});

/* ----------------------------------------------------------- Activity view */

test("log merging is ordered, de-duplicated and bounded", () => {
  const line = (ts: number, text: string, service: LogEntry["service"] = "proxy"): LogEntry => ({ ts, service, stream: "stdout", line: text });
  const merged = mergeLogs([line(1, "a"), line(3, "c")], [line(2, "b"), line(3, "c"), line(3, "c", "runtime")]);
  assert.deepEqual(merged.map((l) => `${l.ts}${l.line}${l.service[0]}`), ["1ap", "2bp", "3cp", "3cr"]);
  assert.equal(mergeLogs(Array.from({ length: 50 }, (_, i) => line(i, `l${i}`)), [], 10).at(0)?.line, "l40", "keeps the newest lines");
  assert.equal(actionLabel("unknown.action"), "unknown.action");
});

/* ----------------------------------------------------------- Help view and bundled topics */

test("client snippets only ever point at this computer", () => {
  const snippets = clientSnippets(12345, "qwen2.5-coder:7b");
  assert.deepEqual(snippets.map((s) => s.id), ["continue", "openwebui", "curl", "openai", "langchain", "llamaindex"]);
  for (const s of snippets) {
    const hosts = [...s.code.matchAll(/https?:\/\/([^/:\s"']+)/g)].map((m) => m[1]);
    assert.ok(hosts.length > 0 && hosts.every((h) => h === "127.0.0.1"), `${s.id}: ${hosts}`);
    assert.ok(s.code.includes("12345"), s.id);
  }
  assert.ok(snippets.find((s) => s.id === "openai")?.code.includes('base_url="http://127.0.0.1:12345/v1"'));
  assert.ok(clientSnippets(11435, "").every((s) => s.id === "openwebui" || s.code.includes("llama3.2")), "a default model is filled in");
});

test("help search finds topics by every word, best title matches first", () => {
  assert.equal(searchTopics(HELP_TOPICS, "").length, HELP_TOPICS.length);
  const gateway = searchTopics(HELP_TOPICS, "mcp gateway");
  assert.ok(gateway.length > 0);
  assert.equal(gateway[0].id, "gateway");
  assert.deepEqual(searchTopics(HELP_TOPICS, "zzzz-no-such-word"), []);
});

test("bundled help topics are complete and uniquely addressed", () => {
  assert.equal(new Set(HELP_TOPICS.map((t) => t.id)).size, HELP_TOPICS.length);
  assert.equal(new Set(HELP_TOPICS.map((t) => t.path)).size, HELP_TOPICS.length);
  for (const t of HELP_TOPICS) {
    assert.ok(t.text.length > 200, `${t.id} has text`);
    assert.equal(topicByPath(t.path), t);
  }
  assert.ok(HELP_TOPICS.find((t) => t.id === "runtime")?.experimental, "the runtime is labelled experimental");
});

test("every relative link in a bundled topic resolves: to a bundled heading or to a file in the repository", () => {
  const repoRoot = new URL("../../", import.meta.url);
  let checked = 0;
  for (const t of HELP_TOPICS) {
    for (const [, target] of t.text.matchAll(/\]\(([^)\s]+)\)/g)) {
      if (/^https?:\/\//.test(target)) continue;
      checked++;
      const link = resolveDocLink(t.path, target);
      assert.ok(link, `${t.path}: ${target} does not resolve`);
      const topic = topicByPath(link.path);
      if (topic) {
        if (link.anchor) assert.ok([...headingSlugs(parseBlocks(topic.text)).values()].includes(link.anchor), `${t.path}: ${target} names a missing heading`);
      } else {
        assert.ok(existsSync(new URL(link.path, repoRoot)), `${t.path}: ${target} points at a missing file`);
      }
    }
  }
  assert.ok(checked > 10, `checked ${checked} links`);
});

/* ----------------------------------------------------------- Settings view */

test("argument boxes and key names", () => {
  assert.deepEqual(linesToArgs(" --log-json \r\n\n--token-budget\n 4096 \n"), ["--log-json", "--token-budget", "4096"]);
  assert.deepEqual(linesToArgs(""), []);
  for (const ok of ["HF_TOKEN", "github.pat-1"]) assert.ok(SECRET_NAME.test(ok), ok);
  for (const bad of ["", "a b", "x".repeat(65), "../x", "${secret:X}"]) assert.ok(!SECRET_NAME.test(bad), bad);
});

/* ----------------------------------------------------------- Workflows and Memory views */

test("tool risk levels fail closed and workflow drafts are checked step by step", () => {
  const cards = [
    { id: "fs:read_file", side_effect_level: "readonly" },
    { id: "fs:write_file", side_effect_level: "write" },
    { id: "odd:tool", side_effect_level: "harmless" },
  ];
  assert.equal(toolLevel("fs:read_file", cards), "readonly");
  assert.equal(toolLevel("fs:write_file", cards), "write");
  assert.equal(toolLevel("odd:tool", cards), "destructive");
  assert.equal(toolLevel("never:seen", cards), "destructive");
  assert.equal(toolLevel("memory.recall", cards), "readonly");
  assert.equal(toolLevel("virtual:task.update", cards), "write");
  assert.ok(VIRTUAL_TOOLS.every((t) => t.id.startsWith("virtual:")));

  assert.deepEqual(buildSteps([{ tool: "fs:read_file", args: '{"path":"/a"}' }, { tool: "virtual:memory.recall", args: "" }]), {
    ok: true,
    steps: [
      { tool_name: "fs:read_file", args: { path: "/a" } },
      { tool_name: "virtual:memory.recall", args: {} },
    ],
  });
  assert.deepEqual(buildSteps([]), { ok: false, error: "Add at least one step." });
  assert.match((buildSteps([{ tool: "", args: "{}" }]) as { error: string }).error, /Step 1: choose a tool/);
  assert.match((buildSteps([{ tool: "a:b", args: "[1]" }]) as { error: string }).error, /must be a JSON object/);
  assert.match((buildSteps([{ tool: "a:b", args: "{oops" }]) as { error: string }).error, /not valid JSON/);
  assert.match((buildSteps([{ tool: "a:b; rm", args: "{}" }]) as { error: string }).error, /choose a tool/);
  assert.match((buildSteps(Array.from({ length: 33 }, () => ({ tool: "a:b", args: "{}" }))) as { error: string }).error, /at most 32/);
  assert.match((buildSteps([{ tool: "a:b", args: JSON.stringify({ x: "y".repeat(70_000) }) }]) as { error: string }).error, /64 KiB/);
});

// A fake credential, assembled at run time so secret scanners do not flag it.
const FAKE_SECRET = ["abcd", "1234", "secret"].join("");

test("run records are Markdown with every summary and error redacted", () => {
  const run: RunRecord = {
    id: "r1",
    name: "Nightly check",
    sessionId: "default-session",
    ts: Date.UTC(2026, 10, 23, 12, 0, 0),
    durationMs: 1500,
    status: "failed",
    completed: 1,
    total: 2,
    pausedAt: null,
    error: `token=${FAKE_SECRET}`,
    steps: [
      { tool: "fs:read_file", success: true, cacheHit: true, summary: '{"path":"/home/alice/notes.txt"}', error: null, artifactId: null },
      { tool: "http:get", success: false, cacheHit: false, summary: "", error: "Authorization: Bearer abcdefghijklmnop", artifactId: null },
    ],
  };
  const md = runMarkdown(run);
  assert.match(md, /^# Workflow run: Nightly check\n/);
  assert.match(md, /- When: 2026-11-23T12:00:00.000Z/);
  assert.match(md, /## Step 1: fs:read_file\n\nResult: success \(cache hit\)/);
  for (const leaked of [FAKE_SECRET, "alice", "abcdefghijklmnop"]) assert.ok(!md.includes(leaked), leaked);
  assert.ok(!md.includes("\n\n\n"), "no empty runs of lines");
});

test("artifact structure maps are read defensively", () => {
  assert.equal(structureSummary('{"kind":"text","line_count":1421}'), "text · 1,421 lines");
  assert.equal(structureSummary('{"kind":"json","keys":["a","b"],"sections":[1]}'), "json · 1 sections · 2 keys");
  assert.equal(structureSummary("{}"), "structured");
  assert.equal(structureSummary("not json"), "unknown structure");
  assert.equal(structureSummary('{"kind":5,"line_count":"x"}'), "structured");
});

/* ----------------------------------------------------------- Tools view and the toolkit registry */

test("toolkit credentials become keychain references and other settings are asked for", () => {
  const t = {
    id: "github",
    name: "GitHub",
    runtime: "node",
    category: "dev",
    package_or_repo: "@modelcontextprotocol/server-github",
    homepage: "https://github.com/modelcontextprotocol/servers",
    transport: "stdio",
    command: "npx",
    args: ["-y", "@modelcontextprotocol/server-github"],
    env_keys: [
      { key: "GITHUB_PERSONAL_ACCESS_TOKEN", required: true, description: "" },
      { key: "GITHUB_HOST", required: false, description: "" },
    ],
    default_side_effect_level: "write",
    description: "",
    sample_tools: [
      { name: "search_repositories", side_effect_level: "readonly", description: "" },
      { name: "create_issue", side_effect_level: "write", description: "" },
      { name: "delete_repo", side_effect_level: "unknown", description: "" },
    ],
  };
  const { server, tools, needsValues } = toolkitToServer(t);
  assert.deepEqual(server, { name: "github", type: "stdio", command: "npx", args: ["-y", "@modelcontextprotocol/server-github"], env: { GITHUB_PERSONAL_ACCESS_TOKEN: "${secret:GITHUB_PERSONAL_ACCESS_TOKEN}" } });
  assert.deepEqual(tools, [
    ["github:search_repositories", "readonly"],
    ["github:create_issue", "write"],
    ["github:delete_repo", "destructive"],
  ]);
  assert.deepEqual(needsValues, ["GITHUB_HOST"]);
  assert.equal(downloadsAtRuntime(t), true, "npx -y fetches code at start-up");
  assert.equal(downloadsAtRuntime({ command: "uvx", args: ["mcp-server-git"] }), true);
  assert.equal(downloadsAtRuntime({ command: "docker", args: ["run", "image@sha256:abc"] }), false);
  assert.equal(downloadsAtRuntime({ command: "node", args: ["server.js", "pkg@latest"] }), true);
});

test("every toolkit in the public registry becomes a valid gateway config", () => {
  const toolkits = (registry as { toolkits: Parameters<typeof toolkitToServer>[0][] }).toolkits;
  assert.ok(toolkits.length >= 10);
  for (const t of toolkits) {
    const { server, tools } = toolkitToServer(t);
    const r = validateConfig({ mcp: { servers: [server], allowedTools: tools.map(([id]) => id), toolPolicies: Object.fromEntries(tools) } });
    assert.ok(r.ok, `${t.id}: ${r.ok ? "" : r.error}`);
  }
});

/* ----------------------------------------------------------- bridges */

test("the typed bridge only sends allow-listed method names and drops malformed events", async () => {
  const sent: BridgeMethod[] = [];
  let push: (e: unknown) => void = () => {};
  const bridge = createBridge(
    {
      call: async (method) => {
        sent.push(method);
        return { ok: true };
      },
      subscribe: (handler) => {
        push = handler;
        return () => {};
      },
    },
    "electron",
  );
  await Promise.all([
    bridge.app.info(),
    bridge.app.openExternal("https://github.com"),
    bridge.app.diagnostics(),
    bridge.services.list(),
    bridge.services.start("proxy"),
    bridge.services.stop("proxy"),
    bridge.services.restart("proxy"),
    bridge.services.logs("proxy"),
    bridge.services.keep("proxy"),
    bridge.proxy.call("health"),
    bridge.runtime.call("health"),
    bridge.chat.start({ model: "m", messages: [] } as never),
    bridge.chat.cancel("s"),
    bridge.chat.inject("s", "x"),
    bridge.chat.undo("s"),
    bridge.models.scan(),
    bridge.models.pull("llama3.2"),
    bridge.models.pick("folder"),
    bridge.dialog.pickFile(),
    bridge.dialog.pickFolder(),
    bridge.catalog.search("huggingface", "x"),
    bridge.config.get(),
    bridge.config.set(defaultConfig()),
    bridge.config.reset(),
    bridge.config.exportJson(),
    bridge.config.importJson("{}"),
    bridge.secrets.list(),
    bridge.secrets.set("A", "b"),
    bridge.secrets.remove("A"),
    bridge.approvals.pending(),
    bridge.approvals.decline("00000000-0000-0000-0000-000000000000"),
    bridge.audit.list(),
    bridge.audit.verify(),
    bridge.vault.read("ledger"),
    bridge.vault.write("ledger", {}),
    bridge.setup.find(null),
    bridge.setup.checkProgram("proxy", "/usr/bin/nexus-proxy"),
    bridge.setup.importPreview("studio"),
    bridge.setup.ollama(),
    bridge.updates.check(),
    bridge.updates.install("0.2.0"),
    bridge.workspace.list(),
    bridge.workspace.attach("/home/x/p"),
    bridge.workspace.detach("ws_0123456789abcdef"),
    bridge.workspace.files("ws_0123456789abcdef"),
    bridge.workspace.read("ws_0123456789abcdef", "a.txt"),
    bridge.workspace.search("ws_0123456789abcdef", "x"),
    bridge.workspace.diff("ws_0123456789abcdef", "a.txt", "y"),
    bridge.workspace.apply("ws_0123456789abcdef", "a.txt", "y", null),
    bridge.workspace.pack("ws_0123456789abcdef", { signatures: true }),
    bridge.connections.list(),
    bridge.connections.save({ id: "lab", name: "Lab", kind: "p2p-ai", baseUrl: "https://gw.example.net", secret: null }),
    bridge.connections.remove("lab"),
    bridge.connections.setEnabled(true),
    bridge.connections.test("lab"),
    bridge.connections.complete("lab", "llama3.2", [{ role: "user", content: "hi" }]),
    bridge.github.repo("o/n"),
    bridge.github.tree("o/n"),
    bridge.github.file("o/n", "README.md"),
    bridge.mcp.tools("notion"),
    bridge.mcp.call("notion", "search", { query: "x" }),
    bridge.mcp.signIn("notion"),
    bridge.mcp.signOut("notion"),
    bridge.voice.arm(true),
    bridge.voice.transcribe("UklGRg=="),
    bridge.voice.speak("Hello"),
    bridge.catdb.teachFile({ db: "notes", category: "science", name: "report.docx", document: "UEsDBA==" }),
    bridge.localMcp.list(),
    bridge.localMcp.save({ id: "stdio-mem", name: "Memory", argv: ["npx", "-y", "x"], env: [], folders: [], network: true }),
    bridge.localMcp.remove("stdio-mem"),
    bridge.localMcp.stop("stdio-mem"),
    bridge.web.search("nexus"),
    bridge.web.fetch("https://example.com"),
    bridge.settingsBundle.exportBundle({ profile: "redacted", sections: ["routing"] }),
    bridge.settingsBundle.share({ profile: "redacted", sections: ["routing"], bits: 64, expiresSecs: 3600, maxUses: 0 }),
    bridge.settingsBundle.preview("3f9a-1c02-77be-d410"),
    bridge.settingsBundle.apply("0123456789abcdef01234567"),
    bridge.settingsBundle.revoke("3f9a-1c02-77be-d410", "0".repeat(32)),
    bridge.settingsBundle.lanServe(),
    bridge.develop.get(),
    bridge.develop.act("itemAdd", { projectId: "pj_0123456789abcdef", title: "x" }, "model"),
    bridge.coord.get(),
    bridge.coord.act("personSay", { projectId: "pj_0123456789abcdef", text: "x" }),
    bridge.coord.exportMemory("pj_0123456789abcdef", "private"),
    bridge.roster.get(),
    // A2A desktop entries.
    bridge.a2a.list(),
    bridge.a2a.agent({ action: "remove", name: "gw" }),
    bridge.a2a.directory("gw"),
    bridge.a2a.task({ action: "get", agent: "gw", taskId: "run_1" }),
    bridge.usage.summary(7),
    // UIX-18 scheduled tasks.
    bridge.schedules.list(),
    bridge.schedules.add({ task: "List what is new", folder: "/home/x/notes", every: "1d", mode: "plan" }),
    bridge.schedules.change("0123456789ab", "pause"),
    bridge.schedules.tick(),
    bridge.ownAgents.list(),
    bridge.ownAgents.save({ slug: "", name: "Helper", description: "", instructions: "Read first.", model: "", mode: "plan", maxSteps: 20, folder: "" }),
    bridge.ownAgents.remove("my-helper"),
    bridge.code.run("python", "print(1)"),
    // NTI-78 browser agent.
    bridge.browse.start({ task: "Find the opening hours", hosts: ["example.com"] }),
    bridge.browse.status(),
    bridge.browse.stop(),
    bridge.docs.get("ws_0123456789abcdef"),
    bridge.docs.act("ws_0123456789abcdef", "pj_0123456789abcdef", "index"),
    bridge.sheets.calc("sheet A\n"),
    bridge.quality.plan("ws_0123456789abcdef"),
    bridge.quality.findings("ws_0123456789abcdef"),
    bridge.quality.head("ws_0123456789abcdef"),
    bridge.quality.gitignore("ws_0123456789abcdef"),
    // NTI-31..37 (LM Studio-style model management).
    bridge.hub.search("qwen"),
    bridge.hub.repo("Qwen/Qwen2.5-0.5B-Instruct-GGUF"),
    bridge.hub.card("Qwen/Qwen2.5-0.5B-Instruct-GGUF"),
    bridge.hub.download({ shelf: "qwen2.5-0.5b-instruct-q4km" }),
    bridge.hub.downloads(),
    bridge.hub.control("dl_0123456789abcdef", "pause"),
    bridge.hub.shelf(),
    bridge.hub.fit("Qwen/Qwen2.5-0.5B-Instruct-GGUF", "main", "gguf:x", 4096),
    bridge.hub.publishers(),
    bridge.hub.licences(),
    bridge.hub.modelYaml("model: a/b\nbase: []\n"),
    bridge.modelPrefs.get(),
    bridge.modelPrefs.set("qwen2.5:0.5b", { ttlSeconds: 600 }),
    bridge.runtimeModels.load("qwen2.5:0.5b"),
    bridge.runtimeModels.eject("qwen2.5:0.5b"),
    bridge.runtimeModels.loaded(),
    bridge.runtimeModels.estimate("/models/x.gguf", 4096),
    bridge.runtimeModels.importFiles("copy"),
    bridge.system.stats(),
    bridge.localMcp.fromLink("nexus://add_mcp?name=x&config=e30"),
    // NTI-86: held MCP gateway calls.
    bridge.gatewayApprovals.list(),
    bridge.gatewayApprovals.decide("0123456789abcdef0123456789abcdef", "decline"),
    // "Choose your IDE" (plan FQK-3).
    bridge.ide.get(),
    bridge.ide.select("nexus-p2p-ide"),
    bridge.ide.setShowOther(false),
    bridge.ide.pickPath("usual"),
    bridge.ide.open("nexus-p2p-ide"),
  ]);
  assert.deepEqual([...sent].sort(), [...BRIDGE_METHODS].sort(), "each method is used once and only allow-listed names are sent");

  const seen: string[] = [];
  bridge.events.on((e) => seen.push(e.type));
  for (const raw of [{ type: "log" }, { type: "evil" }, null, "log", 5, { type: "audit" }, { nottype: "service" }, { type: "approvals" }, { type: "drop" }, { type: "drag" }]) push(raw);
  // "approvals" was missing from the transport's event list before 2026-11-30, so the Activity inbox never updated
  // live in the real app; "drop" and "drag" carry the Workshop's validated drops.
  assert.deepEqual(seen, ["log", "audit", "approvals", "drop", "drag"]);
});

test("the demo bridge keeps a verifiable audit chain and asks for sensitive changes", async () => {
  const bridge = createMockBridge();
  const before = await bridge.audit.verify();
  assert.deepEqual(before, { ok: true, entries: 3, brokenAt: null });

  const config = defaultConfig();
  config.services.proxy.args = ["--log-json"];
  const saved = await bridge.config.set(config);
  assert.equal(saved.ok, true);
  const bad = await bridge.config.set({ ...defaultConfig(), services: { ...defaultConfig().services, proxy: { ...defaultConfig().services.proxy, port: 80 } } });
  assert.deepEqual(bad.ok ? null : bad.code, "E_BAD_REQUEST");

  const blocked = await bridge.runtime.call("safeguardsGet");
  assert.equal(blocked.ok ? null : blocked.code, "E_UNAVAILABLE", "the runtime starts stopped");
  await bridge.proxy.call("memoriesDelete", { id: "mem_1795436805978" });

  const after = await bridge.audit.verify();
  assert.equal(after.ok, true);
  assert.equal(after.entries, 5, "the settings change and the delete were both recorded");
  const newest = (await bridge.audit.list(2)).map((e) => e.action);
  assert.deepEqual(newest, ["proxy.memoriesDelete", "config.set"]);
});

test("validated defaults survive the demo bridge's export and import", async () => {
  const bridge = createMockBridge();
  const json = await bridge.config.exportJson();
  const r = await bridge.config.importJson(json);
  assert.equal(r.ok, true);
  const bad = await bridge.config.importJson('{"services":{"proxy":{"args":["--host=0.0.0.0"]}}}');
  assert.equal(bad.ok, false);
  assert.match(bad.ok ? "" : bad.error, /--host is set by NEXUS Desktop itself/);
});

/* ------------------------------------------------------- chat event ordering */

test("chat events that arrive before chat.start returns are replayed in order", async () => {
  // Tauri sends command replies and events on separate channels, so `meta` and the first `delta` can overtake
  // the reply that carries the stream id. They must still land in the right turn, in order.
  const { handleChatEvent, newConversation, sendMessage } = await import("../src/lib/chat.ts");
  const { getState } = await import("../src/lib/store.ts");
  const base = createMockBridge();
  const bridge = {
    ...base,
    chat: {
      ...base.chat,
      start: async () => {
        const streamId = "stream_00000000000000aa";
        handleChatEvent(bridge, { streamId, type: "meta", headers: {} });
        handleChatEvent(bridge, { streamId, type: "delta", content: "Hel" });
        handleChatEvent(bridge, { streamId, type: "delta", content: "lo" });
        return { ok: true as const, streamId };
      },
    },
  };
  const conv = newConversation("llama3.2");
  const streamId = await sendMessage(bridge, conv, "Hi");
  assert.equal(streamId, "stream_00000000000000aa");
  handleChatEvent(bridge, { streamId: streamId!, type: "done", stats: { promptTokens: 1, completionTokens: 2, totalMs: 3 } });
  const turn = getState().conversations.find((c) => c.id === conv)!.turns.at(-1)!;
  assert.equal(turn.content, "Hello");
  assert.equal(turn.streaming, false);
  assert.deepEqual(turn.stats, { promptTokens: 1, completionTokens: 2, totalMs: 3 });

  // Stray events for a stream nobody started are dropped after the buffer limits, never applied anywhere.
  for (let i = 0; i < 40; i++) handleChatEvent(bridge, { streamId: `stream_${String(i).padStart(16, "0")}`, type: "delta", content: "x" });
  const after = getState().conversations.find((c) => c.id === conv)!.turns.at(-1)!;
  assert.equal(after.content, "Hello");
});

test("the demo bridge answers config.reset with an envelope", async () => {
  const bridge = createMockBridge();
  const r = await bridge.config.reset();
  assert.equal(r.ok, true);
  assert.deepEqual(r.ok ? validateConfig(r.config).ok : false, true);
});

test("the Backends taxonomy card gets plain text from the real runtime shape (F11, React #31)", async () => {
  const bridge = createMockBridge();
  await bridge.services.start("runtime");
  const res = (await bridge.runtime.call("taxonomyGet")) as { data: Parameters<typeof taxonomyLabels>[0] };
  const body = res.data;
  assert.ok(body && typeof body.formats?.[0] === "object", "the demo bridge sends formats as objects, like the runtime");
  const labels = taxonomyLabels(body);
  assert.ok(labels.formats.includes("nxm") && labels.capabilities.includes("chat"));
  assert.ok([...labels.formats, ...labels.capabilities].every((x) => typeof x === "string"));
  // Old string lists and hostile shapes never reach React as objects.
  assert.deepEqual(taxonomyLabels({ formats: ["a", { id: "b" }, { x: 1 } as never, 7 as never], capabilities: ["c"] }), { formats: ["a", "b"], capabilities: ["c"] });
  assert.deepEqual(taxonomyLabels(null), { formats: [], capabilities: [] });
});
