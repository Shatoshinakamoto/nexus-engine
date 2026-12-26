/**
 * File: claude-ui/src/bridge/mockDevelop.ts
 * Purpose: The browser demo's Develop board (`npm run dev`, UI tests and screenshots). It keeps a small board in
 *          memory and follows the same rules as the shell's crate::develop for the cases the UI shows (model done
 *          goes to review, dependencies block, a changed check needs a new approval). It never runs commands.
 * Inputs: bridge calls from the views. Outputs: demo board values.
 * Security: demo only; nothing leaves the page and no command is run (the "run" result is made up and says so).
 * Dependencies: bridge/develop-types.
 */

import { mockAutomation } from "./mockAutomations";
import { mockNeedsYou } from "./mockNeedsYou";
import { mockUiMods } from "./mockUiMods";
import { normalizeRepo } from "../lib/develop";
import type { DevBoard, DevCheck, DevItem, DevelopAction, DevelopActResult, DevNote, DevProject, HeldTurn, MergeQueue, NoteFormat, QueueOffer, RoutingPolicy } from "./develop-types";
import { mockTreesAct } from "./mockTrees";
import { mockMindAct } from "./mockMind";

const NOTE_FORMATS: readonly NoteFormat[] = ["markdown", "code", "text", "json", "mermaid", "csv"];

const now = () => Date.now();
let seq = 0;
const id = (p: string) => `${p}_${(Date.now().toString(16) + (++seq).toString(16).padStart(4, "0")).slice(-16).padStart(16, "0")}`;

export const DEFAULT_ROUTING: RoutingPolicy = {
  mode: "auto",
  backends: ["ollama", "nexus", "nexus-sliced", "nexus-proxy"],
  tiers: [
    { name: "Tier 1 small", backends: ["ollama", "nexus"], escalateBelow: 0.6 },
    { name: "Tier 2 medium", backends: ["nexus", "ollama"], escalateBelow: 0.7 },
    { name: "Tier 3 large", backends: ["nexus-sliced", "nexus"], escalateBelow: 0.8 },
    { name: "Tier 4 apex cluster", backends: ["nexus-sliced", "nexus-proxy"], escalateBelow: 0 },
  ],
  maxPasses: 2,
  lightShare: 0.5,
  licences: [],
  devOrchestrator: false,
};

function seed(): DevBoard {
  const t = now();
  const pj: DevProject = {
    id: "pj_00000000000000d1",
    name: "NEXUS Engine",
    description: "Native runtime, desktop app and the P2P-AI network work.",
    workspaces: ["~/src/nexus-engine"],
    docsFolder: "docs/develop",
    instructions: "Follow CLAUDE.md. Prefer small, tested steps; every goal needs a check.",
    knowledge: ["CLAUDE.md", "docs/roadmap/MASTER-UNIFIED-ROADMAP.md", "https://hermes-agent.nousresearch.com/docs/user-guide/features/kanban"],
    starred: true,
    archived: false,
    createdAt: t,
    updatedAt: t,
  };
  const pj2: DevProject = { ...pj, id: "pj_00000000000000d2", name: "P2P-AI network", description: "Gateway routing and clusters.", instructions: "", knowledge: [], starred: false };
  const item = (k: DevItem["kind"], title: string, state: DevItem["state"], priority: DevItem["priority"], extra: Partial<DevItem> = {}): DevItem => ({
    id: id("it"),
    projectId: pj.id,
    kind: k,
    title,
    detail: "",
    state,
    priority,
    order: ++seq,
    parentId: null,
    dependsOn: [],
    threadIds: [],
    checkIds: [],
    checklist: [],
    milestone: "",
    author: "person",
    createdAt: t,
    updatedAt: t,
    ...extra,
  });
  const goal = item("goal", "Ship the Develop tab", "now", 3, {
    checklist: [
      { text: "Board core", done: true },
      { text: "Queue view", done: false },
    ],
  });
  const check: DevCheck = {
    id: id("ck"),
    projectId: pj.id,
    name: "ci › Unit tests",
    argv: ["cargo", "test"],
    workdir: "",
    timeoutSecs: 600,
    source: "github-actions",
    approvedDigest: null,
    lastRun: null,
    approved: false,
    passed: false,
    createdAt: t,
    updatedAt: t,
  };
  goal.checkIds = [check.id];
  const th = {
    id: id("th"),
    projectId: pj.id,
    parentId: null,
    title: "Plan the Develop tab",
    kind: "planning" as const,
    status: "active" as const,
    conversationId: null,
    model: "",
    contextTokens: 6100,
    contextLimit: 8192,
    shrunkAt: null,
    summary: "",
    starred: true,
    createdAt: t,
    updatedAt: t,
  };
  const sub = { ...th, id: id("th"), parentId: th.id, title: "Subagent: credits scan", kind: "subagent" as const, contextTokens: 900, starred: false };
  const bs = { ...th, id: id("th"), title: "Brainstorm: small models, big projects", kind: "brainstorm" as const, contextTokens: 2100, starred: false };
  const rs = { ...th, id: id("th"), title: "Research: Kanban tools for agents", kind: "research" as const, contextTokens: 1200, starred: false };
  const gw = { ...th, id: id("th"), projectId: pj2.id, title: "Plan cluster auto-assignment", kind: "planning" as const, contextTokens: 400, starred: false };
  const old = { ...th, id: id("th"), title: "First sketch of the board", kind: "chat" as const, status: "archived" as const, contextTokens: 300, starred: false };
  const artifact: DevNote = {
    id: id("nt"),
    projectId: pj.id,
    kind: "artifact",
    format: "markdown",
    title: "Develop tab plan (draft)",
    body: "# Develop tab\n\n- Threads like Claude projects\n- Queue like FocusQueue\n- Checks like local GitHub Actions",
    sources: [],
    threadId: th.id,
    author: "model",
    createdAt: t,
    updatedAt: t,
  };
  const code: DevNote = { ...artifact, id: id("nt"), format: "code", title: "board.json example", body: '{\n  "version": 1,\n  "projects": []\n}' };
  return {
    version: 1,
    rev: 1,
    projects: [pj, pj2],
    threads: [th, sub, bs, rs, gw, old],
    notes: [
      artifact,
      code,
      {
        id: id("nt"),
        projectId: pj.id,
        kind: "brainstorm",
        title: "Route hard work to ternary nodes",
        body: "Light prompts go to Ollama nodes using at most half a volunteer's capacity; long-context work goes to NEXUS Mamba-hybrid nodes.",
        sources: [],
        threadId: bs.id,
        format: "",
        author: "model",
        createdAt: t,
        updatedAt: t,
      },
      {
        id: id("nt"),
        projectId: pj.id,
        kind: "research",
        title: "Hermes Kanban states",
        body: "triage, todo, ready, running, blocked, review, done, archived.",
        sources: ["https://hermes-agent.nousresearch.com/docs/user-guide/features/kanban"],
        threadId: rs.id,
        format: "",
        author: "person",
        createdAt: t,
        updatedAt: t,
      },
    ],
    items: [
      goal,
      item("todo", "Credits scan for ported code", "queued", 2),
      item("roadmap", "NEXUS terminal CLI (code + media)", "queued", 1, { milestone: "First release" }),
      item("plan", "Routing tiers UI", "review", 1),
    ],
    checks: [check],
    credits: [
      {
        id: id("cr"),
        projectId: pj.id,
        name: "FocusQueue",
        url: "https://github.com/haelyra/FocusQueue",
        licence: "",
        kind: "idea",
        usedIn: ["claude-ui/src/views/Develop.tsx"],
        evidence: "Queue layout",
        status: "confirmed",
        source: "person",
        createdAt: t,
        updatedAt: t,
      },
    ],
    routing: { ...DEFAULT_ROUTING },
    activity: [{ at: t, actor: "person", text: "Demo board loaded" }],
  };
}

let board: DevBoard | null = null;

function b(): DevBoard {
  if (!board) board = seed();
  return board;
}

function fail(error: string): DevelopActResult {
  return { ok: false, error, code: "E_BAD_REQUEST" };
}

function str(v: unknown, fallback = ""): string {
  return typeof v === "string" ? v : fallback;
}

/** The demo's develop.get. */
export function mockDevelopGet(projectId?: string): { ok: true; board: DevBoard } {
  const x = b();
  const keep = <T extends { projectId: string }>(l: T[]) => (projectId ? l.filter((r) => r.projectId === projectId) : l);
  return {
    ok: true,
    board: JSON.parse(
      JSON.stringify({
        ...x,
        projects: projectId ? x.projects.filter((p) => p.id === projectId) : x.projects,
        threads: keep(x.threads),
        notes: keep(x.notes),
        items: keep(x.items),
        checks: keep(x.checks),
        credits: keep(x.credits),
      }),
    ),
  };
}

/**
 * Mirrors core develop::bypass_refusal: what Bypass permissions never approve for a model.
 * NTI-81: the desktop app also refuses deleting, history-rewriting and publishing commands under Bypass
 * (claude-rust/core/src/command_risk.rs, the full list). The browser preview mirrors only a few common shapes
 * (recursive rm, force-push, hard reset, git clean, publish) so the demo shows the refusal.
 */
export function bypassRefusal(argv: string[]): string | null {
  const first = argv[0];
  if (!first) return null;
  const base = (first.split(/[\\/]/).pop() ?? first).toLowerCase().replace(/\.exe$/, "");
  if (["bash", "sh", "zsh", "dash", "fish", "pwsh", "powershell", "cmd", "env", "xargs", "wsl", "busybox"].includes(base)) return "Shell commands still need your approval, even with Bypass permissions.";
  if (["sudo", "su", "doas", "runas", "pkexec", "gsudo"].includes(base)) return "Commands that raise privileges are never approved by a model.";
  const inline = argv.slice(1).some((a) => ["-c", "-e", "--eval", "-Command", "/c", "/C"].includes(a));
  if (inline && (base.startsWith("python") || ["node", "deno", "bun", "perl", "ruby", "php"].includes(base))) return "Inline code still needs your approval, even with Bypass permissions.";
  // SECURITY: NTI-81 preview subset (the app's core check is the authority; OWASP LLM08, CWE-862).
  const args = argv.slice(1);
  const scratch = ["node_modules", "target", "dist", "build", ".cache", "coverage"];
  const recursive = args.some((a) => /^-[a-zA-Z]*[rR]/.test(a) || a === "--recursive");
  const destructive =
    (base === "rm" && recursive && args.some((a) => !a.startsWith("-") && !scratch.includes(a.replace(/[\\/]+$/, "").split(/[\\/]/).pop() ?? ""))) ||
    (base === "git" && args[0] === "push" && args.some((a) => a === "-f" || a.startsWith("--force") || a === "--delete" || a.startsWith("+"))) ||
    (base === "git" && args[0] === "reset" && args.includes("--hard")) ||
    (base === "git" && args[0] === "clean" && args.some((a) => /^-[a-zA-Z]*f/.test(a))) ||
    (["npm", "cargo", "pnpm", "yarn"].includes(base) && args[0] === "publish" && !args.includes("--dry-run"));
  if (destructive) return "Commands that delete, overwrite, rewrite history or publish still need your approval, even with Bypass permissions.";
  return null;
}

/** The demo's develop.act (a subset of the shell's rules). */
/** SHP-11: what the preview holds for review. */
let mockHeld: HeldTurn[] = [
  { id: "tn_00000000000000a1", session: "0123456789abcdef", uncertain: true, origin: "person", kind: "command", what: 'the command ["make","deploy"]', title: "Prepare the release", files: [], changed: 1_800_000_000 },
  { id: "tn_00000000000000a2", session: "th_0000000000000001", uncertain: false, origin: "message", kind: "model", what: "a question to the model (0 bytes)", title: "Docs worker", files: [], changed: 1_800_000_000 },
  { id: "tn_00000000000000a3", session: "0123456789abcde0", uncertain: false, origin: "person", kind: "model", what: "a question to the model (5210 bytes). The provider's usage limit is reached (insufficient_quota).", title: "Tidy the parser", files: [], changed: 1_800_000_000, limit: { code: "insufficient_quota", until: 1_800_010_800 } },
];

export function mockDevelopAct(action: DevelopAction, p: Record<string, unknown>, as?: "person" | "model"): DevelopActResult {
  const x = b();
  const model = as === "model";
  const t = now();
  const done = (value: unknown): DevelopActResult => {
    x.rev += 1;
    return { ok: true, value, rev: x.rev };
  };
  if (model && ["projectRemove", "routingSet", "activityClear", "checkRevoke", "bypassSet", "boardImport", "handoffPreview", "handoffExport", "handoffOpen", "handoffApply", "explainProve", "explainSummarize"].includes(action)) return fail("Only the person can do that.");
  // The browser preview has no import (develop_import.rs does it in the app).
  if (action === "boardImport") return fail("Import works in the desktop app.");
  // Sharing a project as a folder (core/src/handoff.rs) needs the system's folder dialog; the preview only counts.
  if (action === "handoffPreview") {
    const pid = str(p.projectId);
    if (!x.projects.some((q) => q.id === pid)) return fail("Unknown project.");
    const of = (list: { projectId: string }[]) => list.filter((e) => e.projectId === pid).length;
    return { ok: true, value: { items: of(x.items), checks: of(x.checks), notes: of(x.notes), plans: 0, memory: 0, files: 3, bytes: 4096, redactions: {} } };
  }
  if (action === "handoffExport" || action === "handoffOpen" || action === "handoffApply") return fail("This works in NEXUS Desktop, not in the browser preview.");
  // Bypass permissions (mirrors develop_bridge.rs): a model may use the window powers only while the project's window is open.
  if (model && ["checkApprove", "checkRun", "creditScan", "importWorkflows", "converge", "explain"].includes(action)) {
    const pid = action === "checkApprove" || action === "checkRun" ? x.checks.find((c) => c.id === p.id)?.projectId : str(p.projectId);
    const pr = x.projects.find((q) => q.id === pid);
    if (!pr || (pr.bypassUntil ?? 0) <= t) return fail("Only the person can do that. (Bypass permissions are off for this project.)");
    if (action === "checkApprove") {
      const c = x.checks.find((r) => r.id === p.id);
      const why = c ? bypassRefusal(c.argv) : null;
      if (why) return fail(why);
    }
  }
  // NTI-41 (fast_bridge.rs): the browser preview runs nothing; it shows the card's flow with demo data. Only the
  // person may scan, port, verify, enable or disable; the model may read status.
  if (action.startsWith("fast")) {
    if (model && action !== "fastStatus") return fail("Only the person can do that.");
    if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
    const fx = (x as unknown as { fast?: { scanned: boolean; ports: Record<string, { verified: boolean; enabled: boolean }> } });
    fx.fast ??= { scanned: false, ports: {} };
    const f = fx.fast;
    const fid = str(p.id);
    const portsView = () => Object.entries(f.ports).map(([pid, q]) => ({ id: pid, lang: "python", recorded: 160, enabled: q.enabled, verified: q.verified, built: q.verified, total: q.verified ? 34 : null, speedup: q.verified ? 42 : null }));
    switch (action) {
      case "fastStatus":
        return { ok: true, value: { scanned: f.scanned, lang: f.scanned ? "python" : null, command: f.scanned ? ["python3", "app.py"] : [], ports: portsView() } } as unknown as DevelopActResult;
      case "fastScan":
        if (!Array.isArray(p.command) || !p.command.length) return fail("Say how your app runs, for example python3 app.py.");
        f.scanned = true;
        return { ok: true, value: { wallSeconds: 1.2, hotspots: [
          { id: "fuzzy.find_duplicates", file: "fuzzy.py", line: 21, share: 0.995, selfShare: 0.004, calls: 1, worth: true, whyNot: null },
          { id: "app.py:main", file: "app.py", line: 28, share: 0.997, selfShare: 0, calls: 1, worth: false, whyNot: "does I/O: print" },
          { id: "fuzzy.levenshtein", file: "fuzzy.py", line: 4, share: 0.99, selfShare: 0.6, calls: 12720, worth: false, whyNot: "covered by fuzzy.find_duplicates" },
        ] } } as unknown as DevelopActResult;
      case "fastPort":
        if (!fid) return fail("Pick a function from the scan.");
        f.ports[fid] = { verified: true, enabled: false };
        return { ok: true, value: { id: fid, verified: true, fix: null, modelSummary: "Ported find_duplicates; it should match the original.", offline: false, fetchCommand: null } } as unknown as DevelopActResult;
      case "fastVerify":
        if (!f.ports[fid]) return fail("No such port.");
        return { ok: true, value: { id: fid, verified: f.ports[fid].verified, fix: null } } as unknown as DevelopActResult;
      case "fastEnable":
        if (!f.ports[fid]?.verified) return fail("Verify this port first: only a port that passed every recorded call can be switched on.");
        f.ports[fid].enabled = true;
        return { ok: true, value: { id: fid, enabled: true, sha256: "0".repeat(64) } } as unknown as DevelopActResult;
      case "fastDisable":
        if (f.ports[fid]) f.ports[fid].enabled = false;
        return { ok: true, value: { id: fid, verified: true, fix: null } } as unknown as DevelopActResult;
    }
  }
  // SHP-20: automations (mockAutomations.ts).
  const needs = mockNeedsYou(action, p, model, mockHeld);
  if (needs) return needs;
  const mods = mockUiMods(action, p, model);
  if (mods) return mods;
  const automation = mockAutomation(action, p, model);
  if (automation) return automation;
  // SHP-11: one held run and one held thread turn to look at in the browser preview; each can be decided once.
  if (action === "turnsHeld" || action === "turnsDrop" || action === "turnsResend" || action === "turnsSwitch") {
    if (model) return fail("Only the person can do that.");
    if (action === "turnsHeld") return { ok: true, value: { held: mockHeld } } as unknown as DevelopActResult;
    const hit = mockHeld.filter((h) => h.id === p.id || h.session === p.id);
    if (!hit.length) return fail("Nothing is held under that id.");
    if (action === "turnsSwitch") {
      if (!hit.every((h) => h.limit)) return fail("This session does not wait for a usage limit.");
      if (!str(p.endpoint).trim() || !str(p.model).trim()) return fail("Name the endpoint and the model to go on with.");
      if (!/^(https:\/\/|http:\/\/(127\.0\.0\.1|localhost)(:|\/|$))/.test(str(p.endpoint))) return fail("The endpoint must be https, or http on this computer (127.0.0.1 / localhost).");
    }
    mockHeld = mockHeld.filter((h) => !hit.includes(h));
    return { ok: true, value: action === "turnsDrop" ? { dropped: hit.length } : { resent: hit.length } } as unknown as DevelopActResult;
  }
  // SHP-8: a finished rail to look at in the browser preview; person only, as in the shell.
  if (action === "railGet") {
    if (model) return fail("Only the person can do that.");
    const run = {
      id: "r_019b5a000000deadbeef", command: "cargo test -p demo", format: "cargo", state: "failed", exitCode: 101,
      startedAt: Date.now() - 60_000, updatedAt: Date.now() - 50_000, endedAt: Date.now() - 50_000,
      counts: { passed: 2, failed: 1, skipped: 0, running: 0 }, testsLeftOut: 0,
    };
    if (p.id && p.id !== run.id) return fail("No such run.");
    const tests = [
      { suite: "demo src/lib.rs", name: "adds", state: "passed", ms: 3, detail: "", count: 1 },
      { suite: "demo src/lib.rs", name: "parses", state: "failed", ms: null, detail: "assertion failed: 1 == 2", count: 1 },
      { suite: "demo src/lib.rs", name: "prints", state: "passed", ms: 1200, detail: "", count: 1 },
    ];
    return { ok: true, value: { runs: [run], run: { ...run, tests, tail: "test result: FAILED\n" } } } as unknown as DevelopActResult;
  }
  // SHP-2: checkpoints (bridge/mockTrees.ts).
  const trees = mockTreesAct(action, p, model);
  if (trees) return trees;
  // SHP-5: repository notes (bridge/mockMind.ts).
  const mind = mockMindAct(action, p, model);
  if (mind) return mind;
  // SHP-13/SHP-24: live refresh and the merge queue (mock: a fixed queue whose run returns one offer; the real work
  // is in claude-rust merge_queue.rs).
  if (action === "eventsWait" || action.startsWith("mergeQueue")) {
    if (model) return fail("Only the person can do that.");
    if (action === "eventsWait") return { ok: true, value: { cursor: "0000000000000000:0", reset: false, more: false, events: [] } };
    const fx = x as unknown as { queue?: MergeQueue };
    const offer = (n: number, title: string): QueueOffer => ({ id: `of_000000000000000${n}`, threadId: "", title, commit: String(n).repeat(40), target: "main", state: "waiting", reason: "", files: [], tail: "", at: t, updatedAt: t });
    const q = (fx.queue ??= { key: "0123456789abcdef", projectId: x.projects[0]?.id ?? "", root: "~/src/nexus-engine", checkId: "", lastRun: "", futures: [], offers: [offer(2, "Shorter start-up message"), offer(1, "Add the retry limit")] });
    const [late, first] = q.offers as [QueueOffer, QueueOffer];
    if (action === "mergeQueueList") return { ok: true, value: { queues: q.projectId === p.projectId ? [structuredClone(q)] : [], sandbox: true } };
    if (action === "mergeQueueWithdraw") {
      const o = q.offers.find((o) => o.id === p.id);
      if (!o || !["waiting", "ready"].includes(o.state)) return fail("No such offer.");
      Object.assign(o, { state: "withdrawn", reason: "Withdrawn." });
      q.futures = q.futures.filter((f) => !f.offers.includes(o.id));
      return done(o);
    }
    if (p.key !== q.key) return fail("Unknown queue.");
    if (action === "mergeQueueRun") {
      if (!x.checks.some((c) => c.id === p.checkId && c.approvedDigest)) return fail("Choose one of this project's approved checks.");
      if (first.state !== "waiting") return fail("Nothing is waiting in this queue.");
      Object.assign(first, { state: "ready", reason: "The check passed." });
      Object.assign(late, { state: "returned", reason: "the check fails with it and passes without it.", tail: "FAIL start-up message (demo output)\n(exit code 1)" });
      q.checkId = str(p.checkId);
      q.futures = [{ target: "main", base: "a".repeat(40), tip: "b".repeat(40), offers: [first.id], at: t }];
      q.lastRun = "1 ready, 1 returned, 0 waiting after 3 check run(s).";
      return done({ target: "main", ready: [first.id], returned: [late.id], waiting: [], checks: 3, sandbox: "bubblewrap", note: q.lastRun, tail: "" });
    }
    if (!q.futures.length) return fail("Nothing is ready to land. Run the queue first.");
    q.futures = [];
    Object.assign(first, { state: "landed", reason: "Landed on main." });
    return done({ target: "main", from: "a".repeat(40), to: "b".repeat(40), offers: [first.id], push: `git -C '~/src/nexus-engine' push origin ${"b".repeat(40)}:refs/heads/main` });
  }
  // NTI-112: CLI worker card (mock: a short fake run; the real work is in claude-rust cli_worker_bridge.rs).
  if (action.startsWith("cliWorker")) {
    const presets = {
      presets: [
        { id: "qwen-code", name: "Qwen Code", program: "qwen", wire: "OpenAI chat completions", licence: "Apache-2.0", terms: "Runs under its own licence.", advisory: "OSV checked 2026-12-13: no known advisories.", installed: true },
        { id: "codex", name: "Codex CLI", program: "codex", wire: "OpenAI Responses", licence: "Apache-2.0", terms: "Runs under its own licence.", advisory: "OSV checked 2026-12-13: no known advisories.", installed: false },
        { id: "claude-code", name: "Claude Code", program: "claude", wire: "Anthropic messages", licence: "Proprietary", terms: "Use it under your own agreement.", advisory: "OSV checked 2026-12-13: no known advisories.", installed: false },
      ],
      refused: [{ tool: "aider", why: "Unfixed advisories; no preset." }],
      defaults: { budget: 200000, minutes: 20 },
      limits: { minBudget: 1000, maxBudget: 5000000, maxMinutes: 60 },
      sandbox: "bubblewrap",
      runtimeUp: true,
    };
    if (action === "cliWorkerPresets") return { ok: true, value: presets } as unknown as DevelopActResult;
    if (model) return fail("Only the person can do that.");
    if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
    if (action === "cliWorkerRun") {
      if (!str(p.itemId)) return fail("Pick an item from the board.");
      return { ok: true, value: {
        runId: "cw_0123456789abcdef", preset: str(p.preset), model: str(p.model), exitCode: 0, timedOut: false, seconds: 42,
        usage: { requests: 2, metered: 2, unmetered: 0, failed: 0, prompt: 3100, completion: 120, total: 3220, budget: Number(p.budget) || 200000, budgetReached: false, refused: 0, blocked: 0 },
        changes: [{ path: "greet.py", kind: "modified", sha256: "ab".repeat(32), bytes: 52 }], changesDigest: "cd".repeat(32), changeError: null,
        checks: [{ name: "unit tests", ran: true, passed: true, exitCode: 0, timedOut: false, tail: "OK" }],
        outputTail: "I changed greet.py.", threadId: "", noteId: "", sandbox: "bubblewrap",
        copied: { files: 2, bytes: 300, skippedSecret: 0, skippedBig: 0, skippedLinks: 0 },
      } } as unknown as DevelopActResult;
    }
    if (action === "cliWorkerApply") return { ok: true, value: { written: 1, notDeleted: 0 } } as unknown as DevelopActResult;
    if (action === "cliWorkerDiscard") return { ok: true, value: { discarded: str(p.runId) } } as unknown as DevelopActResult;
  }
  switch (action) {
    case "projectCreate": {
      if (model && ("instructions" in p || "knowledge" in p || "repos" in p)) return fail("Only the person can set project instructions, knowledge and repositories.");
      const pr: DevProject = {
        id: id("pj"),
        name: str(p.name, "Project").slice(0, 200),
        description: str(p.description),
        workspaces: [],
        docsFolder: "docs/develop",
        instructions: str(p.instructions),
        knowledge: [],
        repos: [],
        starred: false,
        archived: false,
        createdAt: t,
        updatedAt: t,
      };
      x.projects.push(pr);
      return done(pr);
    }
    case "projectUpdate": {
      const pr = x.projects.find((r) => r.id === p.id);
      if (!pr) return fail("No such project.");
      if ("bypassUntil" in p) return fail("Use Bypass permissions in the chat to change this.");
      if (model && ("instructions" in p || "knowledge" in p || "repos" in p || "archived" in p))
        return fail("Only the person can change project instructions, knowledge, repositories or archiving.");
      // SECURITY: same allow-list as the shell's forge::check_any_repo: GitHub owner/name or host/path (CWE-20).
      if (Array.isArray(p.repos) && (p.repos as unknown[]).some((r) => typeof r !== "string" || normalizeRepo(r) !== r))
        return fail("Repositories must look like owner/name or host/owner/name.");
      if (
        Array.isArray(p.knowledge) &&
        (p.knowledge as unknown[]).some((k) => typeof k !== "string" || (!k.startsWith("https://") && (k.includes("://") || k.startsWith("/") || k.split(/[\\/]/).includes(".."))))
      )
        return fail("Knowledge paths must be relative and stay inside the workspace.");
      for (const k of ["name", "description", "instructions", "docsFolder"] as const) if (typeof p[k] === "string") pr[k] = p[k] as string;
      if (Array.isArray(p.knowledge)) pr.knowledge = (p.knowledge as string[]).slice(0, 32);
      if (Array.isArray(p.repos)) pr.repos = [...new Set(p.repos as string[])].slice(0, 16);
      if (Array.isArray(p.workspaces)) pr.workspaces = (p.workspaces as string[]).slice(0, 8);
      if (typeof p.starred === "boolean") pr.starred = p.starred;
      if (typeof p.archived === "boolean") pr.archived = p.archived;
      pr.updatedAt = t;
      return done(pr);
    }
    case "projectRemove":
      x.projects = x.projects.filter((r) => r.id !== p.id);
      return done({ removed: p.id });
    case "threadCreate": {
      const th = {
        id: id("th"),
        projectId: str(p.projectId),
        parentId: str(p.parentId) || null,
        title: str(p.title, "New thread"),
        kind: (str(p.kind) || "chat") as never,
        status: "active" as const,
        conversationId: str(p.conversationId) || null,
        model: str(p.model),
        contextTokens: 0,
        contextLimit: 0,
        shrunkAt: null,
        summary: "",
        starred: false,
        createdAt: t,
        updatedAt: t,
      };
      x.threads.push(th);
      return done(th);
    }
    case "threadUpdate": {
      const th = x.threads.find((r) => r.id === p.id);
      if (!th) return fail("No such thread.");
      Object.assign(th, Object.fromEntries(Object.entries(p).filter(([k]) => ["title", "status", "contextTokens", "contextLimit", "summary", "model", "conversationId", "starred"].includes(k))), {
        updatedAt: t,
      });
      if (p.shrunk) th.shrunkAt = t;
      return done(th);
    }
    case "threadRemove":
      x.threads = x.threads.filter((r) => r.id !== p.id);
      return done({ removed: p.id });
    case "noteAdd": {
      if (p.format !== undefined && !(NOTE_FORMATS as readonly string[]).includes(str(p.format))) return fail("format is not one of the allowed values.");
      const n: DevNote = {
        id: id("nt"),
        projectId: str(p.projectId),
        kind: (str(p.kind) || "brainstorm") as never,
        title: str(p.title, "Note"),
        body: str(p.body),
        sources: Array.isArray(p.sources) ? (p.sources as string[]).filter((s) => /^https?:\/\//.test(s)) : [],
        threadId: str(p.threadId) || null,
        format: (NOTE_FORMATS as readonly string[]).includes(str(p.format)) ? (str(p.format) as NoteFormat) : "",
        author: model ? ("model" as const) : ("person" as const),
        createdAt: t,
        updatedAt: t,
      };
      x.notes.push(n);
      return done(n);
    }
    case "noteUpdate": {
      const n = x.notes.find((r) => r.id === p.id);
      if (!n) return fail("No such note.");
      if (typeof p.title === "string") n.title = p.title;
      if (typeof p.body === "string") n.body = p.body;
      if (typeof p.appendBody === "string") n.body = n.body ? `${n.body}\n${p.appendBody}` : p.appendBody;
      n.updatedAt = t;
      return done(n);
    }
    case "noteRemove":
      x.notes = x.notes.filter((r) => r.id !== p.id);
      return done({ removed: p.id });
    case "itemAdd": {
      const it: DevItem = {
        id: id("it"),
        projectId: str(p.projectId),
        kind: (str(p.kind) || "todo") as never,
        title: str(p.title, "Item"),
        detail: str(p.detail),
        state: (str(p.state) || "queued") as never,
        priority: (typeof p.priority === "number" ? Math.max(0, Math.min(3, p.priority)) : 1) as never,
        order: ++seq,
        parentId: null,
        dependsOn: Array.isArray(p.dependsOn) ? (p.dependsOn as string[]) : [],
        threadIds: Array.isArray(p.threadIds) ? (p.threadIds as string[]) : [],
        checkIds: [],
        checklist: Array.isArray(p.checklist) ? (p.checklist as unknown[]).map((l) => (typeof l === "string" ? { text: l, done: false } : (l as { text: string; done: boolean }))) : [],
        milestone: str(p.milestone),
        author: model ? "model" : "person",
        createdAt: t,
        updatedAt: t,
      };
      x.items.push(it);
      return done(it);
    }
    case "itemUpdate": {
      const it = x.items.find((r) => r.id === p.id);
      if (!it) return fail("No such item.");
      for (const k of ["title", "detail", "kind", "priority", "milestone", "dependsOn", "threadIds", "checkIds", "checklist"] as const)
        if (k in p) (it as unknown as Record<string, unknown>)[k] = p[k];
      const tick = p.tick as { index: number; done: boolean } | undefined;
      if (tick && it.checklist[tick.index]) it.checklist[tick.index].done = tick.done;
      it.updatedAt = t;
      return done(it);
    }
    case "itemMove": {
      const it = x.items.find((r) => r.id === p.id);
      if (!it) return fail("No such item.");
      let state = str(p.state) as DevItem["state"];
      let note: string | null = null;
      if (state === "now" && it.dependsOn.some((d) => x.items.find((y) => y.id === d && y.state !== "done"))) {
        state = "blocked";
        note = "Its dependencies are not done, so it waits as blocked.";
      }
      if (state === "done" && !p.force) {
        const failing = it.checkIds.map((c) => x.checks.find((y) => y.id === c)).find((c) => !c?.passed);
        const open = it.checklist.some((l) => !l.done);
        if (failing || open || (model && it.checkIds.length === 0)) {
          if (!model) return fail(`${failing ? `Check “${failing.name}” has not passed with its approved command.` : "Some checklist lines are not ticked."} Run the checks, or mark it done anyway.`);
          state = "review";
          note = "Moved to review: no passing check proves it, so the person confirms.";
        }
      }
      it.state = state;
      if (typeof p.order === "number" && Number.isFinite(p.order)) it.order = Math.max(-1e12, Math.min(1e12, p.order));
      it.updatedAt = t;
      x.activity.unshift({ at: t, actor: model ? "model" : "person", text: `${it.kind} → ${state}: ${it.title}` });
      return done({ item: it, note, unblocked: [] });
    }
    case "itemRemove":
      x.items = x.items.filter((r) => r.id !== p.id);
      return done({ removed: p.id });
    case "checkAdd": {
      const argv = Array.isArray(p.argv) ? (p.argv as string[]) : [];
      if (!argv.length) return fail("argv must be a list of words, the program first.");
      const c: DevCheck = {
        id: id("ck"),
        projectId: str(p.projectId),
        name: str(p.name, "check"),
        argv,
        workdir: str(p.workdir),
        timeoutSecs: 600,
        source: model ? "model" : "person",
        approvedDigest: null,
        lastRun: null,
        approved: false,
        passed: false,
        createdAt: t,
        updatedAt: t,
      };
      x.checks.push(c);
      return done(c);
    }
    case "checkUpdate": {
      const c = x.checks.find((r) => r.id === p.id);
      if (!c) return fail("No such check.");
      if (typeof p.name === "string") c.name = p.name;
      if (Array.isArray(p.argv) && JSON.stringify(p.argv) !== JSON.stringify(c.argv)) {
        c.argv = p.argv as string[];
        c.approved = false;
        c.passed = false;
        c.approvedDigest = null;
        c.lastRun = null;
      }
      return done(c);
    }
    case "checkApprove": {
      const c = x.checks.find((r) => r.id === p.id);
      if (!c) return fail("No such check.");
      c.approved = true;
      c.approvedDigest = "demo";
      return done(c);
    }
    case "checkRevoke": {
      const c = x.checks.find((r) => r.id === p.id);
      if (!c) return fail("No such check.");
      c.approved = false;
      c.approvedDigest = null;
      return done(c);
    }
    case "checkRun": {
      const c = x.checks.find((r) => r.id === p.id);
      if (!c) return fail("No such check.");
      if (!c.approved) return fail("Approve this check before it runs.");
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      const run = { at: t, exitCode: 0, passed: true, timedOut: false, durationMs: 1200, digest: "demo", outputTail: "(demo: nothing was run; the desktop app runs the real command)\n" };
      c.lastRun = run;
      c.passed = true;
      x.rev += 1;
      return { ok: true, value: c, run, rev: x.rev };
    }
    case "checkRemove":
      x.checks = x.checks.filter((r) => r.id !== p.id);
      return done({ removed: p.id });
    case "creditAdd": {
      const c = {
        id: id("cr"),
        projectId: str(p.projectId),
        name: str(p.name, "credit"),
        url: str(p.url),
        licence: str(p.licence),
        kind: (str(p.kind) || "code") as never,
        usedIn: Array.isArray(p.usedIn) ? (p.usedIn as string[]) : [],
        evidence: str(p.evidence),
        status: model ? ("suggested" as const) : ((str(p.status) || "confirmed") as never),
        source: model ? ("model" as const) : ((str(p.source) || "person") as never),
        createdAt: t,
        updatedAt: t,
      };
      x.credits.push(c);
      return done(c);
    }
    case "creditUpdate": {
      const c = x.credits.find((r) => r.id === p.id);
      if (!c) return fail("No such credit.");
      if (model && p.status && p.status !== "suggested") return fail("Only the person can confirm or reject a credit.");
      for (const k of ["name", "url", "licence", "kind", "usedIn", "evidence", "status"] as const) if (k in p) (c as unknown as Record<string, unknown>)[k] = p[k];
      return done(c);
    }
    case "creditRemove":
      x.credits = x.credits.filter((r) => r.id !== p.id);
      return done({ removed: p.id });
    case "creditScan":
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      return {
        ok: true,
        scan: {
          findings: [
            { path: "crates/nexus-ternary-kernels/src/dequant.rs", line: 3, text: "// Attribution: ported from https://github.com/ggml-org/ggml (MIT)", url: "https://github.com/ggml-org/ggml" },
          ],
          truncated: false,
          filesRead: 42,
        },
      };
    case "creditCompare": {
      // The demo fetches nothing; the desktop app reads one allow-listed raw file after robots.txt (develop_bridge.rs).
      if (model) return fail("Only the person can do that.");
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      const u = String(p.url ?? "");
      if (!/^https:\/\/(github\.com|raw\.githubusercontent\.com|gitlab\.com|codeberg\.org|gitea\.com)\//.test(u)) return fail("Only GitHub, GitLab, Codeberg and Gitea file links can be compared.");
      return {
        ok: true,
        compare: {
          url: u.replace("https://github.com/", "https://raw.githubusercontent.com/").replace("/blob/", "/"),
          upstreamPrints: 64,
          filesCompared: 42,
          truncated: false,
          matches: [{ path: "crates/nexus-ternary-kernels/src/dequant.rs", shared: 58, score: 0.906, lines: [[12, 41]] }],
        },
      };
    }
    case "importWorkflows":
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      return done({ found: 0, added: 0 });
    case "converge": {
      // NTI-82: the browser preview reads no folder; it reports every item with acceptance lines as built and adds
      // nothing, so the card's flow can be seen. The desktop app compares the real folder (develop_converge.rs).
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      if (!x.projects.some((q) => q.id === p.projectId)) return fail("Unknown project.");
      for (const k of ["requireFailingTest", "dryRun"]) if (k in p && typeof p[k] !== "boolean") return fail("Options must be true or false.");
      const mine = x.items.filter((i) => i.projectId === p.projectId && ["plan", "todo", "goal", "roadmap"].includes(i.kind) && i.state !== "cancelled" && !i.title.startsWith("Left: "));
      const hasLines = (i: DevItem) => /^(file|symbol|test|text|check):/im.test(`${i.detail}\n${i.checklist.map((l) => l.text).join("\n")}`);
      return {
        ok: true,
        rev: x.rev,
        converge: {
          projectId: String(p.projectId),
          checked: mine.length,
          built: mine.filter(hasLines).map((i) => ({ id: i.id, title: i.title, state: i.state, lines: 1, openLeft: null })),
          left: [],
          unchecked: mine.filter((i) => !hasLines(i)).map((i) => ({ id: i.id, title: i.title, state: i.state })),
          added: 0,
          lane: "none",
          size: { items: 0, files: 0 },
          filesRead: 0,
          codeNotRead: 0,
          truncated: false,
          dryRun: p.dryRun === true,
        },
      };
    }
    case "explain": {
      // NTI-108: the browser preview runs no git; it checks the range like the shell (explain_diff::parse_range) and
      // shows a fixed example outline of the demo folder so the card's flow can be seen. The desktop app explains the
      // real folder (claude-rust core/src/explain_diff.rs).
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      if ("range" in p && p.range !== null && typeof p.range !== "string") return fail("The range must be text such as main..HEAD.");
      const range = typeof p.range === "string" ? p.range.trim() : "";
      const rev = /^[A-Za-z0-9_][A-Za-z0-9._/~^@{}-]{0,99}$/;
      const sides = range.includes("..") ? [range.slice(0, range.indexOf("..")), range.slice(range.indexOf("..") + 2) || "HEAD"] : [range];
      if (range && !sides.every((s) => rev.test(s) && !s.includes("..") && !s.includes("@{-"))) {
        return fail("the range must be BASE..HEAD or BASE (names, hashes or HEAD~N; no options)");
      }
      return {
        ok: true,
        rev: x.rev,
        untrackedHint: !range,
        explain: {
          symbols: [
            { handle: "src/main.py:greet", path: "src/main.py", name: "greet", kind: "def", start: 1, end: 3, lines: 2, mark: "unexplained", tests: [], uses: [], explained: false },
          ],
          order: ["src/main.py"],
          other_files: [{ path: "README.md", kind: "docs", lines: 1 }],
          tests_changed: 0,
          cut: 0,
        },
        changes: {
          files: [
            { path: "src/main.py", status: "changed", added: 2, removed: 1, text: "@@ -1,2 +1,3 @@\n-def greet(name):\n+def greet(name, loud=False):\n+    \"\"\"Says hello.\"\"\"\n     return f\"Hello {name}\"\n", cut: false },
            { path: "README.md", status: "changed", added: 1, removed: 0, text: "@@ -1 +1,2 @@\n # Demo\n+Run it with python3 src/main.py.\n", cut: false },
          ],
          files_cut: 0,
        },
      };
    }
    case "explainSummarize": {
      // NTI-135: the browser preview has no model; it checks the payload like the shell and shows a fixed example
      // so the card's flow can be seen. The desktop app asks first and summarizes the real change.
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      if (typeof p.model !== "string" || !/^[A-Za-z0-9._:/@-]{1,256}$/.test(p.model)) return fail("Choose a model to write the summaries.");
      return {
        ok: true,
        rev: x.rev,
        summary: {
          generated: "preview example (no model ran)",
          overall: "This change lets greet say hello loudly and explains how to run the demo.",
          files: [
            { path: "src/main.py", text: "greet gets an optional loud setting and a doc comment.", symbols: [{ handle: "src/main.py:greet", text: "Takes a new loud argument." }], cut: false },
            { path: "README.md", text: "The readme says how to run the demo.", symbols: [], cut: false },
          ],
          not_summarized: [],
          dropped: 0,
          dropped_text: [],
          calls: 3,
          failed_calls: 0,
          no_change_dropped: 0,
          retried: 0,
          follow_ups: 0,
        },
      };
    }
    case "explainProve": {
      // NTI-108: the browser preview runs no tests. It checks the payload like the shell (develop_bridge.rs
      // develop_explain_prove) and then says the desktop app does the run.
      if (!p.workspaceId) return fail("Attach the project's folder first (Chat › Workspace).");
      if (typeof p.range !== "string" || !p.range.trim()) return fail("Proving the marks needs a commit range that ends at HEAD, such as main..HEAD.");
      const test = typeof p.test === "string" ? p.test.trim() : "";
      if (!test || test.length > 2000 || test.startsWith("-")) return fail("Type your test command, such as cargo test -p my-crate.");
      if ("paths" in p && p.paths !== null && (!Array.isArray(p.paths) || p.paths.length > 8)) return fail("At most 8 paths.");
      if ("sample" in p && p.sample !== null && !(Number.isInteger(p.sample) && Number(p.sample) >= 0 && Number(p.sample) <= 20)) return fail("Sample is a number from 0 to 20.");
      return fail("The browser preview runs no tests. The desktop app proves the marks in the attached folder.");
    }
    case "bypassSet": {
      // The demo has no native dialog; the desktop app asks first (develop_bridge.rs develop_bypass_set).
      const pr = x.projects.find((q) => q.id === p.projectId);
      if (!pr) return fail("Unknown project.");
      const m = Number(p.minutes);
      if (![0, 15, 30, 60].includes(m)) return fail("Pick 15, 30 or 60 minutes, or 0 to turn it off.");
      pr.bypassUntil = m === 0 ? 0 : t + m * 60_000;
      return done({ projectId: pr.id, bypassUntil: pr.bypassUntil });
    }
    case "routingSet":
      x.routing = { ...DEFAULT_ROUTING, ...(p.policy as Partial<RoutingPolicy>) };
      return done(x.routing);
    case "activityClear":
      x.activity = [];
      return done({ cleared: true });
  }
  return fail("Unknown Develop action.");
}
