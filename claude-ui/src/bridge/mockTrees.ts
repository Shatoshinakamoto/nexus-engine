/**
 * File: claude-ui/src/bridge/mockTrees.ts
 * Purpose: The browser preview's answers for features that work on whole checkouts (SHP-2 checkpoints, SHP-3 agent
 *          worktrees, SHP-4 overlap reports, SHP-9 rewind and fork). Invented data in memory; no git runs. The real work is in claude-rust
 *          core/src/{checkpoints,agent_worktrees,overlap,rewind_fork,trees_bridge}.rs.
 * Inputs: action, payload, whether a model asks. Outputs: a DevelopActResult, or null for an action of others.
 * Security: refuses a model like the shell does (NIST AC-6). No real folder names, no secrets.
 */
import type { AgentWorktree, Checkpoint, DevelopActResult, OverlapHit, OverlapReport, SavedRun, WorktreeReport } from "./develop-types";

const none = { count: 0, names: [] as string[] };
const fail = (error: string): DevelopActResult => ({ ok: false, error, code: "E_BAD_REQUEST" }) as DevelopActResult;
const done = (value: unknown): DevelopActResult => ({ ok: true, value: structuredClone(value) }) as DevelopActResult;

let seq = 0;
const HEAD = "1f2e3d4c5b6a79880123456789abcdef01234567";
const checkpoint = (label: string, at: number): Checkpoint => {
  const n = (++seq).toString(16).padStart(8, "0");
  return { id: `${String(at).padStart(13, "0")}-${n}`, commit: n.repeat(5), head: HEAD, branch: "main", label, createdMs: at, skipped: none, included: none, by: "nexus" };
};
const state = { auto: false, secrets: [".env"], list: [checkpoint("agent turn start", Date.now() - 600_000)] };

const trees: AgentWorktree[] = [];

/** The worktree actions; a new one has one commit and one ignored file, so that the report shows something. */
function worktrees(action: string, p: Record<string, unknown>): DevelopActResult {
  if (action === "worktreeList") return done({ worktrees: trees });
  if (action === "worktreeNew") {
    const agent = String(p.name ?? "").trim().slice(0, 80);
    const slug = agent.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "") || "agent";
    if (!agent) return fail("Give the worktree a name, for example the agent's.");
    if (trees.some((w) => w.branch === `agent/${slug}`)) return fail(`The branch agent/${slug} exists already. Choose another name or --branch.`);
    const id = `${slug}-${(++seq).toString(16).padStart(8, "0")}`;
    const w: AgentWorktree = { id, agent, branch: `agent/${slug}`, base: HEAD, createdMs: Date.now(), thread: String(p.threadId ?? ""), folder: `/home/you/.local/share/nexus/develop/agent-worktrees/0123456789abcdef/${id}`, state: "ready" };
    trees.unshift(w);
    return done(w);
  }
  const w = trees.find((x) => x.id === p.id);
  if (!w) return fail("There is no such agent worktree (see: nexus worktree list).");
  const report: WorktreeReport = { worktree: w, uncommitted: none, ignored: { count: 1, names: ["node_modules/"] }, onlyHere: { count: 1, names: ["1f2e3d4 Add the retry limit"] }, detached: none, token: `token of ${w.id}` };
  if (action === "worktreeReport") return done(report);
  if (p.token !== report.token) return fail("Something changed there since you looked. Read the new report first.");
  trees.splice(trees.indexOf(w), 1);
  return done({ branchDeleted: p.deleteBranch === true, branch: w.branch });
}

const MAIN = "/home/you/projects/demo-project";
let plans: OverlapReport["announcers"] = [{ key: "a".repeat(32), holder: "nexus", tree: "/home/you/.local/share/nexus/develop/agent-worktrees/0123456789abcdef/builder-00000001", plans: [{ path: "src", symbol: "", at: Date.now() }] }];

/** The overlap actions: a run in another worktree plans `src`. */
function overlap(action: string, p: Record<string, unknown>): DevelopActResult {
  const mine = plans.find((a) => a.holder === "person");
  if (action === "overlapAnnounce") {
    const path = String(p.path ?? "").trim();
    if (!path || path.startsWith("/") || path.split("/").includes("..")) return fail(`${path}: not a safe relative path inside the project`);
    const plan = { path: path === "." ? "" : path, symbol: String(p.symbol ?? ""), at: Date.now() };
    if (mine) mine.plans.push(plan);
    else plans.push({ key: "b".repeat(32), holder: "person", tree: MAIN, plans: [plan] });
    return done({});
  }
  if (action === "overlapWithdraw") plans = plans.filter((a) => a !== mine);
  if (action === "overlapClear") {
    if (!plans.some((a) => a.key === p.key)) return fail("There is no such announcer (see: nexus-develop overlap report).");
    plans = plans.filter((a) => a.key !== p.key);
  }
  if (action !== "overlapReport") return done({});
  const under = (a: string, b: string) => !a || a === b || b.startsWith(`${a}/`);
  const hits: OverlapHit[] = plans.flatMap((a) => plans.filter((b) => b !== a).flatMap((b) => a.plans.flatMap((x) => b.plans.filter((y) => under(x.path, y.path) || under(y.path, x.path)).map((y) => ({ path: x.path, holder: a.holder, tree: a.tree, other: b.holder, otherTree: b.tree, otherPath: y.path, symbol: "" })))));
  return done({ tree: MAIN, announcers: plans, hits, staged: [], more: false });
}

const run: SavedRun = { id: "0123456789abcdef", task: "Add a retry limit", finished: true, updated: Date.now() / 1000 - 900, undo: false, prompts: [{ n: 1, at: Date.now() / 1000 - 900, text: "Add a retry limit", checkpoint: state.list[0]!.id }] };
let taken: SavedRun["prompts"] = [];

/** The rewind and fork actions: one saved run with one prompt. */
function rewind(action: string, p: Record<string, unknown>): DevelopActResult {
  const wordsOk = p.words === "rewind files";
  const excerpt = String((action === "rewindFork" ? p.excerpt : p.text) ?? "").trim();
  if (action === "rewindTurn") return done({ checkpoint: state.auto ? state.list[0]!.id : "" });
  if (action === "rewindFiles") return wordsOk ? mockTreesAct("checkpointRestore", p, false)! : fail('Type the words "rewind files" first. Nothing was changed.');
  if (action === "rewindRuns") return done({ runs: [run] });
  if (action === "rewindExcerpt" || action === "rewindFork") {
    if (!excerpt) return fail("The excerpt is empty.");
    if (new TextEncoder().encode(excerpt).length > 32 * 1024) return fail("The excerpt is longer than 32 KiB. Shorten it.");
    if (action === "rewindExcerpt") return done({ text: excerpt });
  }
  if (p.id !== run.id) return fail("No such session (or it is larger than 8 MiB).");
  if (action === "rewindDraft") return done({ text: `--- You\n${run.task}\n\n--- Assistant\nDone: the limit is 3.` });
  if (action === "rewindFork") {
    const w = worktrees("worktreeNew", p);
    return w.ok ? done({ session: "00000000000000f0", worktree: w.value }) : w;
  }
  if (action === "rewindUndo") {
    if (!taken.length) return fail("There is no rewind to take back. It is possible until the next prompt.");
    Object.assign(run, { prompts: taken, task: taken[0]!.text, undo: false });
    taken = [];
    return done({});
  }
  const at = run.prompts.find((x) => x.n === p.before);
  if (!at) return fail(`There is no prompt ${String(p.before)} (see: nexus sessions prompts ID).`);
  if (p.words !== undefined && !wordsOk) return fail('Type the words "rewind files" first. Nothing was changed.');
  taken = run.prompts;
  Object.assign(run, { prompts: [], task: "", undo: true });
  return done({ n: at.n, prompt: at.text, restored: null });
}

/** Handles the checkpoint, worktree, overlap, rewind and fork actions. */
export function mockTreesAct(action: string, p: Record<string, unknown>, model: boolean): DevelopActResult | null {
  if (!action.startsWith("checkpoint") && !action.startsWith("worktree") && !action.startsWith("overlap") && !action.startsWith("rewind")) return null;
  if (model) return fail("Only the person can do that.");
  if (typeof p.workspaceId !== "string" || !p.workspaceId) return fail("That folder is not attached.");
  if (action.startsWith("worktree")) return worktrees(action, p);
  if (action.startsWith("overlap")) return overlap(action, p);
  if (action.startsWith("rewind")) return rewind(action, p);
  const one = state.list.find((c) => c.id === p.id);
  switch (action) {
    case "checkpointList":
      return done({ root: "/home/you/projects/demo-project", branch: "main", auto: state.auto, checkpoints: state.list, secrets: state.secrets });
    case "checkpointAuto":
      state.auto = p.on === true;
      return done({ auto: state.auto });
    case "checkpointTake": {
      const include = Array.isArray(p.include) ? (p.include as string[]) : [];
      const left = state.secrets.filter((s) => !include.includes(s));
      const c = { ...checkpoint(String(p.label ?? "").slice(0, 200), Date.now()), skipped: { count: left.length, names: left }, included: { count: include.length, names: include } };
      state.list.unshift(c);
      return done(c);
    }
    case "checkpointDiff":
      return one ? done({ text: "diff --git a/greet.py b/greet.py\n--- a/greet.py\n+++ b/greet.py\n@@ -1 +1 @@\n-print('hi')\n+print('hello')\n", cut: false }) : fail("There is no such checkpoint any more.");
    case "checkpointRestore": {
      if (!one) return fail("There is no such checkpoint any more.");
      const saved = checkpoint(`before restore of ${one.label || one.id}`, Date.now());
      state.list.unshift(saved);
      return done({ saved: saved.id, written: 1, removed: 0, left: none, moved: false });
    }
    default:
      return fail("Unknown action.");
  }
}
