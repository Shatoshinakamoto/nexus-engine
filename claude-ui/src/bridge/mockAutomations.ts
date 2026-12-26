/**
 * File: claude-ui/src/bridge/mockAutomations.ts
 * Purpose: the browser preview's answers for SHP-20 (`develop.act` automation*): two automations to look at; approving,
 *          running and pausing change only this page's memory.
 * Security: person only, as in the shell (claude-rust core/src/automations_bridge.rs, NIST AC-6); nothing is started.
 */
import type { Automation, DevelopAction, DevelopActResult } from "./develop-types";

const fail = (error: string): DevelopActResult => ({ ok: false, error, code: "E_BAD_REQUEST" });
const hash = (n: number) => n.toString(16).padStart(64, "0");

const make = (id: string, projectId: string, over: Partial<Automation>): Automation => ({
  id, paused: false, nextAt: 0, question: null, runs: [], sha256: hash(1), isApproved: true, words: [],
  definition: { version: 1, name: "Nightly check", project: projectId, folder: "/demo/project", steps: [], caps: { tokens: 100_000, seconds: 1_800 } },
  ...over,
});

let rows: Automation[] | null = null;
let next = 3;

const seed = (projectId: string): Automation[] => [
  make("au_0000000000000001", projectId, {
    words: ["Folder: /demo/project", "1. Pull: git fetch from origin, then fast-forward only.", "2. Run the check Unit tests (npm test).", "Limits for one run: 100000 tokens, 1800 seconds."],
    definition: { version: 1, name: "Nightly check", project: projectId, folder: "/demo/project", steps: [{ pull: {} }, { check: "ck_0000000000000001" }], caps: { tokens: 100_000, seconds: 1_800 }, every: "1d" },
    question: { kind: "missed", key: 1_800_000_000, note: "" },
    runs: [{ id: "ar_0000000000000001", trigger: "plan", sha256: hash(1), at: 1_800_000_000, ended: 1_800_000_060, result: "passed", tokens: 0, session: null, steps: [{ kind: "pull", ok: true, note: "Already up to date." }, { kind: "check", ok: true, note: "\"Unit tests\" passed." }], log: "42 passed" }],
  }),
  make("au_0000000000000002", projectId, {
    isApproved: false,
    sha256: hash(2),
    words: ["Folder: /demo/project", "1. Start an agent with local-model at http://127.0.0.1:8080, at most 20 steps. It only reads. It runs no command.", "   Prompt: List the risks of the newest changes.", "Limits for one run: 50000 tokens, 600 seconds.", "Starts only when you start it."],
    definition: { version: 1, name: "Risk list", project: projectId, folder: "/demo/project", steps: [{ agent: { prompt: "List the risks of the newest changes.", endpoint: "http://127.0.0.1:8080", model: "local-model", mode: "plan", maxSteps: 20 } }], caps: { tokens: 50_000, seconds: 600 } },
  }),
];

/** Answers one automation action, or undefined when `action` is another one. */
export function mockAutomation(action: DevelopAction, p: Record<string, unknown>, model: boolean): DevelopActResult | undefined {
  if (!action.startsWith("automation")) return undefined;
  if (model) return fail("Only the person can do that.");
  const done = (value: unknown) => ({ ok: true, value }) as DevelopActResult;
  if (action === "automationList") {
    rows ??= seed(String(p.projectId ?? ""));
    return done({ automations: rows.filter((a) => a.definition.project === p.projectId) });
  }
  const list = (rows ??= []);
  if (action === "automationSave") {
    let d: Automation["definition"];
    try {
      d = JSON.parse(String(p.text)) as Automation["definition"];
    } catch {
      return fail("This is not an automation.");
    }
    if (!d?.name || !Array.isArray(d.steps) || !d.caps?.tokens || !d.caps.seconds) return fail("An automation needs a name, steps and both limits.");
    const old = list.find((a) => a.id === p.id);
    const row = make(old?.id ?? `au_${String(next).padStart(16, "0")}`, d.project, { definition: d, isApproved: false, sha256: hash(++next), runs: old?.runs ?? [], words: d.steps.map((s, i) => `${i + 1}. ${JSON.stringify(s)}`) });
    rows = old ? list.map((a) => (a === old ? row : a)) : [row, ...list];
    return done({ automations: [row] });
  }
  const a = list.find((x) => x.id === p.id);
  if (!a) return fail("No such automation.");
  const change = (over: Partial<Automation>) => {
    rows = list.map((x) => (x === a ? { ...a, ...over } : x));
    return done({ automations: rows.filter((x) => x.id === a.id) });
  };
  switch (action) {
    case "automationApprove":
      return p.sha256 === a.sha256 ? change({ isApproved: true }) : fail("The automation changed meanwhile. Look at it again.");
    case "automationRun":
      if (!a.isApproved) return fail("Approve this automation first; its text is new or was changed.");
      return change({
        question: null,
        runs: [{ id: `ar_${String(++next).padStart(16, "0")}`, trigger: "person", sha256: a.sha256, at: Math.floor(Date.now() / 1000), ended: Math.floor(Date.now() / 1000), result: "passed", tokens: 0, session: null, steps: [{ kind: "check", ok: true, note: "Preview: nothing was run." }], log: "" }, ...a.runs],
      });
    case "automationPause":
      return change({ paused: p.paused === true });
    case "automationDismiss":
      return change({ question: null });
    case "automationRemove":
      rows = list.filter((x) => x !== a);
      return done({ removed: a.id });
  }
  return fail("Unknown action.");
}
