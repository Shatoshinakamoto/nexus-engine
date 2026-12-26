/**
 * File: claude-ui/src/bridge/mockGuards.ts
 * Purpose: In-memory path locks for the browser preview (plan SHP-1, SHP-14): one held file, one waiting thread and
 *          one budget. The actions change them as the shell does after its dialog.
 * Security: demo data only; nothing leaves the page. The real rules live in claude-rust core/src/path_locks.rs and
 *           task_budget.rs.
 * Dependencies: bridge/guards-types.
 */

import type { BudgetLimits, FolderLocks, GuardsAction, GuardsActResult, GuardsFail, GuardsView, TaskBudget } from "./guards-types";

let locks: FolderLocks[] | null = null;
let budgets: TaskBudget[] | null = null;

function seed(): FolderLocks[] {
  const now = Date.now();
  return [
    {
      folder: "/home/you/demo",
      leases: [{ id: "lk_00000000000000a1", path: "src/app.ts", holder: "th_0000000000000001", note: "work: login form", since: now - 120_000, until: now + 780_000 }],
      waiters: [{ holder: "th_0000000000000002", note: "", paths: ["src"], since: now - 60_000, position: 1, why: "src/app.ts is held by thread th_0000000000000001" }],
    },
  ];
}

function seedBudgets(): TaskBudget[] {
  const now = Date.now();
  return [
    {
      id: "bg_00000000000000b1",
      label: "nexus in demo",
      projectId: null,
      state: "active",
      limits: { turns: 40, tokens: 200_000 },
      used: { turns: 28, tokens: 91_300, estimated: 0, seconds: 412 },
      inFlight: 1,
      spenders: [
        { by: "nexus", turns: 20, tokens: 70_000 },
        { by: "th_0000000000000001", turns: 8, tokens: 21_300 },
      ],
      stopped: null,
      created: now - 3_600_000,
      updated: now - 5_000,
    },
  ];
}

const fail = (error: string): GuardsFail => ({ ok: false, error, code: "E_BAD_REQUEST" });

/** The demo's guards.get. */
export function mockGuardsGet(): GuardsView {
  locks ??= seed();
  budgets ??= seedBudgets();
  return JSON.parse(JSON.stringify({ ok: true, locks, budgets })) as GuardsView;
}

/** The demo's guards.act (the window is always the person). */
export function mockGuardsAct(action: GuardsAction, p: Record<string, unknown>): GuardsActResult {
  locks ??= seed();
  if (action !== "unlock") {
    const b = (budgets ??= seedBudgets()).find((x) => x.id === p.id);
    if (!b) return fail("There is no such budget in this NEXUS data folder.");
    if (action === "budgetPause") b.state = "paused";
    else if (action === "budgetResume") b.state = "active";
    else {
      const more = (p.more ?? {}) as BudgetLimits;
      const keys = (["turns", "tokens", "seconds"] as const).filter((k) => more[k] !== undefined);
      if (!keys.length || keys.some((k) => b.limits[k] === undefined)) return fail("This budget has no such limit.");
      for (const k of keys) b.limits[k] = (b.limits[k] ?? 0) + (more[k] ?? 0);
    }
    return { ok: true };
  }
  const f = locks.find((x) => x.folder === p.folder);
  const i = f?.leases.findIndex((l) => l.id === p.lease) ?? -1;
  if (!f || i < 0) return fail("That lock is already gone.");
  f.leases.splice(i, 1);
  // The next in line gets its turn, as in the shell.
  const next = f.leases.length ? undefined : f.waiters.shift();
  const now = Date.now();
  next?.paths.forEach((path, n) => f.leases.push({ id: `lk_${String(n).padStart(16, "0")}`, path, holder: next.holder, note: next.note, since: now, until: now + 900_000 }));
  return { ok: true };
}
