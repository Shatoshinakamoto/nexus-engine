/**
 * File: claude-ui/src/bridge/mockGuards.ts
 * Purpose: In-memory path locks for the browser preview (plan SHP-1): one held file and one waiting thread. Unlock
 *          removes the lease, as the shell does after its dialog.
 * Security: demo data only; nothing leaves the page. The real rules live in claude-rust core/src/path_locks.rs.
 * Dependencies: bridge/guards-types.
 */

import type { FolderLocks, GuardsAction, GuardsActResult, GuardsFail, GuardsView } from "./guards-types";

let locks: FolderLocks[] | null = null;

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

const fail = (error: string): GuardsFail => ({ ok: false, error, code: "E_BAD_REQUEST" });

/** The demo's guards.get. */
export function mockGuardsGet(): GuardsView {
  locks ??= seed();
  return JSON.parse(JSON.stringify({ ok: true, locks })) as GuardsView;
}

/** The demo's guards.act (the window is always the person). */
export function mockGuardsAct(action: GuardsAction, p: Record<string, unknown>): GuardsActResult {
  locks ??= seed();
  if (action !== "unlock") return fail("Unknown action.");
  const f = locks.find((x) => x.folder === p.folder);
  const i = f?.leases.findIndex((l) => l.id === p.lease) ?? -1;
  if (!f || i < 0) return fail("That lock is already gone.");
  f.leases.splice(i, 1);
  return { ok: true };
}
