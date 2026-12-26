/**
 * File: claude-ui/src/bridge/mockTrees.ts
 * Purpose: The browser preview's answers for features that work on whole checkouts (SHP-2 checkpoints). Invented data in
 *          memory; no git runs. The real work is in claude-rust core/src/{checkpoints,trees_bridge}.rs.
 * Inputs: action, payload, whether a model asks. Outputs: a DevelopActResult, or null for an action of others.
 * Security: refuses a model like the shell does (NIST AC-6). No real folder names, no secrets.
 */
import type { Checkpoint, DevelopActResult } from "./develop-types";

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

/** Handles the checkpoint actions. */
export function mockTreesAct(action: string, p: Record<string, unknown>, model: boolean): DevelopActResult | null {
  if (!action.startsWith("checkpoint")) return null;
  if (model) return fail("Only the person can do that.");
  if (typeof p.workspaceId !== "string" || !p.workspaceId) return fail("That folder is not attached.");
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
