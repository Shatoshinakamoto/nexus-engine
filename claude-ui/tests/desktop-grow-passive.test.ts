/**
 * File: claude-ui/tests/desktop-grow-passive.test.ts
 * Purpose: Tests for the desktop parity additions of 2026-11-30 (owner: every model capability in the desktop app):
 *          the Grow plan builder (lib/growPlan.ts), the runtime memory budget argument (lib/runtimeLoad.ts), the
 *          reasons why passive training waits (lib/passiveTraining.ts) and the growScan / growStart / passive* bridge
 *          actions.
 * Security: malicious inputs (relative and traversing paths, out-of-range numbers, exponents, extra keys) must be
 *           refused or dropped (CWE-20, CWE-22, CWE-915); starting a grow and toggling passive training must be
 *           sensitive (natively confirmed + audited) actions.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { depthLayers, depthUpscale, growPlan, growProblem, type GrowForm } from "../src/lib/growPlan";
import { powerText, waitingText } from "../src/lib/passiveTraining";
import { parseRamBudget, ramBudgetFromArgs, withRamBudget } from "../src/lib/runtimeLoad";
import { RUNTIME_ENDPOINTS, resolveEndpoint } from "../src/shared/endpoints.ts";
import { RUNTIME_ACTIONS, SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types.ts";

const M = "/models/qwen.gguf";
const base = (over: Partial<GrowForm>): GrowForm => ({ method: "depth", base: M, segments: [], sources: [], experts: [], expertsPerToken: 2, name: "", ...over });

test("depth up-scaling stacks the first and last N layers", () => {
  assert.deepEqual(depthUpscale(M, 24, 18), [
    { model: M, from: 0, to: 18 },
    { model: M, from: 6, to: 24 },
  ]);
  assert.equal(depthLayers(depthUpscale(M, 24, 18)), 36);
  assert.deepEqual(depthUpscale(M, 24, 24), []);
  assert.deepEqual(depthUpscale(M, 24, 0), []);
  assert.deepEqual(depthUpscale(M, 1.5, 1), []);
});

test("growProblem accepts valid plans of each method and the plan carries only that method's fields", () => {
  const depth = base({ segments: depthUpscale(M, 24, 18) });
  assert.equal(growProblem(depth), null);
  assert.deepEqual(growPlan(depth), { method: "depth", base: M, segments: depthUpscale(M, 24, 18) });
  const widen = base({ method: "widen", sources: [{ model: M, weight: 1 }, { model: "/models/b.gguf", weight: 0.5 }], segments: [{ model: M, from: 0, to: 1 }] });
  assert.equal(growProblem(widen), null);
  assert.deepEqual(Object.keys(growPlan(widen)).sort(), ["base", "ffn_sources", "method"]);
  const moe = base({ method: "moe", experts: [M, M, "/models/b.gguf"], expertsPerToken: 2 });
  assert.equal(growProblem(moe), null);
  assert.deepEqual(growPlan(moe), { method: "moe", base: M, experts: [M, M, "/models/b.gguf"], experts_per_token: 2 });
  // Windows paths are absolute too.
  assert.equal(growProblem(base({ base: "A:\\models\\q.gguf", segments: [{ model: "A:\\models\\q.gguf", from: 0, to: 2 }] })), null);
});

test("growProblem refuses bad plans before the confirmation dialog", () => {
  const bad: Partial<GrowForm>[] = [
    { base: "qwen.gguf", segments: [{ model: M, from: 0, to: 1 }] }, // relative base
    { base: "/models/../etc/x.gguf", segments: [{ model: M, from: 0, to: 1 }] }, // traversal
    { segments: [] },
    { segments: [{ model: M, from: 3, to: 3 }] },
    { segments: [{ model: M, from: -1, to: 2 }] },
    { segments: [{ model: "../m.gguf", from: 0, to: 2 }] },
    { segments: [{ model: M, from: 0, to: 1025 }] },
    { method: "widen", sources: [{ model: M, weight: 1 }] },
    { method: "widen", sources: [{ model: M, weight: 1 }, { model: M, weight: 5 }] },
    { method: "widen", sources: [{ model: M, weight: 1 }, { model: M, weight: Number.NaN }] },
    { method: "moe", experts: [M] },
    { method: "moe", experts: [M, M], expertsPerToken: 3 },
    { method: "moe", experts: [M, M], expertsPerToken: 0 },
    { method: "moe", experts: Array.from({ length: 257 }, () => M) },
    { segments: [{ model: M, from: 0, to: 1 }], name: "bad\nname" },
  ];
  for (const b of bad) assert.notEqual(growProblem(base(b)), null, JSON.stringify(b));
});

test("the runtime memory budget is one extra argument, rewritten in place", () => {
  assert.equal(ramBudgetFromArgs([]), null);
  assert.equal(ramBudgetFromArgs(["--ram-budget-mb", "8192"]), 8192);
  assert.equal(ramBudgetFromArgs(["--x", "--ram-budget-mb=4096"]), 4096);
  assert.equal(ramBudgetFromArgs(["--ram-budget-mb", "1e9"]), null);
  assert.deepEqual(withRamBudget(["--x", "--ram-budget-mb", "1", "--y", "--ram-budget-mb=2"], 8192), ["--x", "--y", "--ram-budget-mb", "8192"]);
  assert.deepEqual(withRamBudget(["--ram-budget-mb", "8192", "--y"], null), ["--y"]);
  assert.deepEqual(parseRamBudget(""), { ok: true, value: null });
  assert.deepEqual(parseRamBudget(" 8192 "), { ok: true, value: 8192 });
  for (const b of ["1e4", "-1", "0x10", "8,192", "12", "99999999999", "8192.5"]) assert.equal(parseRamBudget(b).ok, false, b);
});

test("the passive card says why a model that is on does not start, and never shows an unknown code", () => {
  for (const c of ["busy", "not_idle", "on_battery", "power_unknown", "daily_budget_spent", "generation_limit"]) {
    assert.match(waitingText(true, c) ?? "", /^(Waiting|Does not start): .+\.$/, c);
  }
  // Unknown power must name the setting that allows it.
  assert.match(waitingText(true, "power_unknown") ?? "", /require_ac_power to false in passive-training\.json/);
  // Nothing to say: the model is off, may start, or the runtime is older and sends no reason.
  assert.equal(waitingText(false, "model_disabled"), null);
  assert.equal(waitingText(true, null), null);
  assert.equal(waitingText(true, undefined), null);
  // A code that is not known is not echoed (CWE-20).
  for (const c of ["<b>x</b>", "constructor", 7, {}]) assert.equal(waitingText(true, c), "Does not start now.");
  assert.deepEqual([true, false, null, undefined].map(powerText), [null, "on battery", "power state unknown", null]);
});

test("grow and passive actions forward only documented keys; the changing ones are sensitive", () => {
  for (const a of ["growScan", "growStart", "passiveGet", "passiveSet", "passiveRuns"]) assert.ok((RUNTIME_ACTIONS as readonly string[]).includes(a), a);
  const scan = resolveEndpoint(RUNTIME_ENDPOINTS, "growScan", { paths: ["/m"], target_b: 600, ollama: true, lmstudio: false, models_dir: "/etc" });
  assert.deepEqual(scan, { method: "POST", path: "/v1/nexus/grow/scan", body: { paths: ["/m"], target_b: 600, ollama: true, lmstudio: false } });
  const start = resolveEndpoint(RUNTIME_ENDPOINTS, "growStart", { plan: { method: "depth" }, output_name: "g", max_output_gib: 8, publish: true, confirmed: true, out: "/etc/x" });
  assert.equal(start.path, "/v1/nexus/jobs/grow");
  assert.deepEqual(Object.keys(start.body as object).sort(), ["confirmed", "max_output_gib", "output_name", "plan", "publish"]);
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "passiveGet", null), { method: "GET", path: "/v1/nexus/training/passive" });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "passiveSet", { id: "m1", enabled: true, base: "/x" }), { method: "POST", path: "/v1/nexus/training/passive", body: { id: "m1", enabled: true } });
  assert.deepEqual(resolveEndpoint(RUNTIME_ENDPOINTS, "passiveRuns", null), { method: "GET", path: "/v1/nexus/training/runs" });
  const sensitive = SENSITIVE_RUNTIME_ACTIONS as readonly string[];
  assert.ok(sensitive.includes("growStart") && sensitive.includes("passiveSet"));
  assert.ok(!sensitive.includes("growScan") && !sensitive.includes("passiveGet") && !sensitive.includes("passiveRuns"));
});

// RCR-13: "Chats served at once" is stored as `--max-sessions N` in the runtime's extra arguments.
test("max-sessions argument round-trips and refuses bad values", async () => {
  const { maxSessionsFromArgs, parseMaxSessions, withMaxSessions } = await import("../src/lib/runtimeLoad");
  assert.equal(maxSessionsFromArgs([]), null);
  assert.equal(maxSessionsFromArgs(["--max-sessions", "8"]), 8);
  assert.equal(maxSessionsFromArgs(["--max-sessions=12"]), 12);
  assert.equal(maxSessionsFromArgs(["--max-sessions", "0"]), null);
  assert.equal(maxSessionsFromArgs(["--max-sessions", "65"]), null);
  assert.equal(maxSessionsFromArgs(["--max-sessions"]), null);
  for (const bad of ["0", "65", "-1", "1e1", "0x8", "8.5", " 8 9", "999"]) assert.equal(parseMaxSessions(bad).ok, false, bad);
  assert.deepEqual(parseMaxSessions(""), { ok: true, value: null });
  assert.deepEqual(parseMaxSessions(" 64 "), { ok: true, value: 64 });
  const args = ["--ram-budget-mb", "4096", "--max-sessions=4", "--x"];
  assert.deepEqual(withMaxSessions(args, 8), ["--ram-budget-mb", "4096", "--x", "--max-sessions", "8"]);
  assert.deepEqual(withMaxSessions(["--max-sessions", "8", "--x"], null), ["--x"]);
});
