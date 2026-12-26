/**
 * File: claude-ui/tests/guards.test.ts
 * Purpose: Checks for the guard rails cards of Develop › Coordinator (plan SHP-1, SHP-14): holders, waiters and
 *          expiry are shown, a damaged table says so, budgets show what was used and what is left, only whole numbers
 *          extend them, and model text stays text.
 * Security: hostile notes and paths must not become markup (CWE-79).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { FolderLocks, TaskBudget } from "../src/bridge/guards-types";
import { BRIDGE_METHODS } from "../src/bridge/methods";
import { mockGuardsAct, mockGuardsGet } from "../src/bridge/mockGuards";
import { BudgetRow, BudgetsCard, PathLocksCard, minutesLeft, parseMore } from "../src/components/develop/DevelopGuards";

const NOW = 1_800_000_000_000;
const card = (locks: FolderLocks[]) =>
  renderToStaticMarkup(createElement(PathLocksCard, { locks, now: NOW, name: (id: string) => (id === "th_a" ? "Login form" : id), onUnlock: () => undefined }));

test("guards methods are bridge methods", () => {
  assert.ok(BRIDGE_METHODS.includes("guards.get") && BRIDGE_METHODS.includes("guards.act"));
});

test("the locks card shows holders, waiters and expiry", () => {
  const html = card([
    {
      folder: "/p",
      leases: [
        { id: "lk_1", path: "src/a.ts", holder: "th_a", note: "", since: NOW, until: NOW + 90_000 },
        { id: "lk_2", path: "", holder: "run_b", note: "<img src=x onerror=1>", since: NOW, until: NOW - 5 },
      ],
      waiters: [{ holder: "person", note: "", paths: ["src", ""], since: NOW, position: 1, why: "held by thread th_a" }],
    },
  ]);
  for (const s of ["src/a.ts", "Login form", "ends in 2 min", "ends in 1 min", "the whole folder", "waiting, place 1", "held by thread th_a", 'aria-label="Unlock src/a.ts"']) assert.ok(html.includes(s), s);
  assert.ok(!html.includes("<img"), "a note never becomes markup");
  assert.ok(!html.includes("No agent holds"));
});

test("an empty table says so and a damaged one shows the reason", () => {
  assert.ok(card([{ folder: "/p", leases: [], waiters: [] }]).includes("No agent holds a path right now."));
  const bad = card([{ folder: "/p", leases: [], waiters: [], error: "The lock table is damaged." }]);
  assert.ok(bad.includes("The lock table is damaged.") && !bad.includes("No agent holds"));
});

test("minutes left never shows zero or less", () => {
  assert.equal(minutesLeft(NOW + 60_001, NOW), 2);
  assert.equal(minutesLeft(NOW - 60_000, NOW), 1);
});

test("the preview unlocks a path once", () => {
  const f = mockGuardsGet().locks[0]!;
  const p = { folder: f.folder, lease: f.leases[0]!.id };
  assert.equal(mockGuardsAct("unlock", { ...p, folder: "/other" }).ok, false);
  assert.equal(mockGuardsAct("unlock", p).ok, true);
  assert.equal(mockGuardsAct("unlock", p).ok, false);
  const after = mockGuardsGet().locks[0]!;
  assert.deepEqual([after.leases[0]!.holder, after.waiters.length], [f.waiters[0]!.holder, 0], "the next in line has it");
});

const budget = (more: Partial<TaskBudget> = {}): TaskBudget => ({
  id: "bg_1",
  label: "week 1",
  projectId: null,
  state: "active",
  limits: { turns: 1200, tokens: 5000 },
  used: { turns: 1200, tokens: 900, estimated: 40, seconds: 12 },
  inFlight: 0,
  spenders: [
    { by: "nexus", turns: 2, tokens: 0 },
    { by: "th_a", turns: 3, tokens: 0 },
  ],
  stopped: "Budget bg_1 is used up: 1200 of 1200 turns.",
  created: NOW,
  updated: NOW,
  ...more,
});
const name = (id: string) => (id === "th_a" ? "Login form" : id);
const budgets = (list: TaskBudget[], error?: string) => renderToStaticMarkup(createElement(BudgetsCard, { budgets: list, error, name, onAct: () => undefined }));

test("a budget shows used and limit, who spent it, and the fitting buttons", () => {
  const html = budgets([budget()]);
  for (const s of ["1,200 of 1,200 turns", "900 of 5,000 tokens", "(40 estimated)", "used up", "Login form: 3", ">Pause<", ">Extend<"]) assert.ok(html.includes(s), s);
  assert.ok(!html.includes("seconds of model time") && !html.includes(">Resume budget<"));
  const paused = budgets([budget({ state: "paused", label: "<b>x</b>" })]);
  assert.ok(paused.includes(">Resume budget<") && !paused.includes(">Pause<") && !paused.includes("<b>x"));
  const closed = budgets([budget({ state: "closed" })]);
  assert.ok(!closed.includes(">Resume budget<") && !closed.includes(">Extend<"));
  assert.ok(budgets([]).includes("No budgets yet."));
  const bad = budgets([], "The budget ledger is damaged.");
  assert.ok(bad.includes("damaged") && !bad.includes("No budgets yet."));
});

test("extend offers only the limits the budget has", () => {
  const html = renderToStaticMarkup(createElement(BudgetRow, { budget: budget(), name, onAct: () => undefined, startOpen: true }));
  assert.ok(html.includes("Add turns") && html.includes("Add tokens") && !html.includes("Add seconds"));
});

test("only whole numbers from 1 extend a budget", () => {
  assert.deepEqual(parseMore({ turns: " 5 ", tokens: "" }), { turns: 5 });
  for (const bad of ["0", "-1", "1.5", "1e9", "0x10", "abc", "123456789012"]) assert.equal(parseMore({ turns: bad }), null, bad);
  assert.equal(parseMore({ turns: "5", tokens: "x" }), null, "one wrong field stops all");
  assert.equal(parseMore({}), null);
});

test("the preview pauses, resumes and extends", () => {
  const id = mockGuardsGet().budgets[0]!.id;
  const now = () => mockGuardsGet().budgets[0]!;
  assert.equal(mockGuardsAct("budgetPause", { id }).ok, true);
  assert.equal(now().state, "paused");
  assert.equal(mockGuardsAct("budgetResume", { id }).ok, true);
  assert.equal(now().state, "active");
  const before = now().limits.turns!;
  assert.equal(mockGuardsAct("budgetExtend", { id, more: { turns: 5 } }).ok, true);
  assert.equal(now().limits.turns, before + 5);
  assert.equal(mockGuardsAct("budgetExtend", { id, more: { seconds: 5 } }).ok, false);
  assert.equal(mockGuardsAct("budgetPause", { id: "bg_x" }).ok, false);
});
