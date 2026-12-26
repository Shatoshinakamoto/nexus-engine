/**
 * File: claude-ui/tests/guards.test.ts
 * Purpose: Checks for the guard rails cards of Develop › Coordinator (plan SHP-1): holders, waiters and expiry
 *          are shown, a damaged table says so, the unlock names the right folder and lock, and model text stays text.
 * Security: hostile notes and paths must not become markup (CWE-79).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import type { FolderLocks } from "../src/bridge/guards-types";
import { BRIDGE_METHODS } from "../src/bridge/methods";
import { mockGuardsAct, mockGuardsGet } from "../src/bridge/mockGuards";
import { PathLocksCard, minutesLeft } from "../src/components/develop/DevelopGuards";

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
  assert.equal(mockGuardsGet().locks[0]!.leases.length, 0);
});
