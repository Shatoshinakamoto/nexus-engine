/**
 * File: claude-ui/tests/store-deferred.test.ts
 * Purpose: LC-64 (docs/research/latency-candidates.md): streamed reply text updates the store at once but tells
 *          the views at most once per frame. Checks that readers always see the latest state, that many deferred
 *          updates in one frame notify once, and that an ordinary update delivers a pending one immediately.
 * Inputs: none beyond the store itself.
 * Security: no input or output; guards against lost updates (a view never stuck on stale text) and against
 *           unbounded timers (one pending notification at most, CWE-400).
 */

import { test } from "node:test";
import assert from "node:assert/strict";
import { DEFERRED_NOTIFY_MS, getState, setState, setStateDeferred, subscribe } from "../src/lib/store.ts";

const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

test("deferred updates are readable at once and notify once per frame", async () => {
  let calls = 0;
  const off = subscribe(() => calls++);
  try {
    for (let i = 0; i < 10; i++) setStateDeferred({ toasts: [] });
    setStateDeferred({ sidebarCollapsed: true });
    assert.equal(getState().sidebarCollapsed, true, "state changes before the views are told");
    assert.equal(calls, 0, "no notification inside the frame");
    await wait(DEFERRED_NOTIFY_MS * 3);
    assert.equal(calls, 1, "one notification for the whole frame");
  } finally {
    off();
    setState({ sidebarCollapsed: false });
  }
});

test("an ordinary update delivers a pending deferred one immediately and only once", async () => {
  let calls = 0;
  const off = subscribe(() => calls++);
  try {
    setStateDeferred({ sidebarCollapsed: true });
    setState({ toasts: [] });
    assert.equal(calls, 1, "delivered with the ordinary update");
    await wait(DEFERRED_NOTIFY_MS * 3);
    assert.equal(calls, 1, "the cancelled timer does not notify again");
  } finally {
    off();
    setState({ sidebarCollapsed: false });
  }
});
