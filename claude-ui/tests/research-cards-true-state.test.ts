/**
 * File: claude-ui/tests/research-cards-true-state.test.ts
 * Purpose: VID-1: the three Research cards claim nothing the app did not read or apply.
 * Inputs: the cards rendered to static markup, and runtime-shaped answers. No shell, no network.
 * Security: guards against badges and controls that look applied when no code reads them (CWE-655, CWE-754).
 */
import assert from "node:assert/strict";
import test from "node:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { KvUmfsConsentCard } from "../src/components/KvUmfsConsentCard.tsx";
import { OpenLifeSafetyCard } from "../src/components/OpenLifeSafetyCard.tsx";
import { WaitDagPhysicsStudioCard } from "../src/components/WaitDagPhysicsStudioCard.tsx";
import { BridgeProvider } from "../src/lib/bridge-context.tsx";
import { createMockBridge } from "../src/bridge/mock.ts";
import { readWaitDagDispatch } from "../src/shared/waitDagPhysics.ts";

const controls = (html: string) => html.match(/<(select|input|button)\b[^>]*>/g) ?? [];

test("cards with nothing behind them: every control is disabled and says so", () => {
  for (const card of [KvUmfsConsentCard, OpenLifeSafetyCard]) {
    const html = renderToStaticMarkup(createElement(card));
    assert.ok(controls(html).length > 0);
    for (const c of controls(html)) assert.match(c, /\sdisabled=""/);
    assert.match(html, /Not built yet/);
    assert.doesNotMatch(html, /Active|Bypassed|Opted In|DISABLED_DEFAULT|CAPTCHA queue:|Quarantined tokens:|checked=""/);
  }
});

test("WaitDAG card: only Sync is usable, and no figure is shown before the runtime answers", () => {
  const bridge = createMockBridge();
  const html = renderToStaticMarkup(
    createElement(BridgeProvider, { bridge, children: createElement(WaitDagPhysicsStudioCard) }),
  );
  const enabled = controls(html).filter((c) => !/\sdisabled=""/.test(c));
  assert.equal(enabled.length, 1);
  assert.match(html, /No data yet/);
  assert.doesNotMatch(html, /rho|RAM floor|k-pool|40 models|20 models|Active timers|t-ci-build/);
});

test("WaitDAG answer is read from result.dispatch, and a missing value is never shown as zero", () => {
  const dispatch = { selected_subtask_id: "sub-docs", active_timer_ids: ["a", "b"], skipped_interrupting: 1 };
  assert.deepEqual(readWaitDagDispatch({ ok: true, result: { ok: true, dispatch } }), {
    activeTimers: 2,
    nextSubtaskId: "sub-docs",
    skippedInterrupting: 1,
  });
  // The shape the card used to read, and other wrong shapes.
  for (const bad of [{ ok: true, dispatch }, null, {}, { result: {} }, { result: { dispatch: {} } }]) {
    assert.equal(readWaitDagDispatch(bad), null);
  }
});
