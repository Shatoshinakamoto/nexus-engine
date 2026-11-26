/**
 * File: claude-ui/tests/cogentic.test.ts
 * Purpose: Tests for the `CG-01` Cogentic-style proof-discovery kernel in the browser-preview
 *          bridge (src/bridge/mock.ts, mirroring crates/nexus-runtime/src/cogentic.rs): dual
 *          verdict consensus (a draft is accepted only when the individual verdict passes AND
 *          the cross-draft verdict accepts it), auditor promotion of isolated-verified fragments
 *          into a deduplicated ledger with content receipts, recorded exclusions, budget
 *          exhaustion, and fail-closed validation.
 * Dependencies: node:test; ../src/bridge/mock.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { createMockBridge } from "../src/bridge/mock.ts";

type CallResult = { ok: true; data: any } | { ok: false; error: string; code?: string };

/** Start the runtime service, then create a session with the given directions. */
async function makeSession(bridge: ReturnType<typeof createMockBridge>): Promise<string> {
  await bridge.services.start("runtime");
  const r = (await bridge.runtime.call("cogenticAct", {
    action: "create",
    session: {
      session_id: "proof-test-1",
      problem: { statement: "Show that the harness loops fairly.", max_rounds: 3, max_attempts_per_round: 2 },
      directions: [
        { id: "dir-main", claim: "The main claim holds" },
        { id: "dir-alt", claim: "A counterexample exists" },
      ],
    },
  })) as CallResult;
  assert.equal(r.ok, true);
  return "proof-test-1";
}

const attempt = (id: string, dir: string, fragments: string[] = []) => ({
  id,
  direction_id: dir,
  method: "algebraic",
  summary: "attempt summary",
  proof_ref: `workspace/${id}.md`,
  claimed_fragments: fragments.map((statement) => ({ statement })),
});

describe("cogentic session (CG-01)", () => {
  it("rejects bad input before creating anything", async () => {
    const bridge = createMockBridge();
    await bridge.services.start("runtime");
    const bad = (await bridge.runtime.call("cogenticAct", {
      action: "create",
      session: { session_id: "bad; rm -rf x", problem: { statement: "s" }, directions: [{ id: "d", claim: "c" }] },
    })) as CallResult;
    assert.equal(bad.ok, false, "hostile ids must be refused");

    const noDirs = (await bridge.runtime.call("cogenticAct", {
      action: "create",
      session: { session_id: "s2", problem: { statement: "s" }, directions: [] },
    })) as CallResult;
    assert.equal(noDirs.ok, false);
    assert.match(noDirs.error, /direction/);
  });

  it("plans rounds round-robin and refuses attempts before a plan", async () => {
    const bridge = createMockBridge();
    const sid = await makeSession(bridge);
    const early = (await bridge.runtime.call("cogenticAct", {
      action: "attempt",
      session_id: sid,
      attempt: attempt("a1", "dir-main"),
    })) as CallResult;
    assert.equal(early.ok, false, "attempts require a plan first");

    const plan = (await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid })) as CallResult;
    assert.ok(plan.ok);
    assert.equal(plan.data.round, 1);
    assert.equal(plan.data.slots.length, 2);
    assert.equal(plan.data.slots[0][1], "dir-main");
    assert.equal(plan.data.slots[1][1], "dir-alt");
    assert.equal(plan.data.briefings[0].direction_id, "dir-main");
  });

  it("accepts a draft only when BOTH verification stages pass", async () => {
    const bridge = createMockBridge();
    const sid = await makeSession(bridge);
    await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid });
    await bridge.runtime.call("cogenticAct", { action: "attempt", session_id: sid, attempt: attempt("a1", "dir-main") });

    // Individual passes, cross-draft rejects -> not accepted.
    const half = (await bridge.runtime.call("cogenticAct", {
      action: "verdicts",
      session_id: sid,
      individual: [{ attempt_id: "a1", individual_pass: true, objections: [], fragment_verdicts: [] }],
      cross: { accepted_attempt_ids: [], shared_blind_spots: [] },
    })) as CallResult;
    assert.ok(half.ok);
    assert.equal(half.data.accepted_attempt_id, null);

    await bridge.runtime.call("cogenticAct", { action: "advance", session_id: sid });
    await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid });
    await bridge.runtime.call("cogenticAct", { action: "attempt", session_id: sid, attempt: attempt("a2", "dir-main") });

    // Both pass -> accepted, session settles.
    const both = (await bridge.runtime.call("cogenticAct", {
      action: "verdicts",
      session_id: sid,
      individual: [{ attempt_id: "a2", individual_pass: true, objections: [], fragment_verdicts: [] }],
      cross: { accepted_attempt_ids: ["a2"], shared_blind_spots: [] },
    })) as CallResult;
    assert.ok(both.ok);
    assert.equal(both.data.accepted_attempt_id, "a2");

    const state = (await bridge.runtime.call("cogenticAct", { action: "inspect", session_id: sid })) as CallResult;
    assert.equal(state.data.status, "draft_accepted");
    const settled = (await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid })) as CallResult;
    assert.equal(settled.ok, false, "a settled session plans no further rounds");
  });

  it("promotes isolated-verified fragments to the ledger, deduplicated, with receipts and exclusions", async () => {
    const bridge = createMockBridge();
    const sid = await makeSession(bridge);
    await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid });
    await bridge.runtime.call("cogenticAct", {
      action: "attempt",
      session_id: sid,
      attempt: attempt("a1", "dir-main", ["Lemma A holds unconditionally", "Lemma B holds for n > 2"]),
    });
    await bridge.runtime.call("cogenticAct", {
      action: "verdicts",
      session_id: sid,
      individual: [
        {
          attempt_id: "a1",
          individual_pass: false,
          objections: [{ verifier: "v1", step: 3, text: "Step 3 is unjustified" }],
          fragment_verdicts: [
            { statement: "Lemma A holds unconditionally", accepted: true },
            { statement: "Lemma B holds for n > 2", accepted: false },
            { statement: "No bound below X survives", accepted: true, excludes: "all sublinear bounds" },
          ],
        },
      ],
      cross: { accepted_attempt_ids: [], shared_blind_spots: ["every draft cites the same unproved lemma"] },
    });
    const sum = (await bridge.runtime.call("cogenticAct", { action: "advance", session_id: sid })) as CallResult;
    assert.ok(sum.ok);
    assert.equal(sum.data.ledger_promoted, 1);
    assert.equal(sum.data.exclusions_recorded, 1);
    assert.equal(sum.data.accepted_attempt_id, null);

    const state = (await bridge.runtime.call("cogenticAct", { action: "inspect", session_id: sid })) as CallResult;
    assert.equal(state.data.ledger.length, 2);
    assert.ok(state.data.ledger.every((e: { receipt: string }) => e.receipt.startsWith("cgl_")));
    assert.ok(state.data.ledger.some((e: { kind: string; excludes?: string }) => e.kind === "Exclusion" && e.excludes === "all sublinear bounds"));
    assert.ok(state.data.advisor_notes.some((n: { kind: string }) => n.kind === "BlindSpot"));
    // The record names what failed and why (first objection wins).
    assert.equal(state.data.record[0].failed_on, "Step 3 is unjustified");

    // Same claim, different case/spacing -> deduplicated on the next round.
    await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid });
    await bridge.runtime.call("cogenticAct", {
      action: "attempt",
      session_id: sid,
      attempt: attempt("a2", "dir-alt", ["lemma   A holds UNCONDITIONALLY"]),
    });
    await bridge.runtime.call("cogenticAct", {
      action: "verdicts",
      session_id: sid,
      individual: [
        {
          attempt_id: "a2",
          individual_pass: false,
          objections: [{ verifier: "v1", step: 3, text: "Step 3 is unjustified" }],
          fragment_verdicts: [{ statement: "lemma   A holds UNCONDITIONALLY", accepted: true }],
        },
      ],
      cross: { accepted_attempt_ids: [], shared_blind_spots: [] },
    });
    const sum2 = (await bridge.runtime.call("cogenticAct", { action: "advance", session_id: sid })) as CallResult;
    assert.equal(sum2.data.ledger_promoted, 0, "duplicate claims must not be promoted twice");
    assert.ok(sum2.data.advisor_notes >= 1, "the recurring objection becomes a RepeatedMistake note");
  });

  it("stops honestly at the round budget and refuses unknown sessions", async () => {
    const bridge = createMockBridge();
    const sid = await makeSession(bridge);
    for (let i = 0; i < 3; i++) {
      await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid });
      await bridge.runtime.call("cogenticAct", { action: "attempt", session_id: sid, attempt: attempt(`a${i}`, "dir-main") });
      await bridge.runtime.call("cogenticAct", {
        action: "verdicts",
        session_id: sid,
        individual: [{ attempt_id: `a${i}`, individual_pass: false, objections: [], fragment_verdicts: [] }],
        cross: { accepted_attempt_ids: [], shared_blind_spots: [] },
      });
      const adv = (await bridge.runtime.call("cogenticAct", { action: "advance", session_id: sid })) as CallResult;
      assert.equal(adv.data.next_round_open, i < 2);
    }
    const state = (await bridge.runtime.call("cogenticAct", { action: "inspect", session_id: sid })) as CallResult;
    assert.equal(state.data.status, "budget_exhausted");
    const over = (await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid })) as CallResult;
    assert.equal(over.ok, false, "the budget is enforced");

    const ghost = (await bridge.runtime.call("cogenticAct", { action: "inspect", session_id: "nope" })) as CallResult;
    assert.equal(ghost.ok, false);
  });

  it("never allows an attempt id to be reused within an open session", async () => {
    const bridge = createMockBridge();
    const sid = await makeSession(bridge);
    await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid });
    await bridge.runtime.call("cogenticAct", { action: "attempt", session_id: sid, attempt: attempt("a1", "dir-main") });
    const dup = (await bridge.runtime.call("cogenticAct", {
      action: "attempt",
      session_id: sid,
      attempt: attempt("a1", "dir-main"),
    })) as CallResult;
    assert.equal(dup.ok, false, "pending attempt ids can never be reused");
    assert.match(dup.error, /duplicate attempt id/);
    await bridge.runtime.call("cogenticAct", {
      action: "verdicts",
      session_id: sid,
      individual: [{ attempt_id: "a1", individual_pass: false, objections: [], fragment_verdicts: [] }],
      cross: { accepted_attempt_ids: [], shared_blind_spots: [] },
    });
    await bridge.runtime.call("cogenticAct", { action: "advance", session_id: sid });
    await bridge.runtime.call("cogenticAct", { action: "plan", session_id: sid });
    const dup2 = (await bridge.runtime.call("cogenticAct", {
      action: "attempt",
      session_id: sid,
      attempt: attempt("a1", "dir-main"),
    })) as CallResult;
    assert.equal(dup2.ok, false, "recorded attempt ids can never be reused either");
    assert.match(dup2.error, /duplicate attempt id/);
  });
});
