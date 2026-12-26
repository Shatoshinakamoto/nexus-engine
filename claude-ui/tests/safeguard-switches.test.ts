/**
 * File: claude-ui/tests/safeguard-switches.test.ts
 * Purpose: Tests that Runtime › Safeguards never shows a stored rule as a working protection: the badge and the
 *          sentences (src/lib/safeguardSwitches.ts), the texts of the preview data, and the preview's Strict Offline
 *          Mode, which must behave like the runtime's (crates/nexus-runtime/tests/strict_offline_switch.rs).
 * Inputs: the lib functions, src/bridge/fixtures/runtime.json, the browser-preview bridge. No network, no files.
 * Outputs: pass or fail; no side effects.
 * Trust boundary: none crossed; the values stand in for answers of the runtime, which the page does not trust.
 * Security controls: CWE-1059 (a control without an effect is labelled), CWE-636 (an unknown value never reads as
 *          protection), CWE-693 and NIST SC-7 (Offline Mode cannot be switched off while the strict switch is on).
 * Dependencies: node:test; ../src/lib/safeguardSwitches; ../src/bridge/mock.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { createMockBridge } from "../src/bridge/mock";
import { enforcementBadge, enforcementOf, safeguardSummary, STRICT_OFFLINE_SWITCH, switchedMessage } from "../src/lib/safeguardSwitches";

interface Entry {
  id: string;
  enabled: boolean;
  configurable: boolean;
  summary: string;
  enforcement?: string;
}

/** A preview bridge whose runtime is running, as the page needs it. */
async function startedBridge(): Promise<ReturnType<typeof createMockBridge>> {
  const bridge = createMockBridge();
  assert.equal((await bridge.services.start("runtime")).state, "running");
  return bridge;
}

/** Whether the preview's runtime says that Offline Mode is on. */
async function offline(bridge: ReturnType<typeof createMockBridge>): Promise<boolean> {
  const r = await bridge.runtime.call<{ offline_mode: boolean }>("offlineGet");
  assert.ok(r.ok);
  return r.ok && r.data.offline_mode;
}

describe("what the page says about a switch", () => {
  it("marks every switch that is not a working protection", () => {
    assert.equal(enforcementBadge({ enforcement: "recorded_only" }), "Recorded only");
    assert.equal(enforcementBadge({ enforcement: "enforced" }), null);
    assert.equal(enforcementBadge({ enforcement: "built_in" }), null);
    // SECURITY: a missing or unknown value must never read as protection (CWE-636).
    for (const enforcement of [undefined, null, true, 1, "", "ENFORCED", "active"]) {
      assert.equal(enforcementOf({ enforcement }), "not_stated");
      assert.equal(enforcementBadge({ enforcement }), "Effect not stated");
    }
  });

  it("counts only the switches that the runtime acts on as on", () => {
    assert.equal(
      safeguardSummary([
        { enabled: true, enforcement: "enforced" },
        { enabled: false, enforcement: "enforced" },
        { enabled: true, enforcement: "recorded_only" },
        { enabled: true, enforcement: "recorded_only" },
        { enabled: true, enforcement: "built_in" },
      ]),
      "1 of 2 switches that the runtime acts on are on. 2 rules are recorded only and block nothing by themselves.",
    );
    assert.equal(safeguardSummary([{ enabled: true, enforcement: "recorded_only" }]), "1 rule is recorded only and blocks nothing by itself.");
    assert.equal(safeguardSummary([{ enabled: true }]), "This runtime does not say whether it acts on 1 switch; update it to see.");
    assert.equal(safeguardSummary([]), "");
  });

  it("does not say that a recorded rule was turned on", () => {
    assert.equal(switchedMessage("Rule", true, { enforcement: "recorded_only" }), "Rule: saved as on. The runtime only records this rule.");
    assert.equal(switchedMessage("Drive", false, { enforcement: "enforced" }), "Drive turned off");
  });
});

describe("the preview's safeguards", () => {
  it("state for each entry what the runtime does with it", async () => {
    const bridge = await startedBridge();
    const r = await bridge.runtime.call<{ safeguards: Entry[] }>("safeguardsGet");
    assert.ok(r.ok);
    if (!r.ok) return;
    for (const s of r.data.safeguards) {
      assert.notEqual(enforcementOf(s), "not_stated", s.id);
      assert.equal(s.summary.startsWith("Recorded only:"), s.enforcement === "recorded_only", s.id);
      assert.equal(s.configurable, s.enforcement !== "built_in", s.id);
    }
  });

  it("keep Offline Mode on while Strict Offline Mode is on", async () => {
    const bridge = await startedBridge();
    assert.ok((await bridge.runtime.call("offlineSet", { offline_mode: false })).ok);
    assert.equal(await offline(bridge), false);

    assert.ok((await bridge.runtime.call("safeguardsToggle", { id: STRICT_OFFLINE_SWITCH, enabled: true })).ok);
    assert.equal(await offline(bridge), true, "the switch acts at once");
    const refused = await bridge.runtime.call("offlineSet", { offline_mode: false });
    assert.equal(refused.ok, false);
    if (!refused.ok) {
      assert.equal(refused.status, 409);
      assert.match(refused.error, /Strict Offline Mode is on/);
    }
    assert.equal(await offline(bridge), true);

    // Switching the strict switch off opens nothing by itself.
    assert.ok((await bridge.runtime.call("safeguardsToggle", { id: STRICT_OFFLINE_SWITCH, enabled: false })).ok);
    assert.equal(await offline(bridge), true);
    assert.ok((await bridge.runtime.call("offlineSet", { offline_mode: false })).ok);
    assert.equal(await offline(bridge), false);
  });

  it("switch Offline Mode on with the strict profile", async () => {
    const bridge = await startedBridge();
    await bridge.runtime.call("offlineSet", { offline_mode: false });
    assert.ok((await bridge.runtime.call("safeguardsProfile", { profile_id: "strict_airgap" })).ok);
    assert.equal(await offline(bridge), true);
    assert.equal((await bridge.runtime.call("offlineSet", { offline_mode: false })).ok, false);
  });

  it("answer a question about a recorded rule and say that the runtime does not enforce it", async () => {
    const bridge = await startedBridge();
    const ask = (extra: Record<string, unknown>) =>
      bridge.runtime.call<{ status: string; permitted: boolean; explanation: string; audit_receipt: string }>("safeguardsEvaluate", {
        action_summary: "Delete an old build folder",
        ...extra,
      });
    const plain = await ask({ safeguard_id: "destructive_fs_and_infra" });
    assert.ok(plain.ok);
    if (plain.ok) {
      assert.equal(plain.data.status, "requires_confirmation");
      assert.equal(plain.data.permitted, false);
      assert.match(plain.data.explanation, /the runtime does not enforce it\.$/);
      assert.match(plain.data.audit_receipt, /^nxguard_/);
    }
    const confirmed = await ask({ safeguard_id: "destructive_fs_and_infra", confirmed: true });
    assert.ok(confirmed.ok && confirmed.data.status === "allowed_with_audit");
    assert.equal((await ask({ safeguard_id: "no_such_rule" })).ok, false);
  });
});
