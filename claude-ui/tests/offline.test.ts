/**
 * File: claude-ui/tests/offline.test.ts
 * Purpose: Tests for the `DR-28` Offline Mode guarantees in the browser-preview bridge
 *          (src/bridge/mock.ts, which mirrors what the shells and the runtime enforce in a
 *          real build): the outbound bridge calls (`models.pull`, `catalog.search`,
 *          `updates.check`) refuse while Offline Mode is on, each refusal is audited and
 *          counted as a blocked outbound attempt, and turning Offline Mode off lets them
 *          through again. Also pins the offline default (`offline_mode: true`).
 * Dependencies: node:test; ../src/bridge/mock.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { createMockBridge } from "../src/bridge/mock.ts";

/** The runtime answers its calls only while the service is running, as in the app. */
async function startRuntime(bridge: ReturnType<typeof createMockBridge>): Promise<void> {
  const svc = await bridge.services.start("runtime");
  assert.equal(svc.state, "running");
}

describe("offline mode (DR-28)", () => {
  it("defaults to offline, like the runtime's /v1/nexus/offline default", async () => {
    const bridge = createMockBridge();
    await startRuntime(bridge);
    const r = await bridge.runtime.call<{ offline_mode: boolean; blocked_outbound_attempts: number }>("offlineGet");
    assert.equal(r.ok, true);
    if (r.ok) {
      assert.equal(r.data.offline_mode, true);
      assert.equal(r.data.allow_lan_p2p, false);
      assert.equal(r.data.blocked_outbound_attempts, 0);
    }
  });

  it("refuses catalog search, pulls and update checks while offline, and audits each refusal", async () => {
    const bridge = createMockBridge();
    await startRuntime(bridge);
    const search = await bridge.catalog.search("huggingface", "llama");
    assert.equal(search.ok, false);
    assert.match(search.error ?? "", /Offline Mode is on/);

    const pull = await bridge.models.pull("llama3.2:latest");
    assert.equal(pull.ok, false);
    assert.match(pull.error ?? "", /Offline Mode is on/);

    const update = await bridge.updates.check();
    assert.equal(update.ok, false);
    assert.match(update.error, /Offline Mode is on/);

    const after = await bridge.runtime.call<{ blocked_outbound_attempts: number }>("offlineGet");
    assert.ok(after.ok);
    if (after.ok) assert.equal(after.data.blocked_outbound_attempts, 3, "each refused outbound call counts once");
  });

  it("lets the same calls through again after Offline Mode is turned off", async () => {
    const bridge = createMockBridge();
    await startRuntime(bridge);
    const set = await bridge.runtime.call<{ offline_mode: boolean }>("offlineSet", { offline_mode: false, allow_lan_p2p: false });
    assert.ok(set.ok);
    if (set.ok) assert.equal(set.data.offline_mode, false);

    const search = await bridge.catalog.search("huggingface", "llama");
    assert.equal(search.ok, true);
    assert.ok(search.items.length > 0);

    // The update check passes the offline gate; the privacy switch (off by default) still applies on its own,
    // so turn it on to see the feed answer.
    const cfg = await bridge.config.get();
    await bridge.config.set({ ...cfg, privacy: { ...cfg.privacy, allowUpdateChecks: true } });
    const update = await bridge.updates.check();
    assert.equal(update.ok, true);
  });

  it("re-enabling offline mode blocks the calls again", async () => {
    const bridge = createMockBridge();
    await startRuntime(bridge);
    await bridge.runtime.call("offlineSet", { offline_mode: false, allow_lan_p2p: false });
    await bridge.runtime.call("offlineSet", { offline_mode: true, allow_lan_p2p: false });
    const pull = await bridge.models.pull("llama3.2:latest");
    assert.equal(pull.ok, false);
    assert.match(pull.error ?? "", /Offline Mode is on/);
  });
});
