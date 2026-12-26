/**
 * File: claude-ui/tests/share-keep.test.ts
 * Purpose: tests of "Keep available" and "Space for sharing" (community sharing hub plan rows CSH-51 and CSH-52): the
 *          strict reading of answers, the sentences, what the bridge passes on, the views and the demo.
 * Security: hostile answers (CWE-20), mass assignment (CWE-915), consent for the public promise (CWE-862), escaped text
 *           (CWE-79). NIST SA-11.
 * Inputs/outputs: made-up answers; no network, no files.
 * Dependencies: node:test, react-dom/server (dev), the modules under test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_LORA_CID, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";
import { SENSITIVE_RUNTIME_ACTIONS } from "../src/bridge/types";
import { gb, keepersText, keepRefusal, keptState, neededText, parseKeep, parseKeepers, parseNeeded, spaceOf } from "../src/lib/shareKeep";
import { RUNTIME_ENDPOINTS } from "../src/shared/endpoints";

type Row = Record<string, unknown>;
const DAY = 86_400;
const UNTIL = 1_800_000_000;
const kept = (over: Row = {}): Row => ({ cid: DEMO_LORA_CID, since: UNTIL - DAY, until: UNTIL, announced: true, held: true, title: "x", ...over });
const state = (over: Row = {}): Row => ({ ok: true, running: true, items: [kept()], used_bytes: 1_500_000_000, cap_gb: 20, ...over });

describe("reading the answers", () => {
  it("takes the runtime's shape and drops what is not one", () => {
    const s = parseKeep(state())!;
    assert.deepEqual(s, { running: true, items: [{ cid: DEMO_LORA_CID, until: "2027-01-15", announced: true, held: true, auto: false }], usedBytes: 1_500_000_000, capGb: 20, help: false, notTold: null });
    for (const bad of [null, [], {}, state({ ok: "true" }), state({ items: {} }), state({ cap_gb: 0 }), state({ cap_gb: "20" })]) assert.equal(parseKeep(bad), null);
    const rows = [kept({ cid: "../x" }), kept({ until: -1 }), kept({ until: 1e300 }), null, "x", kept({ held: "yes", announced: 1 })];
    assert.deepEqual(parseKeep(state({ items: rows }))!.items, [{ cid: DEMO_LORA_CID, until: "2027-01-15", announced: false, held: null, auto: false }]);
    assert.equal(parseKeep(state({ items: Array(600).fill(kept()) }))!.items.length, 500);
  });

  it("items in need: rows without an address, a title or a number are left out", () => {
    const row = (over: Row = {}): Row => ({ cid: DEMO_LORA_CID, title: "SQL adapter", version: "1.0.0", bytes: 5, providers: 1, covered_until: UNTIL, ...over });
    const good = { cid: DEMO_LORA_CID, title: "SQL adapter", version: "1.0.0", bytes: 5, providers: 1, until: "2027-01-15" };
    assert.deepEqual(parseNeeded({ ok: true, items: [row(), row({ cid: "../x" }), row({ title: "", name: null }), row({ providers: "0" }), 7] }), [good]);
    for (const bad of [null, {}, { ok: true }, { ok: false, items: [] }]) assert.equal(parseNeeded(bad), null);
    assert.equal(neededText(good), "1 key keeps it, the longest until 2027-01-15. It takes less than 0.1 GB.");
    assert.equal(neededText({ ...good, providers: 0, until: null, bytes: null }), "Nobody keeps it.");
    assert.equal(parseKeep(state({ help: "true" }))!.help, false);
    assert.equal(parseKeep(state({ help: true, items: [kept({ auto: true })] }))!.items[0].auto, true);
  });

  it("counts of another item or without a number are no answer", () => {
    const k = { ok: true, cid: DEMO_LORA_CID, providers: 2, publisher_online: true, covered_until: UNTIL };
    assert.deepEqual(parseKeepers(k, DEMO_LORA_CID), { providers: 2, publisherOnline: true, until: "2027-01-15" });
    assert.equal(parseKeepers(k, DEMO_SHARE_CID), null);
    assert.equal(parseKeepers({ ...k, providers: "2" }, DEMO_LORA_CID), null);
  });
});

describe("the sentences", () => {
  it("say what is true now", () => {
    const [k] = parseKeep(state())!.items;
    assert.match(keptState(undefined, true), /not promised/);
    assert.match(keptState(k, true), /until 2027-01-15\. Your hub knows it\.$/);
    assert.match(keptState(k, false), /swarm is off, so nobody can get it/);
    assert.match(keptState({ ...k, held: false }, true), /data is missing/);
    assert.match(keepersText({ providers: 0, publisherOnline: false, until: null }), /^Nobody has told your hub/);
    assert.equal(keepersText({ providers: 1, publisherOnline: true, until: "2027-01-15" }), "1 key has promised to keep this item, the longest until 2027-01-15. Its publisher is one of them.");
    assert.deepEqual([gb(0), gb(5), gb(1_500_000_000)], ["0.0 GB", "less than 0.1 GB", "1.5 GB"]);
  });

  it("refuse a wrong space before it is sent", () => {
    assert.deepEqual(["1", " 2000 ", "0", "2001", "1.5", "-1", "1e3", "", "99999"].map(spaceOf), [1, 2000, null, null, null, null, null, null, null]);
  });

  it("explain refusals without internals", () => {
    assert.match(keepRefusal("not_here (this version of the service may not have that feature)"), /not on this computer/);
    assert.match(keepRefusal("licence_pointer_only:licence_unknown"), /licence/);
    assert.match(keepRefusal("hub_refused:404:not_found"), /does not collect promises/);
    assert.match(keepRefusal("hub_refused:409:conflict"), /newer promise/);
    assert.match(keepRefusal("withdrawn"), /withdrawn/);
    assert.doesNotMatch(keepRefusal("constructor"), /function/);
    for (const c of ["store_full", "sharing_off", "keep_unreadable", "disk_floor", "no hub is set"]) assert.doesNotMatch(keepRefusal(c), new RegExp(`^${c}$`));
  });
});

describe("the bridge", () => {
  it("passes only the named keys, and only the promise needs a yes", () => {
    const at = (p: string) => `/v1/nexus/swarm/share/${p}`;
    const all = { cid: "c", days: 14, announce: true, cap_gb: 5, on: true, root: "r" };
    const call = (a: string) => (RUNTIME_ENDPOINTS as unknown as Record<string, (b: unknown) => unknown>)[a](all);
    assert.deepEqual(call("shareKeeps"), { method: "GET", path: at("keep") });
    assert.deepEqual(call("shareKeep"), { method: "POST", path: at("keep"), body: { cid: "c", days: 14, announce: true } });
    assert.deepEqual(call("shareKeepStop"), { method: "POST", path: at("keep/stop"), body: { cid: "c" } });
    assert.deepEqual(call("shareKeepers"), { method: "POST", path: at("keepers"), body: { cid: "c" } });
    assert.deepEqual(call("shareSpace"), { method: "POST", path: at("space"), body: { cap_gb: 5 } });
    assert.deepEqual(call("shareNeeded"), { method: "POST", path: at("needed"), body: {} });
    assert.deepEqual(call("shareHelp"), { method: "POST", path: at("keep/help"), body: { on: true } });
    const names = ["shareNeeded", "shareHelp", "shareKeeps", "shareKeep", "shareKeepStop", "shareKeepers", "shareSpace"];
    assert.deepEqual(names.filter((a) => (SENSITIVE_RUNTIME_ACTIONS as readonly string[]).includes(a)), ["shareHelp", "shareKeep"]);
  });

  it("starts closed and names its item", async () => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement: el } = await import("react");
    const { ShareKeep } = await import("../src/components/ShareKeep");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const h = renderToStaticMarkup(el(BridgeProvider, { bridge: createMockBridge(), children: el(ShareKeep, { cid: DEMO_LORA_CID, title: "<b>x" }) }));
    assert.match(h, /aria-expanded="false" aria-label="Keep available: &lt;b&gt;x"/);
  });
});

describe("the demo", () => {
  it("keeps, counts, limits and stops", async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    const data = async (a: string, body?: Row): Promise<unknown> => {
      const r = await b.runtime.call<unknown>(a as never, body);
      return r.ok ? r.data : String(r.error);
    };
    assert.equal(await data("shareNeeded"), "no hub is set");
    const ask = { cid: DEMO_LORA_CID, days: 14, announce: true };
    assert.equal(parseKeep(await data("shareKeep", ask))!.notTold, "no hub is set");
    await data("shareHubSettings", { url: "https://hub.example.org" });
    const s = parseKeep(await data("shareKeep", ask))!;
    assert.deepEqual([s.items.length, s.items[0].announced, s.notTold], [1, true, null]);
    const needed = parseNeeded(await data("shareNeeded"))!;
    assert.ok(needed.length > 0 && needed.every((n) => n.cid !== DEMO_LORA_CID));
    assert.equal(parseKeep(await data("shareHelp", { on: true }))!.help, true);
    assert.equal(parseKeepers(await data("shareKeepers", { cid: DEMO_LORA_CID }), DEMO_LORA_CID)!.providers, 3);
    assert.match(String(await data("shareKeep", { ...ask, days: 31 })), /^bad_days/);
    assert.match(String(await data("shareSpace", { cap_gb: 0 })), /^bad_cap/);
    assert.equal(parseKeep(await data("shareSpace", { cap_gb: 7 }))!.capGb, 7);
    assert.deepEqual(parseKeep(await data("shareKeepStop", { cid: DEMO_LORA_CID }))!.items, []);
    assert.match(String(await data("shareKeepStop", { cid: DEMO_LORA_CID })), /^not_kept/);
  });
});
