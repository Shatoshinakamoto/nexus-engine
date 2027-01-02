/**
 * File: claude-ui/tests/share-collection.test.ts
 * Purpose: tests of community collections (community sharing hub plan row CSH-53): reading "What is in it", the
 *          sentences, the publish form for a list of items, the view and the demo.
 * Security: hostile answers and lines (CWE-20), nothing is left out silently (CWE-451), no button for a withdrawn item,
 *           query encoding (CWE-74), escaped text (CWE-79). NIST SA-11.
 * Inputs/outputs: made-up answers; no network, no files.
 * Dependencies: node:test, react-dom/server (dev), the modules under test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_KIT, DEMO_LORA_CID, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";
import { parseInstalled } from "../src/lib/communityItems";
import { EMPTY_FORM, publishBody, publishProblem, publishRefusal } from "../src/lib/communityPublish";
import { canGet, collectionRefusal, linesOf, membersText, parseMembers } from "../src/lib/shareCollection";
import { RUNTIME_ENDPOINTS } from "../src/shared/endpoints";

const FACTS = { kind: "skill", name: "x", version: "1.0.0", title: "X", publisher: "ab".repeat(32), licence: "MIT", bytes: 2048, contains_scripts: true, mature: false };
const row = (over: object = {}) => ({ cid: DEMO_SHARE_CID, note: "Why", installed: false, withdrawn: false, item: FACTS, ...over });
const read = (...items: unknown[]) => parseMembers({ ok: true, cid: DEMO_KIT.cid, items }, DEMO_KIT.cid);

describe("what is in a collection", () => {
  it("is read strictly, and one bad row spoils the list", () => {
    const [m] = read(row())!;
    assert.deepEqual([m.note, m.facts?.line, m.facts?.scripts, canGet(m)], ["Why", "v1.0.0 · Skill · 2.0 KiB · MIT", true, true]);
    assert.equal(read(row(), row({ cid: "../x" })), null);
    assert.equal(read(...Array(51).fill(row())), null);
    for (const bad of [null, [], { ok: true, cid: DEMO_LORA_CID, items: [] }, { ok: 1, cid: DEMO_KIT.cid, items: [] }]) assert.equal(parseMembers(bad, DEMO_KIT.cid), null);
  });

  it("offers only what can be got", () => {
    const [here, gone, unknown, unlisted] = read(row({ installed: true }), row({ withdrawn: true }), row({ withdrawn: null }), row({ item: null }))!;
    assert.deepEqual([here, gone, unknown, unlisted].map(canGet), [false, false, true, false]);
    assert.equal(unknown.withdrawn, null);
    assert.equal(membersText([here]), "1 item. You have all of it.");
    assert.equal(membersText([here, gone, unknown, unlisted]), "4 items, 1 of them on this computer. The missing ones that are listed here have 2.0 KiB.");
    assert.match(collectionRefusal("not_here"), /Get this item first/);
    assert.match(collectionRefusal("not_listed (this version of the service may not have that feature)"), /^[A-Z]/);
  });

  it("starts closed, and works in the demo", async () => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement: el } = await import("react");
    const { ShareCollection } = await import("../src/components/ShareCollection");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const b = createMockBridge();
    assert.match(renderToStaticMarkup(el(BridgeProvider, { bridge: b, children: el(ShareCollection, { cid: DEMO_KIT.cid, title: "<b>x", onGet: () => {} }) })), /aria-expanded="false" aria-label="What is in it: &lt;b&gt;x"/);
    await b.services.start("runtime");
    const r = await b.runtime.call<unknown>("shareCollection", { cid: DEMO_KIT.cid });
    const rows = parseMembers(r.ok ? r.data : null, DEMO_KIT.cid)!;
    assert.deepEqual(rows.map((m) => [m.installed, m.facts !== null]), [[false, true], [true, true], [true, true], [false, false]]);
    assert.equal(RUNTIME_ENDPOINTS.shareCollection({ cid: "a&b" }).path, "/v1/nexus/swarm/share/collection?cid=a%26b");
  });
});

describe("making a collection", () => {
  const form = (items: string) => ({ ...EMPTY_FORM, kind: "collection", items, name: "kit", title: "Kit", summary: "S", licence: "MIT", pointerOnly: true });

  it("takes one address per line with a note", () => {
    const f = form(`  ${DEMO_SHARE_CID} First, then more\n\n${DEMO_LORA_CID}\n`);
    assert.equal(publishProblem(f), null);
    const body = publishBody(f, { dryRun: true });
    assert.deepEqual(body.items, [`${DEMO_SHARE_CID} First, then more`, DEMO_LORA_CID]);
    assert.ok(!("source" in body) && !("pointer_only" in body));
    // The runtime's list of accepted keys lets the items through.
    assert.deepEqual((RUNTIME_ENDPOINTS.sharePack(body).body as { items: string[] }).items.length, 2);
  });

  it("explains a wrong list", () => {
    for (const [text, say] of [["", /addresses/], ["x", /starts with the address/], [`${DEMO_SHARE_CID} ${"a".repeat(201)}`, /200/], [`${DEMO_SHARE_CID}\n${DEMO_SHARE_CID} again`, /twice/], [Array(51).fill(DEMO_SHARE_CID).join("\n"), /up to 50/]] as const)
      assert.match(publishProblem(form(text)) ?? "", say);
    assert.match(publishRefusal("collection_in_collection"), /another collection/);
    assert.match(publishRefusal("not_listed"), /not listed/);
    assert.match(publishRefusal("wrong_quant_tag"), /quant-/);
  });

  it("starts from the installed items, without withdrawn ones", async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    const r = await b.runtime.call<unknown>("shareInstalled");
    const lines = linesOf(parseInstalled(r.ok ? r.data : null)!.items);
    assert.equal(publishProblem(form(lines)), null);
    assert.doesNotMatch(lines, /Page scraper/);
  });
});
