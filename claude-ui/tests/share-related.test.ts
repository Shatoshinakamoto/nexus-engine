/**
 * File: claude-ui/tests/share-related.test.ts
 * Purpose: tests of "Goes with" and "Adapters for one of my models" (community sharing hub plan row CSH-49) and of the
 *          quant that a model listing shows (CSH-34): strict reading, sentences, the bridge, the views and the demo.
 * Security: hostile answers (CWE-20), a quant only from the known names (CWE-345), query encoding (CWE-74), escaped
 *           text (CWE-79). NIST SA-11.
 * Inputs/outputs: made-up answers; no network, no files.
 * Dependencies: node:test, react-dom/server (dev), the modules under test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_LISTINGS, DEMO_LORA_CID, DEMO_SHARE_CID } from "../src/bridge/mockCommunity";
import { packSkills, quantOf } from "../src/lib/sharePreview";
import { adaptersText, parseAdapters, parseMyModels, parseRelated, relatedRefusal, relationText, RELATIONS } from "../src/lib/shareRelated";
import { RUNTIME_ENDPOINTS } from "../src/shared/endpoints";

const LORA = DEMO_LISTINGS[2];

describe("what goes with an item", () => {
  it("is read strictly", () => {
    const answer = (over: object = {}) => ({ ok: true, cid: DEMO_LORA_CID, listings: [{ relation: "same_layers", ...LORA }], ...over });
    assert.deepEqual(parseRelated(answer(), DEMO_LORA_CID)!.map((r) => [r.relation, r.listing.name]), [["same_layers", "sql-adapter"]]);
    assert.equal(parseRelated(answer(), DEMO_SHARE_CID), null);
    for (const bad of [null, [], "x", answer({ ok: 1 }), answer({ listings: {} })]) assert.equal(parseRelated(bad, DEMO_LORA_CID), null);
    const rows = [null, { relation: "best", ...LORA }, { ...LORA }, { relation: "exact_file", ...DEMO_LISTINGS[0] }, { relation: "exact_file", ...LORA, cid: "../x" }];
    assert.deepEqual(parseRelated(answer({ listings: rows }), DEMO_LORA_CID), []);
    assert.equal(parseRelated(answer({ listings: Array(80).fill({ relation: "exact_file", ...LORA }) }), DEMO_LORA_CID)!.length, 50);
  });

  it("has a sentence for every relation and both kinds", () => {
    const listing = parseRelated({ ok: true, cid: "c", listings: [{ relation: "exact_file", ...LORA }] }, "c")![0].listing;
    const texts = RELATIONS.flatMap((relation) => (["lora", "model"] as const).flatMap((of) => (["lora", "model"] as const).map((kind) => relationText(of, { relation, listing: { ...listing, kind } }))));
    assert.ok(texts.every((t) => /^[A-Z].*\.$/.test(t)));
    assert.match(relationText("lora", { relation: "same_family", listing: { ...listing, kind: "model" } }), /check the fit/);
  });

  it("reads the models and the graded adapters", () => {
    assert.deepEqual(parseMyModels({ ok: true, models: [{ file: "a.gguf", shown: "A" }, { file: "b.gguf" }, { file: "x\u202e.gguf" }, { file: 1 }, null] }), [{ file: "a.gguf", shown: "A" }, { file: "b.gguf", shown: "b.gguf" }]);
    assert.equal(parseMyModels({ ok: true }), null);
    const row = { grade: "exact", reason: "trained on this exact file", ...LORA };
    const a = parseAdapters({ ok: true, model: "a.gguf", listings: [row, { ...row, grade: "incompatible" }, { ...row, grade: "best" }], other_size: 2 }, "a.gguf")!;
    assert.deepEqual([a.rows.length, a.rows[0].grade, a.otherSize], [1, "exact", 2]);
    assert.equal(parseAdapters({ ok: true, model: "b.gguf", listings: [] }, "a.gguf"), null);
    assert.equal(adaptersText(a), "1 listed adapter goes with this model, the best fit first. 2 more are for another size of this family.");
    assert.equal(adaptersText({ rows: [], otherSize: 1 }), "No listed adapter fits this model. 1 more is for another size of this family.");
    assert.match(relatedRefusal("no_such_model (this version of the service may not have that feature)"), /not on this computer/);
    assert.doesNotMatch(relatedRefusal("constructor"), /function/);
  });

  it("asks with encoded, named values only", () => {
    const path = (b: unknown) => RUNTIME_ENDPOINTS.shareRelated(b).path;
    assert.equal(path({ x: 1 }), "/v1/nexus/swarm/share/related");
    assert.equal(path({ cid: "../x#", mature: "true" }), "/v1/nexus/swarm/share/related?cid=..%2Fx%23");
    assert.equal(path({ model: "a b.gguf", mature: true }), "/v1/nexus/swarm/share/related?model=a+b.gguf&mature=true");
  });

  it("starts closed and names its item", async () => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement: el } = await import("react");
    const { AdaptersForModel, ShareRelated } = await import("../src/components/ShareRelated");
    const { BridgeProvider } = await import("../src/lib/bridge-context");
    const show = (children: ReturnType<typeof el>) => renderToStaticMarkup(el(BridgeProvider, { bridge: createMockBridge(), children }));
    assert.match(show(el(ShareRelated, { cid: DEMO_LORA_CID, kind: "lora", title: "<b>x", onGet: () => {} })), /aria-expanded="false" aria-label="Models for it: &lt;b&gt;x"/);
    assert.match(show(el(AdaptersForModel, { onGet: () => {} })), /aria-expanded="false".*Adapters for one of my models/);
  });

  it("works in the demo", async () => {
    const b = createMockBridge();
    await b.services.start("runtime");
    const data = async (body?: object) => {
      const r = await b.runtime.call<unknown>("shareRelated", body as never);
      return r.ok ? r.data : String(r.error);
    };
    const [model] = parseRelated(await data({ cid: DEMO_LORA_CID }), DEMO_LORA_CID)!;
    assert.deepEqual([model.relation, quantOf(model.listing)], ["exact_file", "Q4_K_M"]);
    assert.equal(parseRelated(await data({ cid: model.listing.cid }), model.listing.cid)![0].listing.cid, DEMO_LORA_CID);
    const mine = parseMyModels(await data())!;
    assert.equal(parseAdapters(await data({ model: mine[0].file }), mine[0].file)!.rows.length, 1);
    assert.equal(parseAdapters(await data({ model: mine[1].file }), mine[1].file)!.otherSize, 1);
    assert.match(String(await data({ model: "x" })), /^no_such_model/);
  });
});

describe("what a listed pack can do (CSH-36)", () => {
  it("comes from the words of the menu, for packs only", () => {
    const tags = ["embodied", "can-print", "can-pay", "can-create-file"];
    assert.deepEqual(packSkills({ kind: "nxdb-pack", tags }), ["Create a file", "Print"]);
    assert.deepEqual([packSkills({ kind: "lora", tags }), packSkills({ kind: "embodied-pack", tags: [] })], [[], []]);
  });
});

describe("the quant of a listed model", () => {
  it("comes from the known names only", () => {
    const q = (...tags: string[]) => quantOf({ kind: "model", tags });
    assert.deepEqual(["q4-k-m", "q8-0", "iq2-xxs", "iq4-nl", "bf16", "f32", "tq1-0", "q6-k"].map((t) => q(`quant-${t}`)), ["Q4_K_M", "Q8_0", "IQ2_XXS", "IQ4_NL", "BF16", "F32", "TQ1_0", "Q6_K"]);
    assert.deepEqual([q("sql"), q("quant-best"), q("quant-aware"), q("quant-q9-k"), q()], [null, null, null, null, null]);
    assert.equal(quantOf({ kind: "lora", tags: ["quant-q8-0"] }), null);
  });
});
