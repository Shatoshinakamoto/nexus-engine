/**
 * File: claude-ui/tests/share-hardware.test.ts
 * Purpose: tests of "On hardware like yours" (community sharing hub plan row CSH-31): reading the answer, the sentences,
 *          the view and the demo.
 * Security: hostile answers (CWE-20), few computers are called few and claims are called claims (CWE-451), query
 *           encoding (CWE-74), escaped text (CWE-79). NIST SA-11.
 * Inputs/outputs: made-up answers; no network, no files.
 * Dependencies: node:test, react-dom/server (dev), the modules under test.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { createMockBridge } from "../src/bridge/mock";
import { DEMO_LORA_CID, DEMO_MODEL_CID } from "../src/bridge/mockCommunity";
import { claimsText, hardwareRefusal, hardwareSummary, hostsText, parseHardware, valueText } from "../src/lib/shareHardware";
import { RUNTIME_ENDPOINTS } from "../src/shared/endpoints";

const BENCH = { benchmark: "gsm8k", title: "GSM8K", unit: "fraction", lower_is_better: false, hosts: 2, value_micro: 612_000, tokens_per_second: 7.5, speed_hosts: 1 };
const CLASS = { class: "gpu-24g", hosts: 2, like_yours: false, benchmarks: [BENCH] };
const answer = (over: object = {}) => ({ ok: true, cid: DEMO_LORA_CID, running: true, records: 9, ram_gib: 32, max_age_days: 30, min_items: 100, files: [{ path: "a.nxu", classes: [CLASS] }], ...over });
const read = (over: object = {}) => parseHardware(answer(over), DEMO_LORA_CID);
const withClass = (over: object) => read({ files: [{ path: "a.nxu", classes: [CLASS, { ...CLASS, class: "cpu-avx2-32g", ...over }] }] });

describe("scores for hardware like yours", () => {
  it("puts computers like this one first", () => {
    const s = withClass({ like_yours: true, hosts: 3, peak_memory_mib: 2048 })!;
    assert.deepEqual(s.files[0].classes.map((c) => [c.name, c.like]), [["cpu-avx2-32g", true], ["gpu-24g", false]]);
    assert.match(hardwareSummary(s), /^Measured on computers like your computer \(processor, 32 GB/);
    assert.equal(claimsText(s.files[0].classes[0]), "They say: 7.5 tokens per second, 2.0 GB of memory at the peak.");
    assert.match(hardwareSummary(read()!), /^Nobody has measured this on a computer like/);
  });

  it("says why there is nothing", () => {
    assert.match(hardwareSummary(read({ running: false, files: [] })!), /Switch on "Share benchmark results"/);
    assert.match(hardwareSummary(read({ files: [] })!), /^None of the 9 benchmark records/);
    assert.match(hardwareRefusal("busy"), /Try again/);
    assert.match(hardwareRefusal("not_listed (this version of the service may not have that feature)"), /^[A-Z]/);
  });

  it("refuses an answer with one bad row", () => {
    for (const bad of [{ class: "" }, { hosts: 0 }, { hosts: 1.5 }, { peak_memory_mib: -1 }, { benchmarks: {} }, { benchmarks: [{ ...BENCH, value_micro: "1" }] }, { benchmarks: [{ ...BENCH, tokens_per_second: "9" }] }])
      assert.equal(withClass(bad), null, JSON.stringify(bad));
    assert.equal(read({ cid: DEMO_MODEL_CID }), null);
    assert.equal(read({ files: Array(201).fill({ path: "a", classes: [] }) }), null);
    assert.equal(parseHardware(null, DEMO_LORA_CID), null);
  });

  it("calls few computers provisional, and writes values with their unit", () => {
    assert.deepEqual([1, 2, 3].map(hostsText), ["1 computer, provisional", "2 computers, provisional", "3 computers"]);
    assert.deepEqual([valueText(612_000, "fraction"), valueText(12_340_000, "FID")], ["61.2 %", "12.34 FID"]);
  });

  it("escapes a stranger's class text, and works in the demo", async () => {
    const { renderToStaticMarkup } = await import("react-dom/server");
    const { createElement: el } = await import("react");
    const { HardwareView } = await import("../src/components/ShareHardware");
    const html = renderToStaticMarkup(el(HardwareView, { s: withClass({ class: "<img src=x>" })! }));
    assert.ok(html.includes("&lt;img src=x&gt;") && !html.includes("<img"));
    assert.match(html, /speed and memory\s+are what the computers say/);
    const b = createMockBridge();
    await b.services.start("runtime");
    const r = await b.runtime.call<unknown>("shareHardware", { cid: DEMO_MODEL_CID });
    const s = parseHardware(r.ok ? r.data : null, DEMO_MODEL_CID)!;
    assert.deepEqual(s.files[0].classes.map((c) => c.like), [true, false]);
    assert.equal(RUNTIME_ENDPOINTS.shareHardware({ cid: "a&b" }).path, "/v1/nexus/swarm/share/hardware?cid=a%26b");
  });
});
